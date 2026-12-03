from __future__ import annotations

import argparse
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SENSITIVE_PACKAGES = ("vigil.record", "vigil.runstate")
_SENSITIVE_ROOTS = ("vigil.record", "vigil.runstate", "vigil.readers")
MIN_MUTATION_SCORE = 80.0
# Accept mutmut 3.10.0 class-method separator 'ǁ' (U+01C1) in mutant names.
_RESULT_RE = re.compile(r"^\s*([A-Za-z0-9_.\-\u01c1]+)\s*:\s*([a-zA-Z ]+?)\s*$")
# Every status in mutmut 3.10.0 mutmut.stats.status_by_exit_code.
_KNOWN_STATUSES = frozenset(
    "killed|survived|no tests|check was interrupted by user|not checked|"
    "skipped|suspicious|timeout|caught by type check|segfault".split("|")
)


def _has_functions(path: Path) -> bool:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as exc:
        raise ValueError(f"{path}: syntax error at line {exc.lineno}: {exc.msg}") from exc
    return any(isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) for node in ast.walk(tree))


def _split_sensitive_modules(src_dir: Path) -> tuple[list[str], list[str]]:
    runnable: set[str] = set()
    skipped: set[str] = set()
    for pkg in SENSITIVE_PACKAGES:
        pkg_dir = src_dir / "vigil" / pkg.split(".", 1)[1]
        py_files = sorted(pkg_dir.rglob("*.py")) if pkg_dir.exists() else []
        if py_files:
            (runnable if any(_has_functions(p) for p in py_files) else skipped).add(pkg)
    readers_dir = src_dir / "vigil" / "readers"
    if readers_dir.exists():
        for path in sorted(readers_dir.rglob("*.py")):
            rel = path.relative_to(src_dir).with_suffix("")
            mod = ".".join(rel.parts[:-1] if path.name == "__init__.py" else rel.parts)
            (runnable if _has_functions(path) else skipped).add(mod)
    return sorted(runnable), sorted(skipped - runnable)


def find_sensitive_modules(src_dir: Path) -> list[str]:
    """Return sorted sensitive targets defining at least one function or method under src_dir."""
    runnable, _ = _split_sensitive_modules(src_dir)
    return runnable


def mutant_module(mutant_id: str) -> str:
    """Derive the Python module name before the last 'x_' or 'xǁ' component (mutmut 3.10.0 rule)."""
    parts = mutant_id.split(".")
    for idx in range(len(parts) - 1, -1, -1):
        if parts[idx].startswith(("x_", "x\u01c1")):
            if idx == 0:
                break
            return ".".join(parts[:idx])
    raise ValueError(f"cannot derive module from mutant name: {mutant_id!r}")


def parse_mutmut_results(text: str) -> dict[str, list[str]]:
    """Fail-closed parser for 'mutmut results --all true' output grouped by status."""
    grouped: dict[str, list[str]] = {}
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        match = _RESULT_RE.match(line)
        if match is None:
            raise ValueError(f"unrecognized mutmut results line {lineno}: {line!r}")
        mutant_id, status = match.group(1), match.group(2).lower()
        if status not in _KNOWN_STATUSES:
            raise ValueError(f"unrecognized mutmut status {status!r} on line {lineno}")
        grouped.setdefault(status, []).append(mutant_id)
    if not grouped:
        raise ValueError("no mutmut status lines found in results output")
    return grouped


def _assign_mutants(
    results: dict[str, list[str]], targets: list[str]
) -> tuple[dict[str, tuple[list[str], list[tuple[str, str]]]], list[str]]:
    by_target: dict[str, tuple[list[str], list[tuple[str, str]]]] = {t: ([], []) for t in targets}
    pkg_targets = [t for t in targets if t in SENSITIVE_PACKAGES]
    exact_targets = {t for t in targets if t not in SENSITIVE_PACKAGES}
    untargeted: list[str] = []

    for status, ids in sorted(results.items()):
        for mid in ids:
            mod = mutant_module(mid)
            if not any(mod == r or mod.startswith(f"{r}.") for r in _SENSITIVE_ROOTS):
                continue
            matched = (
                mod
                if mod in exact_targets
                else next((p for p in pkg_targets if mod == p or mod.startswith(f"{p}.")), None)
            )
            if matched is None:
                untargeted.append(f"{mid}: sensitive mutant has no target (module '{mod}')")
            elif status == "killed":
                by_target[matched][0].append(mid)
            else:
                by_target[matched][1].append((mid, status))
    return by_target, untargeted


def check_mutation_score(
    results: dict[str, list[str]], *, min_score: float = MIN_MUTATION_SCORE, module_prefixes: list[str] | None = None
) -> list[str]:
    """Apply the mutation-score floor separately per target and fail on empty targets or untargeted mutants."""
    targets = list(module_prefixes) if module_prefixes is not None else []
    try:
        by_target, untargeted = _assign_mutants(results, targets)
    except ValueError as exc:
        return [str(exc)]
    violations: list[str] = []
    for target in targets:
        killed, unkilled = by_target[target]
        total = len(killed) + len(unkilled)
        if total == 0:
            violations.append(f"{target}: no mutants recorded")
        elif (score := 100.0 * len(killed) / total) < min_score:
            listing = ", ".join(f"{mid} ({st})" for mid, st in unkilled)
            violations.append(
                f"{target}: mutation score is {score:.1f}% ({len(killed)}/{total}), "
                f"below required {min_score:.0f}%; unkilled: {listing}"
            )
    return violations + untargeted


def _exec(cmd: list[str], cwd: Path, env: dict[str, str], timeout: int) -> subprocess.CompletedProcess[str]:
    try:
        # Fixed python interpreter invoking mutmut with list arguments and a timeout.
        return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"mutmut timed out after {exc.timeout}s") from exc
    except OSError as exc:
        raise ValueError(f"mutmut execution failed: {exc}") from exc


def _format_failure(step: str, res: subprocess.CompletedProcess[str]) -> str:
    parts = [f"{step} failed (exit {res.returncode})"]
    stderr = res.stderr.strip()
    if stderr:
        parts.append(f"stderr:\n{stderr}")
    stdout_tail = "\n".join(res.stdout.splitlines()[-20:]).strip()
    if stdout_tail:
        parts.append(f"stdout (last 20 lines):\n{stdout_tail}")
    return "\n".join(parts)


def _run_mutmut(modules: list[str], src_dir: Path) -> str:
    repo_root = src_dir.resolve().parent
    with tempfile.TemporaryDirectory(prefix="vigil-mutmut-") as tmp:
        work = Path(tmp)
        for name in ("src", "tests", "docs", "tools"):
            if (repo_root / name).is_dir():
                shutil.copytree(repo_root / name, work / name)
        if (repo_root / "pyproject.toml").is_file():
            shutil.copy2(repo_root / "pyproject.toml", work / "pyproject.toml")

        test_dirs = sorted({f"tests/{m.split('.')[1]}" for m in modules if (work / "tests" / m.split(".")[1]).is_dir()})
        also_copy = [d for d in ("docs", "tools") if (work / d).is_dir()]
        cfg = ["[mutmut]", "source_paths = src"]
        if also_copy:
            cfg.extend(["also_copy =", *(f"    {d}" for d in also_copy)])
        if test_dirs:
            cfg.extend(["pytest_add_cli_args_test_selection =", *(f"    {d}" for d in test_dirs)])
        (work / "setup.cfg").write_text("\n".join(cfg) + "\n", encoding="utf-8")

        env = dict(os.environ, PYTHONPATH=str(work / "src"))
        run_res = _exec([sys.executable, "-m", "mutmut", "run", *(f"{m}.*" for m in modules)], work, env, 900)
        if run_res.returncode != 0:
            raise ValueError(_format_failure("mutmut run", run_res))
        res = _exec([sys.executable, "-m", "mutmut", "results", "--all", "true"], work, env, 60)
        if res.returncode != 0:
            raise ValueError(_format_failure("mutmut results", res))
        return res.stdout


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for running mutmut per sensitive target and printing every unkilled mutant."""
    parser = argparse.ArgumentParser(description="Enforce mutmut mutation score on sensitive vigil modules.")
    parser.add_argument("--src", type=Path, default=Path("src"))
    parser.add_argument("--results-file", type=Path, default=None)
    parser.add_argument("--min-score", type=float, default=MIN_MUTATION_SCORE)
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args(argv)

    try:
        modules, skipped = _split_sensitive_modules(args.src)
    except (OSError, ValueError) as exc:
        print(str(exc))
        return 1
    for mod in skipped:
        print(f"check_mutation: {mod} defines no functions or methods; skipping")
    if not modules:
        print("check_mutation: no sensitive modules under src/vigil/ yet; skipping")
        return 0
    if args.results_file is None and not args.run:
        print("check_mutation: specify --run or --results-file")
        return 1
    try:
        raw = args.results_file.read_text(encoding="utf-8") if args.results_file else _run_mutmut(modules, args.src)
        parsed = parse_mutmut_results(raw)
        by_target, _ = _assign_mutants(parsed, modules)
    except (OSError, ValueError) as exc:
        print(str(exc))
        return 1

    for target in modules:
        killed, unkilled = by_target[target]
        total = len(killed) + len(unkilled)
        if total == 0:
            print(f"{target}: no mutants recorded")
        else:
            pct = 100.0 * len(killed) / total
            print(f"{target}: {pct:.1f}% ({len(killed)}/{total} killed, min {args.min_score:.0f}%)")
        for mutant_id, status in unkilled:
            print(f"  {mutant_id}: {status}")

    violations = check_mutation_score(parsed, min_score=args.min_score, module_prefixes=modules)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

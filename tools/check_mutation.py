from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SENSITIVE_PACKAGES = ("vigil.record", "vigil.runstate")
MIN_MUTATION_SCORE = 80.0
# Accept mutmut 3.10.0 class-method separator 'ǁ' (U+01C1) in mutant names.
_RESULT_RE = re.compile(r"^\s*([A-Za-z0-9_.\-\u01c1]+)\s*:\s*([a-zA-Z ]+?)\s*$")
# Every status in mutmut 3.10.0 mutmut.stats.status_by_exit_code.
_KNOWN_STATUSES = frozenset(
    {
        "killed",
        "survived",
        "no tests",
        "check was interrupted by user",
        "not checked",
        "skipped",
        "suspicious",
        "timeout",
        "caught by type check",
        "segfault",
    }
)


def find_sensitive_modules(src_dir: Path) -> list[str]:
    """Return sorted sensitive targets: vigil.record, vigil.runstate, and each module under vigil.readers."""
    found: list[str] = []
    for pkg in SENSITIVE_PACKAGES:
        pkg_dir = src_dir / "vigil" / pkg.split(".", 1)[1]
        if pkg_dir.exists() and any(pkg_dir.rglob("*.py")):
            found.append(pkg)
    readers_dir = src_dir / "vigil" / "readers"
    if readers_dir.exists():
        for path in sorted(readers_dir.rglob("*.py")):
            if path.name == "__init__.py":
                continue
            rel = path.relative_to(src_dir).with_suffix("")
            found.append(".".join(rel.parts))
    return sorted(found)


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


def _collect_for_target(results: dict[str, list[str]], target: str | None) -> tuple[list[str], list[tuple[str, str]]]:
    prefix = f"{target}." if target else ""
    killed = [m for m in results.get("killed", []) if not prefix or m.startswith(prefix)]
    unkilled: list[tuple[str, str]] = []
    for status, ids in sorted(results.items()):
        if status != "killed":
            unkilled.extend((m, status) for m in ids if not prefix or m.startswith(prefix))
    return killed, unkilled


def check_mutation_score(
    results: dict[str, list[str]],
    *,
    min_score: float = MIN_MUTATION_SCORE,
    module_prefixes: list[str] | None = None,
) -> list[str]:
    """Apply the mutation-score floor separately to each sensitive target and flag empty targets by name."""
    targets: list[str | None] = list(module_prefixes) if module_prefixes is not None else [None]
    violations: list[str] = []
    for target in targets:
        label = target or "sensitive modules"
        killed, unkilled = _collect_for_target(results, target)
        total = len(killed) + len(unkilled)
        if total == 0:
            violations.append(f"{label}: no mutants recorded")
            continue
        score = 100.0 * len(killed) / total
        if score < min_score:
            listing = ", ".join(f"{mid} ({st})" for mid, st in unkilled)
            violations.append(
                f"{label}: mutation score is {score:.1f}% ({len(killed)}/{total}), "
                f"below required {min_score:.0f}%; unkilled: {listing}"
            )
    return violations


def _run_mutmut(modules: list[str], src_dir: Path) -> str:
    repo_root = src_dir.resolve().parent
    patterns = [f"{mod}.*" for mod in modules]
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
        try:
            run_res = subprocess.run(  # noqa: S603 -- fixed python interpreter invoking mutmut with list args
                [sys.executable, "-m", "mutmut", "run", *patterns],
                cwd=work,
                env=env,
                capture_output=True,
                text=True,
                timeout=900,
                check=False,
            )
            if run_res.returncode != 0:
                raise ValueError(f"mutmut run failed (exit {run_res.returncode}): {run_res.stderr.strip()}")
            res = subprocess.run(  # noqa: S603 -- fixed python interpreter invoking mutmut results with list args
                [sys.executable, "-m", "mutmut", "results", "--all", "true"],
                cwd=work,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ValueError(f"mutmut timed out after {exc.timeout}s") from exc
        except OSError as exc:
            raise ValueError(f"mutmut execution failed: {exc}") from exc
        if res.returncode != 0:
            raise ValueError(f"mutmut results failed (exit {res.returncode}): {res.stderr.strip()}")
        return res.stdout


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for running mutmut per sensitive target and printing every unkilled mutant."""
    parser = argparse.ArgumentParser(description="Enforce mutmut mutation score on sensitive vigil modules.")
    parser.add_argument("--src", type=Path, default=Path("src"))
    parser.add_argument("--results-file", type=Path, default=None)
    parser.add_argument("--min-score", type=float, default=MIN_MUTATION_SCORE)
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args(argv)

    modules = find_sensitive_modules(args.src)
    if not modules:
        print("check_mutation: no sensitive modules under src/vigil/ yet; skipping")
        return 0
    if args.results_file is None and not args.run:
        print("check_mutation: specify --run or --results-file")
        return 1
    try:
        raw = (
            args.results_file.read_text(encoding="utf-8")
            if args.results_file is not None
            else _run_mutmut(modules, args.src)
        )
        parsed = parse_mutmut_results(raw)
    except (OSError, ValueError) as exc:
        print(str(exc))
        return 1

    for target in modules:
        killed, unkilled = _collect_for_target(parsed, target)
        total = len(killed) + len(unkilled)
        if total == 0:
            print(f"{target}: no mutants recorded")
        else:
            score = 100.0 * len(killed) / total
            print(f"{target}: {score:.1f}% ({len(killed)}/{total} killed, min {args.min_score:.0f}%)")
        for mutant_id, status in unkilled:
            print(f"  {mutant_id}: {status}")

    violations = check_mutation_score(parsed, min_score=args.min_score, module_prefixes=modules)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

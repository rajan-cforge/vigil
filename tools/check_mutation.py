from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SENSITIVE_PACKAGES = ("vigil.readers", "vigil.record", "vigil.runstate")
MIN_MUTATION_SCORE = 80.0
# Accept mutmut 3.10.0 class-method separator 'ǁ' (U+01C1) in mutant names.
_RESULT_RE = re.compile(r"^\s*([A-Za-z0-9_.\-\u01c1]+)\s*:\s*([a-zA-Z ]+?)\s*$")
# Every status in mutmut 3.10.0 mutmut.stats.status_by_exit_code.
_KNOWN_STATUSES = frozenset(
    (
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
    )
)


def find_sensitive_modules(src_dir: Path) -> list[str]:
    """Return sorted sensitive vigil package names present under src_dir."""
    found: list[str] = []
    for pkg in SENSITIVE_PACKAGES:
        sub = pkg.split(".", 1)[1]
        pkg_dir = src_dir / "vigil" / sub
        if pkg_dir.exists() and any(pkg_dir.rglob("*.py")):
            found.append(pkg)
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


def _collect_counts(
    results: dict[str, list[str]], module_prefixes: list[str] | None
) -> tuple[list[str], list[tuple[str, str]]]:
    prefixes = tuple(f"{p}." for p in (module_prefixes or []))

    def _matches(mutant_id: str) -> bool:
        return not prefixes or mutant_id.startswith(prefixes)

    killed = [m for m in results.get("killed", []) if _matches(m)]
    unkilled: list[tuple[str, str]] = []
    for status, ids in sorted(results.items()):
        if status == "killed":
            continue
        unkilled.extend((m, status) for m in ids if _matches(m))
    return killed, unkilled


def check_mutation_score(
    results: dict[str, list[str]],
    *,
    min_score: float = MIN_MUTATION_SCORE,
    module_prefixes: list[str] | None = None,
) -> list[str]:
    """Check mutation score across sensitive modules and report violations if below min_score."""
    killed, unkilled = _collect_counts(results, module_prefixes)
    total = len(killed) + len(unkilled)
    if total == 0:
        return ["no mutants recorded for sensitive modules"]
    score = 100.0 * len(killed) / total
    if score < min_score:
        listing = ", ".join(f"{mid} ({st})" for mid, st in unkilled)
        return [
            f"mutation score is {score:.1f}% ({len(killed)}/{total}), below required {min_score:.0f}%; "
            f"unkilled: {listing}"
        ]
    return []


def _run_mutmut(modules: list[str], src_dir: Path) -> str:
    repo_root = src_dir.resolve().parent
    patterns = [f"{mod}.*" for mod in modules]
    with tempfile.TemporaryDirectory(prefix="vigil-mutmut-") as tmp:
        work = Path(tmp)
        for name in ("src", "tests", "docs", "tools"):
            source = repo_root / name
            if source.is_dir():
                shutil.copytree(source, work / name)
        pyproject = repo_root / "pyproject.toml"
        if pyproject.is_file():
            shutil.copy2(pyproject, work / "pyproject.toml")

        test_dirs = [f"tests/{m.split('.', 1)[1]}" for m in modules if (work / "tests" / m.split(".", 1)[1]).is_dir()]
        also_copy = [d for d in ("docs", "tools") if (work / d).is_dir()]
        cfg_lines = ["[mutmut]", "source_paths = src"]
        if also_copy:
            cfg_lines.append("also_copy =")
            cfg_lines.extend(f"    {d}" for d in also_copy)
        if test_dirs:
            cfg_lines.append("pytest_add_cli_args_test_selection =")
            cfg_lines.extend(f"    {d}" for d in test_dirs)
        (work / "setup.cfg").write_text("\n".join(cfg_lines) + "\n", encoding="utf-8")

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
            if run_res.returncode not in {0, 2}:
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
    """CLI entry point for running mutmut on sensitive modules and printing every unkilled mutant."""
    parser = argparse.ArgumentParser(description="Enforce mutmut mutation score on sensitive vigil modules.")
    parser.add_argument("--src", type=Path, default=Path("src"), help="Source directory to scan.")
    parser.add_argument("--results-file", type=Path, default=None, help="Pre-generated mutmut results file.")
    parser.add_argument("--min-score", type=float, default=MIN_MUTATION_SCORE, help="Minimum mutation score percent.")
    parser.add_argument("--run", action="store_true", help="Invoke mutmut run and mutmut results.")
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

    killed, unkilled = _collect_counts(parsed, modules)
    total = len(killed) + len(unkilled)
    if total > 0:
        score = 100.0 * len(killed) / total
        print(f"mutation score: {score:.1f}% ({len(killed)}/{total} killed, min {args.min_score:.0f}%)")
    for mutant_id, status in unkilled:
        print(f"  {mutant_id}: {status}")

    violations = check_mutation_score(parsed, min_score=args.min_score, module_prefixes=modules)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

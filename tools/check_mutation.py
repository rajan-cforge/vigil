from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

SENSITIVE_PACKAGES = ("vigil.readers", "vigil.record", "vigil.runstate")
MIN_MUTATION_SCORE = 80.0
_RESULT_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*:\s*([a-zA-Z ]+?)\s*$")
_KNOWN_STATUSES = frozenset(
    {"killed", "survived", "timeout", "suspicious", "no tests", "not checked", "skipped", "segfault"}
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
    """Parse 'mutmut results --all true' output into a mapping of status -> list of mutant IDs."""
    grouped: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = _RESULT_RE.match(line)
        if match is None:
            continue
        mutant_id, status = match.group(1), match.group(2).lower()
        if status in _KNOWN_STATUSES:
            grouped.setdefault(status, []).append(mutant_id)
    if not grouped:
        raise ValueError("no recognized mutmut status lines found in results output")
    return grouped


def check_mutation_score(
    results: dict[str, list[str]],
    *,
    min_score: float = MIN_MUTATION_SCORE,
    module_prefixes: list[str] | None = None,
) -> list[str]:
    """Check mutation score across sensitive modules and list unkilled mutants if below min_score."""
    prefixes = tuple(f"{p}." for p in (module_prefixes or []))

    def _matches(mutant_id: str) -> bool:
        return not prefixes or mutant_id.startswith(prefixes)

    killed = [m for m in results.get("killed", []) if _matches(m)]
    unkilled: list[str] = []
    for status, ids in sorted(results.items()):
        if status == "killed":
            continue
        unkilled.extend(f"{m} ({status})" for m in ids if _matches(m))

    total = len(killed) + len(unkilled)
    if total == 0:
        return ["no mutants recorded for sensitive modules"]
    score = 100.0 * len(killed) / total
    if score < min_score:
        sample = ", ".join(unkilled[:10])
        return [
            f"mutation score is {score:.1f}% ({len(killed)}/{total}), below required {min_score:.0f}%; "
            f"unkilled: {sample}"
        ]
    return []


def _run_mutmut(modules: list[str]) -> str:
    patterns = [f"{mod}.*" for mod in modules]
    run_res = subprocess.run(  # noqa: S603 -- fixed python interpreter invoking mutmut with list args
        [sys.executable, "-m", "mutmut", "run", *patterns],
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    if run_res.returncode not in {0, 2}:
        raise ValueError(f"mutmut run failed (exit {run_res.returncode}): {run_res.stderr.strip()}")
    res = subprocess.run(  # noqa: S603 -- fixed python interpreter invoking mutmut results with list args
        [sys.executable, "-m", "mutmut", "results", "--all", "true"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if res.returncode != 0:
        raise ValueError(f"mutmut results failed (exit {res.returncode}): {res.stderr.strip()}")
    return res.stdout


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for running mutmut on sensitive modules and enforcing the 80% score."""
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
        raw = args.results_file.read_text(encoding="utf-8") if args.results_file is not None else _run_mutmut(modules)
        parsed = parse_mutmut_results(raw)
    except (OSError, ValueError) as exc:
        print(str(exc))
        return 1

    violations = check_mutation_score(parsed, min_score=args.min_score, module_prefixes=modules)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

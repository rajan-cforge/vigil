from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

OVERALL_MIN = 90.0
RUNSTATE_MIN = 95.0


def _normalize_path(raw: str) -> str:
    cleaned = raw.replace("\\", "/")
    return cleaned[2:] if cleaned.startswith("./") else cleaned


def compute_percent(summaries: list[dict[str, object]]) -> float:
    """Compute combined statement and branch coverage percentage across coverage.py file summaries."""
    if not summaries:
        raise ValueError("summaries must be a non-empty list")
    covered = 0
    total = 0
    for item in summaries:
        stmts = int(item.get("num_statements", 0))
        cov_lines = int(item.get("covered_lines", 0))
        branches = int(item.get("num_branches", 0))
        cov_branches = int(item.get("covered_branches", 0))
        covered += cov_lines + cov_branches
        total += stmts + branches
    return 100.0 if total == 0 else (100.0 * covered / total)


def is_strict_file(rel_path: str) -> bool:
    """Return True if a src/vigil file requires 100% branch coverage (writer, disclosure rules, credential readers)."""
    norm = _normalize_path(rel_path)
    if norm == "src/vigil/record/writer.py" or norm.startswith("src/vigil/record/writer/"):
        return True
    stem = Path(norm).stem
    if norm.startswith("src/vigil/") and (stem == "disclosure" or stem.startswith("disclosure_")):
        return True
    if norm.startswith("src/vigil/readers/") and "cred" in norm.lower():
        return True
    return False


def check_coverage_report(report: dict[str, object]) -> list[str]:
    """Check a coverage.py JSON report against the AGENTS.md branch-coverage thresholds."""
    meta = report.get("meta")
    if not isinstance(meta, dict) or meta.get("branch_coverage") is not True:
        return ["coverage report must be generated with branch coverage enabled (--branch)"]

    raw_files = report.get("files")
    if not isinstance(raw_files, dict):
        return ["coverage report is missing 'files' mapping"]

    vigil_files: dict[str, dict[str, object]] = {}
    for path_key, entry in raw_files.items():
        norm = _normalize_path(str(path_key))
        if norm.startswith("src/vigil/") and norm.endswith(".py") and isinstance(entry, dict):
            summary = entry.get("summary")
            if isinstance(summary, dict):
                vigil_files[norm] = summary

    if not vigil_files:
        return ["coverage report contains no src/vigil/ source files"]

    violations: list[str] = []
    overall = compute_percent(list(vigil_files.values()))
    if overall < OVERALL_MIN:
        violations.append(f"overall src/vigil coverage is {overall:.2f}%, below required {OVERALL_MIN:.0f}%")

    runstate = [s for p, s in vigil_files.items() if p.startswith("src/vigil/runstate/")]
    if runstate:
        rs_pct = compute_percent(runstate)
        if rs_pct < RUNSTATE_MIN:
            violations.append(f"vigil.runstate coverage is {rs_pct:.2f}%, below required {RUNSTATE_MIN:.0f}%")

    for rel_path in sorted(vigil_files):
        if not is_strict_file(rel_path):
            continue
        summary = vigil_files[rel_path]
        pct = compute_percent([summary])
        miss_lines = int(summary.get("missing_lines", 0))
        miss_branches = int(summary.get("missing_branches", 0))
        if pct < 100.0 or miss_lines > 0 or miss_branches > 0:
            violations.append(
                f"{rel_path}: {pct:.2f}% ({miss_lines} missing lines, {miss_branches} missing branches); "
                "requires 100% branch coverage"
            )
    return violations


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for enforcing AGENTS.md coverage thresholds on a coverage.py JSON report."""
    parser = argparse.ArgumentParser(description="Check coverage.py JSON report against AGENTS.md thresholds.")
    parser.add_argument("--src", type=Path, default=Path("src"), help="Source directory to check for src/vigil/.")
    parser.add_argument("--report", type=Path, default=Path("coverage.json"), help="Path to coverage.py JSON report.")
    args = parser.parse_args(argv)

    vigil_dir = args.src / "vigil"
    if not vigil_dir.exists() or not any(vigil_dir.rglob("*.py")):
        print("check_coverage: no src/vigil/ source files yet; skipping")
        return 0
    if not args.report.is_file():
        print(f"coverage report not found: {args.report}")
        return 1
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read coverage report {args.report}: {exc}")
        return 1

    violations = check_coverage_report(report)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

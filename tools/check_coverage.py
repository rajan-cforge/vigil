from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

OVERALL_MIN = 90.0
RUNSTATE_MIN = 95.0
STRICT_FILES: tuple[str, ...] = (
    "src/vigil/record/writer.py",
    "src/vigil/record/disclosure.py",
)
# Map "src/vigil/readers/<module>.py": "<written reason>" for any reader exempt from 100%.
READERS_EXEMPTIONS: dict[str, str] = {}


def _normalize_path(raw: str) -> str:
    cleaned = raw.replace("\\", "/")
    return cleaned[2:] if cleaned.startswith("./") else cleaned


def _int_field(summary: dict[str, object], key: str) -> int:
    value = summary.get(key, 0)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"malformed coverage summary: non-numeric '{key}'")
    return value


def compute_percent(summaries: list[dict[str, object]]) -> float:
    """Compute combined statement and branch coverage percentage across coverage.py file summaries."""
    if not summaries:
        raise ValueError("summaries must be a non-empty list")
    covered = 0
    total = 0
    for item in summaries:
        if not isinstance(item, dict):
            raise ValueError("malformed coverage summary: expected mapping")
        stmts = _int_field(item, "num_statements")
        cov_lines = _int_field(item, "covered_lines")
        branches = _int_field(item, "num_branches")
        cov_branches = _int_field(item, "covered_branches")
        covered += cov_lines + cov_branches
        total += stmts + branches
    return 100.0 if total == 0 else (100.0 * covered / total)


def is_strict_file(rel_path: str) -> bool:
    """Return True if a src/vigil file requires 100% branch coverage via explicit list or readers/ rule."""
    norm = _normalize_path(rel_path)
    if norm in STRICT_FILES:
        return True
    if norm.startswith("src/vigil/readers/") and norm.endswith(".py"):
        if norm in READERS_EXEMPTIONS:
            reason = READERS_EXEMPTIONS[norm]
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"exemption for {norm} requires a non-blank written reason")
            return False
        return True
    return False


def expected_strict_files(src_dir: Path) -> list[str]:
    """Return sorted repo-relative paths of strict files that exist on disk under src_dir."""
    if not src_dir.exists():
        return []
    expected: set[str] = set()
    for rel in STRICT_FILES:
        sub = rel.removeprefix("src/")
        if (src_dir / sub).is_file():
            expected.add(rel)
    readers_dir = src_dir / "vigil" / "readers"
    if readers_dir.exists():
        for path in sorted(readers_dir.rglob("*.py")):
            rel = f"src/{path.relative_to(src_dir).as_posix()}"
            if is_strict_file(rel):
                expected.add(rel)
    return sorted(expected)


def check_coverage_report(report: dict[str, object], *, src_dir: Path | None = None) -> list[str]:
    """Check a coverage.py JSON report against the AGENTS.md branch-coverage thresholds."""
    if not isinstance(report, dict):
        return ["malformed coverage report: root JSON value must be an object"]
    meta = report.get("meta")
    if not isinstance(meta, dict) or meta.get("branch_coverage") is not True:
        return ["coverage report must be generated with branch coverage enabled (--branch)"]

    raw_files = report.get("files")
    if not isinstance(raw_files, dict):
        return ["malformed coverage report: missing 'files' mapping"]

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
    try:
        overall = compute_percent(list(vigil_files.values()))
        if overall < OVERALL_MIN:
            violations.append(f"overall src/vigil coverage is {overall:.2f}%, below required {OVERALL_MIN:.0f}%")

        runstate = [s for p, s in vigil_files.items() if p.startswith("src/vigil/runstate/")]
        if runstate:
            rs_pct = compute_percent(runstate)
            if rs_pct < RUNSTATE_MIN:
                violations.append(f"vigil.runstate coverage is {rs_pct:.2f}%, below required {RUNSTATE_MIN:.0f}%")

        if src_dir is not None:
            for req in expected_strict_files(src_dir):
                if req not in vigil_files:
                    violations.append(f"{req}: strict file exists on disk but is missing from coverage report")

        for rel_path in sorted(vigil_files):
            if not is_strict_file(rel_path):
                continue
            summary = vigil_files[rel_path]
            pct = compute_percent([summary])
            miss_lines = _int_field(summary, "missing_lines")
            miss_branches = _int_field(summary, "missing_branches")
            if pct < 100.0 or miss_lines > 0 or miss_branches > 0:
                violations.append(
                    f"{rel_path}: {pct:.2f}% ({miss_lines} missing lines, {miss_branches} missing branches); "
                    "requires 100% branch coverage"
                )
    except ValueError as exc:
        return [str(exc)]
    return violations


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for enforcing AGENTS.md coverage thresholds on a coverage.py JSON report."""
    parser = argparse.ArgumentParser(description="Check coverage.py JSON report against AGENTS.md thresholds.")
    parser.add_argument("--src", type=Path, default=Path("src"))
    parser.add_argument("--report", type=Path, default=Path("coverage.json"))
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
        print(f"malformed coverage report {args.report}: {exc}")
        return 1

    violations = check_coverage_report(report, src_dir=args.src)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

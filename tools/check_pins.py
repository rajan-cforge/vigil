from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

_PINNED_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*(.*)$")
_ANY_USES_KEY_RE = re.compile(r"""(?:^|[\s{,\-])(?:['"]uses['"]|uses)\s*:""")
_OTHER_SCALAR_KEY_RE = re.compile(r"^\s*(?:-\s*)?(?!uses\b)[A-Za-z0-9_-]+:\s*")
_BLOCK_SCALAR_RE = re.compile(r"^(\s*)(?:-\s*)?(?!uses\s*:)[A-Za-z0-9_-]+:\s*[|>][+-]?\d*\s*(?:#.*)?$")
_DEFAULT_POLICY = Path(".github/review-gate/policy.json")


def load_workflow_prefixes(policy_path: Path) -> list[str]:
    """Read gate_files.workflow_prefixes from the review-gate policy JSON file."""
    if not policy_path.is_file():
        raise ValueError(f"policy file not found: {policy_path}")
    try:
        data = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read policy file {policy_path}: {exc}") from exc

    gate_files = data.get("gate_files") if isinstance(data, dict) else None
    prefixes = gate_files.get("workflow_prefixes") if isinstance(gate_files, dict) else None
    if not isinstance(prefixes, list) or not prefixes or not all(isinstance(p, str) and p for p in prefixes):
        raise ValueError(f"policy {policy_path} must define a non-empty list at gate_files.workflow_prefixes")
    return list(prefixes)


def is_pinned_uses(value: str) -> bool:
    """Return True if a GitHub Actions uses: value is a local ./path or pinned to a 40-hex commit SHA."""
    cleaned = value.strip()
    if not cleaned:
        return False
    if cleaned.startswith("./"):
        return len(cleaned) > 2 and not any(ch.isspace() for ch in cleaned)
    return _PINNED_RE.match(cleaned) is not None


def _clean_uses_value(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if text[0] in {"'", '"'}:
        quote = text[0]
        end = text.find(quote, 1)
        if end != -1:
            return text[1:end].strip()
    if " #" in text:
        text = text.split(" #", 1)[0]
    return text.strip()


def _scan_yaml_file(path: Path, repo_root: Path) -> list[str]:
    rel = path.relative_to(repo_root)
    violations: list[str] = []
    block_indent: int | None = None

    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip(" "))
        if block_indent is not None:
            if indent > block_indent:
                continue
            block_indent = None
        if stripped.startswith("#"):
            continue
        block_match = _BLOCK_SCALAR_RE.match(line)
        if block_match is not None:
            block_indent = len(block_match.group(1))
            continue
        uses_match = _USES_RE.match(line)
        if uses_match is None:
            code_part = line.split(" #", 1)[0]
            if _ANY_USES_KEY_RE.search(code_part) and (
                "{" in code_part or _OTHER_SCALAR_KEY_RE.match(code_part) is None
            ):
                violations.append(f"{rel}:{lineno}: unparseable uses key; only plain 'uses:' entries are allowed")
            continue
        raw_val = uses_match.group(1).strip()
        if raw_val.startswith(("&", "*", "{")):
            violations.append(f"{rel}:{lineno}: unparseable uses value (anchors, aliases, and flow forms disallowed)")
            continue
        value = _clean_uses_value(raw_val)
        if not is_pinned_uses(value):
            violations.append(f"{rel}:{lineno}: unpinned uses: '{value}'")
    return violations


def check_pins(repo_root: Path, policy_path: Path | None = None) -> list[str]:
    """Return violations for any unpinned uses: entry under the workflow prefixes in policy.json."""
    resolved_policy = policy_path if policy_path is not None else repo_root / _DEFAULT_POLICY
    try:
        prefixes = load_workflow_prefixes(resolved_policy)
    except ValueError as exc:
        return [str(exc)]

    files: list[Path] = []
    for prefix in prefixes:
        base = repo_root / prefix
        if not base.exists():
            continue
        for suffix in ("*.yml", "*.yaml"):
            files.extend(base.rglob(suffix))

    violations: list[str] = []
    for path in sorted(set(files)):
        if path.is_file():
            violations.extend(_scan_yaml_file(path, repo_root))
    return violations


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for verifying all GitHub Actions uses: lines are pinned to commits."""
    parser = argparse.ArgumentParser(description="Check that every GitHub Action uses: is pinned to a commit.")
    parser.add_argument("--root", type=Path, default=Path("."), help="Repository root directory.")
    parser.add_argument("--policy", type=Path, default=None, help="Path to review-gate policy.json.")
    args = parser.parse_args(argv)

    violations = check_pins(args.root, args.policy)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

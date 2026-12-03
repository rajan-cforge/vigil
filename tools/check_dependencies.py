from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

_DEFAULT_POLICY = Path(".github/review-gate/policy.json")
_EXACT_PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?==([A-Za-z0-9._!+-]+)$")
_HASH_RE = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")


def _normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _logical_lines(text: str) -> list[tuple[int, str]]:
    entries: list[tuple[int, str]] = []
    buffer = ""
    start_line = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = lineno
        if stripped.endswith("\\"):
            buffer = f"{buffer} {stripped[:-1].strip()}".strip()
        else:
            buffer = f"{buffer} {stripped}".strip()
            entries.append((start_line, buffer))
            buffer = ""
    if buffer:
        entries.append((start_line, buffer))
    return entries


def check_manifest_dependencies(manifest_path: Path) -> list[str]:
    """Return violations if pyproject.toml is missing, unreadable, or has non-empty project.dependencies."""
    if not manifest_path.is_file():
        return [f"{manifest_path}: manifest file not found"]
    try:
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [f"{manifest_path}: cannot parse TOML: {exc}"]

    project = data.get("project")
    if not isinstance(project, dict):
        return [f"{manifest_path}: missing [project] table"]
    violations: list[str] = []
    deps = project.get("dependencies", [])
    if not isinstance(deps, list) or len(deps) > 0:
        violations.append(f"{manifest_path}: project.dependencies must be empty (standard library only)")
    dynamic = project.get("dynamic", [])
    if isinstance(dynamic, list):
        for field in ("dependencies", "optional-dependencies"):
            if field in dynamic:
                violations.append(f"{manifest_path}: project.dynamic may not declare '{field}'")
    else:
        violations.append(f"{manifest_path}: project.dynamic must be a list")
    optional = project.get("optional-dependencies")
    if optional is not None:
        if not isinstance(optional, dict) or any(not isinstance(v, list) or len(v) > 0 for v in optional.values()):
            violations.append(f"{manifest_path}: project.optional-dependencies must be empty")
    return violations


def check_lock_file(lock_path: Path, lock_input_path: Path | None = None) -> list[str]:
    """Return violations for lock entries missing exact versions or hashes, or stale relative to lock_input_path."""
    if not lock_path.is_file():
        return [f"{lock_path}: lock file not found"]

    entries = _logical_lines(lock_path.read_text(encoding="utf-8"))
    if not entries:
        return [f"{lock_path}: lock file has no package entries"]

    violations: list[str] = []
    locked_pins: set[tuple[str, str]] = set()

    for lineno, entry in entries:
        before_comment = entry.split(" #", 1)[0].strip()
        tokens = before_comment.split()
        hashes = [tok for tok in tokens if tok.startswith("--hash=")]
        non_hash = [tok for tok in tokens if not tok.startswith("--hash=")]
        spec_text = " ".join(non_hash).split(";", 1)[0].strip()

        pin_match = _EXACT_PIN_RE.match(spec_text)
        if pin_match is None:
            violations.append(f"{lock_path}:{lineno}: lock entry does not pin an exact version")
        else:
            locked_pins.add((_normalize_name(pin_match.group(1)), pin_match.group(2)))

        if not hashes or not all(_HASH_RE.match(h) for h in hashes):
            violations.append(f"{lock_path}:{lineno}: lock entry is missing a valid sha256 hash")

    if lock_input_path is not None and lock_input_path.is_file():
        for lineno, entry in _logical_lines(lock_input_path.read_text(encoding="utf-8")):
            spec = entry.split("#", 1)[0].split(";", 1)[0].strip()
            match = _EXACT_PIN_RE.match(spec)
            if match is None:
                violations.append(f"{lock_input_path}:{lineno}: requirement must pin an exact version")
                continue
            key = (_normalize_name(match.group(1)), match.group(2))
            if key not in locked_pins:
                violations.append(
                    f"{lock_input_path}:{lineno}: {match.group(1)}=={match.group(2)} missing from {lock_path.name}"
                )
    return violations


def _git_changed_files(repo_root: Path, base_ref: str) -> set[str]:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise ValueError("git executable not found on PATH")
    result = subprocess.run(  # noqa: S603 -- fixed git binary with list arguments and timeout
        [git_bin, "diff", "--name-only", f"{base_ref}...HEAD"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        raise ValueError(f"git diff failed for base '{base_ref}': {result.stderr.strip()}")
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def check_dependencies(
    repo_root: Path,
    *,
    changed_files: set[str] | None = None,
    policy_path: Path | None = None,
) -> list[str]:
    """Run manifest, lock-file, and lock-regeneration checks configured in policy.json."""
    resolved_policy = policy_path if policy_path is not None else repo_root / _DEFAULT_POLICY
    if not resolved_policy.is_file():
        return [f"policy file not found: {resolved_policy}"]
    try:
        data = json.loads(resolved_policy.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"cannot read policy file {resolved_policy}: {exc}"]

    deps_cfg = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(deps_cfg, dict):
        return [f"policy {resolved_policy} is missing dependencies section"]

    required_keys = ("manifest", "lock_input", "lock_file")
    missing_keys = [k for k in required_keys if not isinstance(deps_cfg.get(k), str) or not deps_cfg.get(k)]
    if missing_keys:
        return [f"policy {resolved_policy} dependencies section missing required key(s): {', '.join(missing_keys)}"]
    manifest_rel = str(deps_cfg["manifest"])
    lock_input_rel = str(deps_cfg["lock_input"])
    lock_file_rel = str(deps_cfg["lock_file"])

    violations = check_manifest_dependencies(repo_root / manifest_rel)
    violations.extend(check_lock_file(repo_root / lock_file_rel, repo_root / lock_input_rel))

    if changed_files is not None and lock_input_rel in changed_files and lock_file_rel not in changed_files:
        violations.append(f"{lock_input_rel} changed without regenerating {lock_file_rel}")
    return violations


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for checking runtime dependencies and hashed dev lock files."""
    parser = argparse.ArgumentParser(description="Check pyproject.toml dependencies and requirements-dev.lock.")
    parser.add_argument("--root", type=Path, default=Path("."), help="Repository root directory.")
    parser.add_argument("--policy", type=Path, default=None, help="Path to review-gate policy.json.")
    parser.add_argument("--base", type=str, default=None, help="Git base ref to detect changed lock input.")
    args = parser.parse_args(argv)

    changed: set[str] | None = None
    if args.base:
        try:
            changed = _git_changed_files(args.root, args.base)
        except ValueError as exc:
            print(str(exc))
            return 1

    violations = check_dependencies(args.root, changed_files=changed, policy_path=args.policy)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

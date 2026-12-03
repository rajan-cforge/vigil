from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

_DEFAULT_POLICY = Path(".github/review-gate/policy.json")


def count_changed_lines(
    numstat_output: str, exclude_prefixes: list[str], exclude_files: list[str]
) -> tuple[int, dict[str, int]]:
    """Sum added and deleted lines per non-excluded file from git diff --numstat output."""
    excluded_exact = set(exclude_files)
    per_file: dict[str, int] = {}
    total = 0

    for raw in numstat_output.splitlines():
        if not raw.strip():
            continue
        parts = raw.split("\t")
        if len(parts) != 3:
            raise ValueError(f"malformed git numstat line (expected 3 tab-separated fields, got {len(parts)})")
        added_str, deleted_str, path = parts
        if path in excluded_exact or any(path.startswith(prefix) for prefix in exclude_prefixes):
            continue
        if added_str == "-" and deleted_str == "-":
            continue
        try:
            count = int(added_str) + int(deleted_str)
        except ValueError as exc:
            raise ValueError(f"invalid numstat counts for {path}") from exc
        per_file[path] = per_file.get(path, 0) + count
        total += count
    return total, per_file


def has_approval(
    reviews: list[dict[str, object]], *, marker: str, approvers: list[str], author: str, head_sha: str
) -> tuple[bool, str | None]:
    """Evaluate GitHub PR reviews using the exact rule in .github/review-gate/approval.jq."""
    if not head_sha:
        return False, None
    listed = {name.lower() for name in approvers}
    by_author = author.lower()

    latest_by_user: dict[str, dict[str, object]] = {}
    for review in reviews:
        if not isinstance(review, dict):
            continue
        user = review.get("user")
        login = user.get("login") if isinstance(user, dict) else None
        if not isinstance(login, str) or not login or review.get("state") == "PENDING":
            continue
        latest_by_user[login.lower()] = review

    for login_lower, review in latest_by_user.items():
        if review.get("state") != "APPROVED" or review.get("commit_id") != head_sha:
            continue
        if login_lower == by_author or login_lower not in listed:
            continue
        body = review.get("body")
        if marker in (body if isinstance(body, str) else "").split():
            user = review.get("user")
            original = user.get("login") if isinstance(user, dict) else None
            return True, original if isinstance(original, str) else login_lower
    return False, None


def check_size(
    numstat_output: str,
    policy: dict[str, object],
    *,
    reviews: list[dict[str, object]] | None = None,
    author: str = "",
    head_sha: str = "",
) -> list[str]:
    """Return violations if counted changed lines exceed policy limits without valid approval."""
    cfg = policy.get("changed_lines")
    if not isinstance(cfg, dict):
        return ["policy is missing changed_lines configuration"]

    limit = int(cfg.get("limit", 400))
    hard_ceiling = int(cfg.get("hard_ceiling", 800))
    exclude_prefixes = [str(p) for p in cfg.get("exclude_prefixes", [])]
    exclude_files = [str(f) for f in cfg.get("exclude_files", [])]
    marker = str(cfg.get("exception_marker", "review-gate/size-exception"))
    approvers = [str(a) for a in policy.get("approvers", [])]

    try:
        total, _ = count_changed_lines(numstat_output, exclude_prefixes, exclude_files)
    except ValueError as exc:
        return [str(exc)]

    if total <= limit:
        return []
    if total > hard_ceiling:
        return [f"changed lines ({total}) exceed hard ceiling ({hard_ceiling}); split the pull request"]

    granted, _ = has_approval(reviews or [], marker=marker, approvers=approvers, author=author, head_sha=head_sha)
    if granted:
        return []
    return [f"changed lines ({total}) exceed limit ({limit}) without head-commit approval naming '{marker}'"]


def _git_numstat(repo_root: Path, base_ref: str) -> str:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise ValueError("git executable not found on PATH")
    result = subprocess.run(  # noqa: S603 -- fixed git binary with list arguments and timeout
        [git_bin, "diff", "--numstat", "--no-renames", f"{base_ref}...HEAD"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        raise ValueError(f"git diff failed for base '{base_ref}': {result.stderr.strip()}")
    return result.stdout


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for enforcing the pull request changed-line limit."""
    parser = argparse.ArgumentParser(description="Check changed lines outside tests/ and lock file.")
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--policy", type=Path, default=_DEFAULT_POLICY)
    parser.add_argument("--base", type=str, default=None)
    parser.add_argument("--numstat-file", type=Path, default=None)
    parser.add_argument("--reviews-file", type=Path, default=None)
    parser.add_argument("--author", type=str, default="")
    parser.add_argument("--head", type=str, default="")
    args = parser.parse_args(argv)

    if args.numstat_file is None and not args.base:
        return 0
    try:
        policy = json.loads(args.policy.read_text(encoding="utf-8"))
        numstat = (
            args.numstat_file.read_text(encoding="utf-8")
            if args.numstat_file is not None
            else _git_numstat(args.root, args.base)
        )
        reviews = json.loads(args.reviews_file.read_text(encoding="utf-8")) if args.reviews_file is not None else []
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(str(exc))
        return 1

    violations = check_size(numstat, policy, reviews=reviews, author=args.author, head_sha=args.head)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

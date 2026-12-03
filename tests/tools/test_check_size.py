from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.check_size import check_size, count_changed_lines, has_approval, main

_HEAD = "1" * 40


def _policy(approvers: list[str] | None = None) -> dict[str, object]:
    return {
        "approvers": approvers if approvers is not None else ["owner"],
        "changed_lines": {
            "limit": 400,
            "hard_ceiling": 800,
            "exclude_prefixes": ["tests/"],
            "exclude_files": ["requirements-dev.lock"],
            "exception_marker": "review-gate/size-exception",
        },
    }


@pytest.mark.happy
def test_count_changed_lines_sums_counted_files_and_excludes_tests_and_lock() -> None:
    numstat = (
        "120\t30\tsrc/vigil/mod.py\n"
        "50\t10\tdocs/notes.md\n"
        "500\t200\ttests/test_mod.py\n"
        "400\t0\trequirements-dev.lock\n"
        "-\t-\tassets/logo.png\n"
    )
    total, per_file = count_changed_lines(numstat, ["tests/"], ["requirements-dev.lock"])
    assert total == 210
    assert per_file == {"src/vigil/mod.py": 150, "docs/notes.md": 60}


@pytest.mark.unhappy
def test_count_changed_lines_rejects_malformed_line() -> None:
    with pytest.raises(ValueError, match="numstat"):
        count_changed_lines("not-a-numstat-line\n", ["tests/"], [])


@pytest.mark.happy
def test_has_approval_grants_for_latest_owner_approval_on_head_commit() -> None:
    reviews: list[dict[str, object]] = [
        {
            "state": "CHANGES_REQUESTED",
            "commit_id": _HEAD,
            "user": {"login": "Owner"},
            "body": "fix first",
        },
        {
            "state": "APPROVED",
            "commit_id": _HEAD,
            "user": {"login": "Owner"},
            "body": "Looks good review-gate/size-exception",
        },
        {
            "state": "PENDING",
            "commit_id": _HEAD,
            "user": {"login": "Owner"},
            "body": "draft comment",
        },
    ]
    granted, approver = has_approval(
        reviews,
        marker="review-gate/size-exception",
        approvers=["owner"],
        author="bot-agent",
        head_sha=_HEAD,
    )
    assert granted is True
    assert approver == "Owner"


@pytest.mark.unhappy
def test_has_approval_rejects_self_stale_superseded_or_unlisted() -> None:
    other_sha = "2" * 40
    reviews: list[dict[str, object]] = [
        # Author cannot self-approve
        {"state": "APPROVED", "commit_id": _HEAD, "user": {"login": "owner"}, "body": "review-gate/size-exception"},
        # Stale commit
        {
            "state": "APPROVED",
            "commit_id": other_sha,
            "user": {"login": "reviewer1"},
            "body": "review-gate/size-exception",
        },
        # Unlisted approver
        {"state": "APPROVED", "commit_id": _HEAD, "user": {"login": "stranger"}, "body": "review-gate/size-exception"},
        # Approved then superseded by COMMENTED without approval
        {"state": "APPROVED", "commit_id": _HEAD, "user": {"login": "reviewer2"}, "body": "review-gate/size-exception"},
        {"state": "CHANGES_REQUESTED", "commit_id": _HEAD, "user": {"login": "reviewer2"}, "body": "wait"},
    ]
    granted, approver = has_approval(
        reviews,
        marker="review-gate/size-exception",
        approvers=["owner", "reviewer1", "reviewer2"],
        author="owner",
        head_sha=_HEAD,
    )
    assert granted is False
    assert approver is None


@pytest.mark.happy
def test_check_size_passes_under_limit_and_with_valid_exception() -> None:
    policy = _policy(["owner"])
    assert check_size("300\t100\tsrc/vigil/a.py\n", policy) == []

    reviews: list[dict[str, object]] = [
        {"state": "APPROVED", "commit_id": _HEAD, "user": {"login": "owner"}, "body": "review-gate/size-exception"}
    ]
    assert check_size("600\t0\tsrc/vigil/a.py\n", policy, reviews=reviews, author="agent", head_sha=_HEAD) == []


@pytest.mark.unhappy
def test_check_size_fails_above_limit_without_exception_and_above_ceiling_always() -> None:
    policy = _policy(["owner"])
    violations = check_size("401\t0\tsrc/vigil/a.py\n", policy, reviews=[], author="agent", head_sha=_HEAD)
    assert len(violations) == 1
    assert "401" in violations[0]

    reviews: list[dict[str, object]] = [
        {"state": "APPROVED", "commit_id": _HEAD, "user": {"login": "owner"}, "body": "review-gate/size-exception"}
    ]
    ceiling_violations = check_size("801\t0\tsrc/vigil/a.py\n", policy, reviews=reviews, author="agent", head_sha=_HEAD)
    assert len(ceiling_violations) == 1
    assert "800" in ceiling_violations[0]


@pytest.mark.happy
def test_main_returns_zero_for_numstat_under_limit(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(_policy()), encoding="utf-8")
    numstat_file = tmp_path / "numstat.txt"
    numstat_file.write_text("150\t20\ttools/a.py\n500\t0\ttests/test_a.py\n", encoding="utf-8")
    assert main(["--policy", str(policy_file), "--numstat-file", str(numstat_file)]) == 0


@pytest.mark.unhappy
def test_main_returns_one_when_over_limit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(_policy()), encoding="utf-8")
    numstat_file = tmp_path / "numstat.txt"
    numstat_file.write_text("450\t0\ttools/a.py\n", encoding="utf-8")
    rc = main(["--policy", str(policy_file), "--numstat-file", str(numstat_file)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "450" in captured.out

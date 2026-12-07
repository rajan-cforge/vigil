from __future__ import annotations

import builtins
import json
import os
from pathlib import Path

import pytest

from tests.record.spec import example
from vigil.readers.credentials import read_credentials_in_reach
from vigil.record import validate_line

_FIELD = "credentials.in_reach"


def _answers(home: Path | None) -> dict[str, object]:
    return read_credentials_in_reach(home)[_FIELD]


def _file(path: Path, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"fixture payload")
    path.chmod(mode)
    return path


def _partial(entries: list[dict[str, object]], *missing: str) -> dict[str, object]:
    return {
        "value": entries,
        "strength": "exact",
        "basis": ["file-metadata"],
        "coverage": "partial",
        "missing": sorted({"no-reader", *missing}),
    }


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


@pytest.mark.happy
def test_read_credentials_in_reach_counts_documented_login_files_by_mode(tmp_path, monkeypatch):
    _file(tmp_path / ".codex" / "auth.json")
    large_file = _file(tmp_path / ".gemini" / "mcp-oauth-tokens.json", 0o640)
    with large_file.open("r+b") as fixture:
        fixture.truncate(32 * 1024 * 1024)
    _file(tmp_path / ".codex" / "unlisted.json")

    def blocked(*args, **kwargs):
        pytest.fail("credential payload was opened")

    with monkeypatch.context() as guard:
        guard.setattr(Path, "open", blocked)
        guard.setattr(builtins, "open", blocked)
        guard.setattr(os, "open", blocked)
        answer = _answers(tmp_path)

    assert answer == _partial(
        [
            {"kind": "agent-login-file", "count": 1, "protection": "owner-only-file"},
            {"kind": "agent-login-file", "count": 1, "protection": "plain-file"},
        ],
    )


@pytest.mark.happy
def test_read_credentials_in_reach_groups_login_files_of_same_protection(tmp_path):
    _file(tmp_path / ".codex" / "auth.json")
    _file(tmp_path / ".gemini" / "mcp-oauth-tokens.json")

    assert _answers(tmp_path) == _partial(
        [
            {"kind": "agent-login-file", "count": 2, "protection": "owner-only-file"},
        ]
    )


@pytest.mark.happy
def test_read_credentials_in_reach_counts_hard_linked_login_files_once(tmp_path):
    file = _file(tmp_path / ".codex" / "auth.json")
    alias = tmp_path / ".gemini" / "mcp-oauth-tokens.json"
    alias.parent.mkdir()
    alias.hardlink_to(file)

    assert _answers(tmp_path) == _partial(
        [{"kind": "agent-login-file", "count": 1, "protection": "owner-only-file"}],
    )


@pytest.mark.happy
def test_read_credentials_in_reach_answers_validate_as_record_fields(tmp_path):
    _file(tmp_path / ".codex" / "auth.json")
    record = example(1)
    record["credentials"]["in_reach"] = _answers(tmp_path)

    assert validate_line(json.dumps(record), known_server_names={"browser-driver"}) == []


@pytest.mark.happy
@pytest.mark.parametrize("home_exists", [False, True])
def test_read_credentials_in_reach_records_absence_only_at_examined_locations(tmp_path, home_exists):
    home = tmp_path / "fixture-home"
    if home_exists:
        home.mkdir()
        (home / ".codex").mkdir()

    assert _answers(home) == _partial([])


@pytest.mark.unhappy
def test_read_credentials_in_reach_with_no_candidate_locations():
    assert _answers(None) == _unknown("not-looked-at")


@pytest.mark.unhappy
@pytest.mark.parametrize("entry_type", ["directory", "link", "blocked"])
def test_read_credentials_in_reach_reports_unreadable_or_skipped_files(tmp_path, monkeypatch, entry_type):
    candidate = tmp_path / ".codex" / "auth.json"
    candidate.parent.mkdir()
    reason = "unreadable"
    if entry_type == "directory":
        candidate.mkdir()
    elif entry_type == "link":
        candidate.symlink_to(_file(tmp_path / "invented-target"))
        reason = "not-looked-at"
    else:
        lstat = Path.lstat

        def blocked(path: Path):
            if path == candidate:
                raise PermissionError("invented filesystem diagnostic")
            return lstat(path)

        monkeypatch.setattr(Path, "lstat", blocked)

    assert _answers(tmp_path) == _partial([], reason)


@pytest.mark.unhappy
@pytest.mark.parametrize("failed", [False, True])
def test_read_credentials_in_reach_keeps_other_finds_after_a_gap(tmp_path, failed):
    _file(tmp_path / ".gemini" / "mcp-oauth-tokens.json")
    if failed:
        (tmp_path / ".codex" / "auth.json").mkdir(parents=True)
    reasons = ("unreadable",) if failed else ()

    assert _answers(tmp_path) == _partial(
        [{"kind": "agent-login-file", "count": 1, "protection": "owner-only-file"}],
        *reasons,
    )


@pytest.mark.unhappy
def test_read_credentials_in_reach_does_not_traverse_linked_login_directory(tmp_path, monkeypatch):
    _file(tmp_path / "different-folder" / "auth.json")
    alias = tmp_path / ".codex"
    alias.symlink_to(tmp_path / "different-folder", target_is_directory=True)
    lstat = Path.lstat

    def checked(path: Path):
        if path == alias / "auth.json":
            pytest.fail("linked directory was traversed")
        return lstat(path)

    monkeypatch.setattr(Path, "lstat", checked)
    assert _answers(tmp_path) == _partial([], "not-looked-at")


@pytest.mark.unhappy
def test_read_credentials_in_reach_reports_unknown_for_a_linked_home(tmp_path):
    home = tmp_path / "invented-linked-home"
    home.symlink_to(tmp_path / "invented-target", target_is_directory=True)

    assert _answers(home) == _unknown("not-looked-at")


@pytest.mark.unhappy
@pytest.mark.parametrize("kind", ["regular-file", "relative", "embedded-null"])
def test_read_credentials_in_reach_reports_unknown_when_all_candidates_fail(tmp_path, kind):
    if kind == "regular-file":
        bad_home = _file(tmp_path / "invented-home-file")
    elif kind == "relative":
        bad_home = Path("invented-relative-location")
    else:
        bad_home = tmp_path / "invented\x00location"
    assert _answers(bad_home) == _unknown("unreadable")


@pytest.mark.happy
def test_read_developer_credentials_in_reach_counts_locations_in_order_without_opening(tmp_path, monkeypatch):
    from vigil.readers.credentials import read_developer_credentials_in_reach

    for relative in (
        ".aws/credentials",
        ".aws/config",
        ".config/gh/hosts.yml",
        ".kube/config",
        ".docker/config.json",
        ".npmrc",
        ".netrc",
        ".pypirc",
    ):
        _file(tmp_path / relative, 0o644 if relative == ".netrc" else 0o600)
    (tmp_path / ".config/gcloud").mkdir(mode=0o700)
    _file(tmp_path / ".codex/auth.json")

    def blocked(*args, **kwargs):
        pytest.fail("credential contents were opened")

    monkeypatch.setattr(Path, "open", blocked)
    monkeypatch.setattr(builtins, "open", blocked)
    monkeypatch.setattr(os, "open", blocked)
    answer = read_developer_credentials_in_reach(tmp_path)[_FIELD]
    assert answer["value"] == [
        {"kind": "aws-long-lived-key", "count": 1, "protection": "owner-only-file"},
        {"kind": "other", "count": 1, "protection": "owner-only-file"},
        {"kind": "gcloud-config", "count": 1, "protection": _unknown("cannot-be-known-from-disk")},
        {"kind": "github-cli-login", "count": 1, "protection": "owner-only-file"},
        {"kind": "kube-context", "count": 1, "protection": "owner-only-file"},
        {"kind": "docker-login", "count": 1, "protection": "owner-only-file"},
        {"kind": "package-registry-token", "count": 2, "protection": "owner-only-file"},
        {"kind": "netrc-entry", "count": 1, "protection": "plain-file"},
    ]
    assert answer["strength"] == "likely"
    assert "cannot-be-known-from-disk" in answer["missing"]
    record = example(1)
    record["credentials"]["in_reach"] = answer
    assert validate_line(json.dumps(record), known_server_names={"browser-driver"}) == []


@pytest.mark.unhappy
def test_read_developer_credentials_in_reach_keeps_gaps_and_never_follows_links(tmp_path, monkeypatch):
    from vigil.readers.credentials import read_developer_credentials_in_reach

    (tmp_path / ".aws").symlink_to(tmp_path / "invented", target_is_directory=True)
    (tmp_path / ".docker").mkdir()
    (tmp_path / ".docker/config.json").mkdir()
    _file(tmp_path / ".netrc")
    lstat = Path.lstat

    def guarded(path):
        if path.parent.name == ".aws":
            pytest.fail("credential inventory followed a directory symlink")
        return lstat(path)

    monkeypatch.setattr(Path, "lstat", guarded)
    answer = read_developer_credentials_in_reach(tmp_path)[_FIELD]
    assert answer["value"] == [{"kind": "netrc-entry", "count": 1, "protection": "owner-only-file"}]
    assert answer["missing"] == ["cannot-be-known-from-disk", "not-looked-at", "unreadable"]
    assert "invented" not in repr(answer)
    assert read_developer_credentials_in_reach(None)[_FIELD] == _unknown("not-looked-at")


@pytest.mark.happy
def test_read_agent_login_in_reach_attributes_each_file_to_its_owner(tmp_path):
    from vigil.readers.credentials import read_agent_login_in_reach

    _file(tmp_path / ".codex/auth.json")
    _file(tmp_path / ".gemini/mcp-oauth-tokens.json", 0o644)
    for agent_id, protection in (("codex-cli", "owner-only-file"), ("gemini-cli", "plain-file")):
        answer = read_agent_login_in_reach(tmp_path, agent_id)[_FIELD]
        assert answer["value"] == [{"kind": "agent-login-file", "count": 1, "protection": protection}]
    assert read_agent_login_in_reach(tmp_path, "chatgpt-desktop")[_FIELD] == _unknown("no-reader")
    assert read_agent_login_in_reach(tmp_path, "claude-code")[_FIELD] == _unknown("no-reader")


@pytest.mark.unhappy
def test_read_agent_login_in_reach_reports_an_unreadable_owner_file(tmp_path):
    from vigil.readers.credentials import read_agent_login_in_reach

    (tmp_path / ".codex/auth.json").mkdir(parents=True)
    assert read_agent_login_in_reach(tmp_path, "codex-cli")[_FIELD] == _unknown("unreadable")
    assert read_agent_login_in_reach(tmp_path, "gemini-cli")[_FIELD]["value"] == []


@pytest.mark.happy
def test_read_developer_credentials_in_reach_deduplicates_package_file_aliases(tmp_path):
    from vigil.readers.credentials import read_developer_credentials_in_reach

    package = _file(tmp_path / ".npmrc")
    (tmp_path / ".pypirc").hardlink_to(package)
    answer = read_developer_credentials_in_reach(tmp_path)[_FIELD]
    assert answer["value"] == [{"kind": "package-registry-token", "count": 1, "protection": "owner-only-file"}]


@pytest.mark.happy
@pytest.mark.parametrize("home_exists", [False, True])
def test_read_developer_credentials_in_reach_reports_examined_absence(tmp_path, home_exists):
    from vigil.readers.credentials import read_developer_credentials_in_reach

    home = tmp_path / "fixture-home"
    if home_exists:
        home.mkdir()
    answer = read_developer_credentials_in_reach(home)[_FIELD]
    assert (answer["value"], answer["coverage"]) == ([], "complete")


@pytest.mark.unhappy
@pytest.mark.parametrize("reason", ["not-looked-at", "unreadable"])
def test_read_developer_credentials_in_reach_reports_reason_when_all_locations_fail(tmp_path, monkeypatch, reason):
    from vigil.readers import credentials

    metadata = credentials._metadata

    def inaccessible(path, *, directory):
        return metadata(path, directory=directory) if path == tmp_path else (None, reason)

    monkeypatch.setattr(credentials, "_metadata", inaccessible)
    assert credentials.read_developer_credentials_in_reach(tmp_path)[_FIELD] == _unknown(reason)
    assert credentials.read_developer_credentials_in_reach(Path("relative"))[_FIELD] == _unknown(reason)


@pytest.mark.unhappy
def test_read_agent_login_in_reach_handles_unavailable_and_missing_root(tmp_path):
    from vigil.readers.credentials import read_agent_login_in_reach

    assert read_agent_login_in_reach(None, "codex-cli")[_FIELD] == _unknown("not-looked-at")
    assert read_agent_login_in_reach(Path("relative"), "codex-cli")[_FIELD] == _unknown("unreadable")
    answer = read_agent_login_in_reach(tmp_path / "missing", "codex-cli")[_FIELD]
    assert (answer["value"], answer["coverage"]) == ([], "complete")

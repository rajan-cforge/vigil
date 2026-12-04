from __future__ import annotations

import builtins
import os
from pathlib import Path

import pytest

from vigil.readers.credentials import read_credentials_in_reach

_FIELD = "credentials.in_reach"


def _answers(home: Path | None, *, keys: tuple[Path, ...] | None = None) -> dict[str, object]:
    return read_credentials_in_reach(home, ssh_private_keys=keys)[_FIELD]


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
    _file(tmp_path / ".gemini" / "mcp-oauth-tokens.json", 0o640)
    _file(tmp_path / ".codex" / "unlisted.json")

    def blocked(*args, **kwargs):
        pytest.fail("credential payload was opened")

    with monkeypatch.context() as guard:
        guard.setattr(Path, "open", blocked)
        guard.setattr(builtins, "open", blocked)
        guard.setattr(os, "open", blocked)
        answer = _answers(tmp_path, keys=())

    assert answer == _partial(
        [
            {"kind": "agent-login-file", "count": 1, "protection": "owner-only-file"},
            {"kind": "agent-login-file", "count": 1, "protection": "plain-file"},
        ],
    )


@pytest.mark.happy
def test_read_credentials_in_reach_keeps_ssh_details_unknown_and_counts_once(tmp_path):
    key = _file(tmp_path / "invented-key-name")
    alias = tmp_path / "invented-second-name"
    alias.hardlink_to(key)

    assert _answers(None, keys=(key, key, alias, tmp_path / "absent")) == _partial(
        [
            {
                "kind": "ssh-private-key",
                "count": 1,
                "protection": _unknown("not-looked-at"),
                "loaded_in_agent": _unknown("not-looked-at"),
            }
        ],
        "not-looked-at",
    )


@pytest.mark.happy
@pytest.mark.parametrize("home_exists", [False, True])
def test_read_credentials_in_reach_records_absence_only_at_examined_locations(tmp_path, home_exists):
    home = tmp_path / "fixture-home"
    if home_exists:
        home.mkdir()
        (home / ".codex").mkdir()

    assert _answers(home, keys=()) == _partial([])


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

    assert _answers(tmp_path) == _partial([], "not-looked-at", reason)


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
    assert _answers(tmp_path, keys=()) == _partial([], "not-looked-at")


@pytest.mark.unhappy
def test_read_credentials_in_reach_reports_unknown_when_all_candidates_fail(tmp_path):
    bad_home = _file(tmp_path / "invented-home-file")
    assert _answers(bad_home) == _unknown("unreadable")

"""Grok Build desktop's activity from its conversation headers (PLAN item 3; OBS-D18, OBS-D22): the composerHeaders
table in User/globalStorage/state.vscdb, read through readers/_sqlite.py for the createdAt and lastUpdatedAt columns
only. The value column, which holds the conversation, is never selected. Databases are made here with invented rows;
the times are integer milliseconds since 1970, which the owner's digit count confirmed."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vigil.readers import _sqlite
from vigil.readers.grok_build_desktop import default_grok_build_desktop_state_path, read_grok_build_desktop_activity
from vigil.record import validate_line

NOW = datetime(2026, 12, 10, 19, 0, 0, tzinfo=UTC)
_NOW_MS = 1796929200000
_DAY_MS = 86_400_000
MARKER = "INVENTED_CONVERSATION_TEXT_3"
_LIKELY = {"strength": "likely", "basis": ["transcript"]}
_CLI = ["no-reader"]
"""The agent transcripts under ~/.cursor/projects are not read here (OBS-D18), so day counts are partial."""


def _state(path: Path, rows: list[tuple[object, object]], *, table: str = "composerHeaders") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.execute(
        f"CREATE TABLE {table} (composerId TEXT, workspaceId TEXT, createdAt, lastUpdatedAt, isArchived, "
        "isSubagent, recency, checkpointAt, value, subagentTypeName)"
    )
    connection.executemany(
        f"INSERT INTO {table} (composerId, createdAt, lastUpdatedAt, value) VALUES (?, ?, ?, ?)",  # noqa: S608
        [(f"c{index}", created, updated, MARKER) for index, (created, updated) in enumerate(rows)],
    )
    connection.commit()
    connection.close()
    return path


@pytest.mark.happy
def test_default_grok_build_desktop_state_path_is_the_global_store(tmp_path: Path) -> None:
    expected = tmp_path / "Library/Application Support/Cursor/User/globalStorage/state.vscdb"
    assert default_grok_build_desktop_state_path(tmp_path) == expected


@pytest.mark.unhappy
def test_default_grok_build_desktop_state_path_refuses_a_home_that_is_not_a_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_grok_build_desktop_state_path("home")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_grok_build_desktop_activity_dates_each_conversation_by_its_two_times(tmp_path: Path) -> None:
    path = _state(
        tmp_path / "state.vscdb",
        [
            (_NOW_MS - 3 * _DAY_MS, _NOW_MS - 1_000),
            (_NOW_MS - 20 * _DAY_MS, _NOW_MS - 19 * _DAY_MS),
            (_NOW_MS - 3 * _DAY_MS + 60_000, None),
        ],
    )
    answers = read_grok_build_desktop_activity(path, observed_at=NOW)
    partial = {**_LIKELY, "coverage": "partial", "missing": _CLI}
    assert answers["activity.active_days"] == {"value": 2, **partial}
    assert answers["run.last_active_at"] == {"value": "2026-12-10T18:59:59Z", **partial}
    assert answers["run.ever_used"] == {"value": "yes", **_LIKELY}
    assert MARKER not in json.dumps(answers)


@pytest.mark.happy
def test_read_grok_build_desktop_activity_selects_no_value_column(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every statement the reader runs is traced: each is a SELECT of named columns, and none names value."""
    statements: list[str] = []
    real_connect = sqlite3.connect

    def traced(*args: object, **kwargs: object) -> sqlite3.Connection:
        connection = real_connect(*args, **kwargs)  # type: ignore[arg-type]
        connection.set_trace_callback(statements.append)
        return connection

    path = _state(tmp_path / "state.vscdb", [(_NOW_MS - 1_000, _NOW_MS - 500)])
    monkeypatch.setattr(_sqlite.sqlite3, "connect", traced)
    answers = read_grok_build_desktop_activity(path, observed_at=NOW)
    assert answers["run.ever_used"]["value"] == "yes"
    selects = [s for s in statements if s.lstrip().upper().startswith("SELECT")]
    assert selects, statements
    assert all("value" not in s.lower() and "*" not in s for s in statements), statements


@pytest.mark.unhappy
def test_read_grok_build_desktop_activity_with_no_conversation_leaves_use_to_the_unread_cli_transcripts(
    tmp_path: Path,
) -> None:
    """No store, or a store with no conversation headers: no active day in the headers, but use and the last-active
    time are unknown with no-reader, since the CLI's unread transcripts under ~/.cursor/projects could hold either."""
    for path in (tmp_path / "absent.vscdb", _state(tmp_path / "empty.vscdb", [])):
        answers = read_grok_build_desktop_activity(path, observed_at=NOW)
        assert answers["activity.active_days"] == {"value": 0, **_LIKELY, "coverage": "partial", "missing": _CLI}
        assert answers["run.ever_used"] == {"value": None, "strength": "unknown", "reason": "no-reader"}
        assert answers["run.last_active_at"] == {"value": None, "strength": "unknown", "reason": "no-reader"}


@pytest.mark.unhappy
def test_read_grok_build_desktop_activity_with_undated_headers_says_used_and_last_active_unknown(
    tmp_path: Path,
) -> None:
    """A header row with no times is still a conversation: used yes; last active unknown with no-reader."""
    answers = read_grok_build_desktop_activity(_state(tmp_path / "state.vscdb", [(None, None)]), observed_at=NOW)
    assert answers["run.ever_used"] == {"value": "yes", **_LIKELY}
    assert answers["run.last_active_at"] == {"value": None, "strength": "unknown", "reason": "no-reader"}


@pytest.mark.unhappy
@pytest.mark.parametrize("bad", ["2026-12-10T00:00:00Z", 1796929200, 1.5, b"\x01", 2**62])
def test_read_grok_build_desktop_activity_reads_a_time_it_cannot_date_as_an_unreadable_gap(
    tmp_path: Path, bad: object
) -> None:
    path = _state(tmp_path / "state.vscdb", [(_NOW_MS - _DAY_MS, _NOW_MS - _DAY_MS), (bad, None)])
    answers = read_grok_build_desktop_activity(path, observed_at=NOW)
    assert answers["activity.active_days"]["value"] == 1
    assert answers["activity.active_days"]["missing"] == ["no-reader", "unreadable"]
    assert answers["run.last_active_at"]["missing"] == ["no-reader", "unreadable"]


@pytest.mark.unhappy
def test_read_grok_build_desktop_activity_keeps_the_reason_when_no_time_dates(tmp_path: Path) -> None:
    """Conversation headers exist, so it was used; with no time that can be dated, last active is unreadable."""
    path = _state(tmp_path / "state.vscdb", [(True, "soon")])
    answers = read_grok_build_desktop_activity(path, observed_at=NOW)
    assert answers["run.ever_used"] == {"value": "yes", **_LIKELY}
    assert answers["run.last_active_at"] == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
def test_read_grok_build_desktop_activity_says_why_when_the_store_cannot_be_read(tmp_path: Path) -> None:
    """A store that is a link, not a database, or without the table leaves all three unknown with the reason."""
    real = _state(tmp_path / "real.vscdb", [(_NOW_MS, _NOW_MS)])
    (tmp_path / "linked.vscdb").symlink_to(real)
    (tmp_path / "text.vscdb").write_text(MARKER * 200, encoding="utf-8")
    other = _state(tmp_path / "other.vscdb", [(_NOW_MS, _NOW_MS)], table="otherHeaders")
    for name, reason in (("linked.vscdb", "not-looked-at"), ("text.vscdb", "unreadable"), (other.name, "unreadable")):
        answers = read_grok_build_desktop_activity(tmp_path / name, observed_at=NOW)
        for field in ("activity.active_days", "run.last_active_at", "run.ever_used"):
            assert answers[field] == {"value": None, "strength": "unknown", "reason": reason}, (name, field)


@pytest.mark.unhappy
def test_read_grok_build_desktop_activity_names_the_write_ahead_log_it_does_not_read(tmp_path: Path) -> None:
    """The immutable read skips a WAL's newer pages: answers from the database are kept, partial, not looked at."""
    path = _state(tmp_path / "state.vscdb", [(_NOW_MS - 1_000, _NOW_MS - 1_000)])
    (tmp_path / "state.vscdb-wal").write_bytes(b"INVENTED")
    answers = read_grok_build_desktop_activity(path, observed_at=NOW)
    assert answers["activity.active_days"]["missing"] == ["no-reader", "not-looked-at"]
    assert answers["run.last_active_at"]["missing"] == ["no-reader", "not-looked-at"]
    empty = _state(tmp_path / "empty" / "state.vscdb", [])
    (tmp_path / "empty" / "state.vscdb-wal").write_bytes(b"INVENTED")
    unseen = read_grok_build_desktop_activity(empty, observed_at=NOW)
    assert unseen["run.ever_used"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.happy
def test_read_grok_build_desktop_activity_answers_pass_the_record_validator(tmp_path: Path) -> None:
    from tests.record import spec

    path = _state(tmp_path / "state.vscdb", [(_NOW_MS - _DAY_MS, _NOW_MS - 5)])
    answers = read_grok_build_desktop_activity(path, observed_at=NOW)
    line = spec.example(1)
    del line["run"]["instances"]
    line["run"].pop("last_active_on", None)
    for field, answer in answers.items():
        node = line
        *parents, last = field.split(".")
        for key in parents:
            node = node.setdefault(key, {})
        node[last] = answer
    assert validate_line(json.dumps(line)) == []

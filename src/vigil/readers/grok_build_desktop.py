"""Grok Build desktop's activity from its conversation headers (OBS-D18, OBS-D22; the owner's shape pass, names only).

The app keeps one header row per conversation in the `composerHeaders` table of
`~/Library/Application Support/Cursor/User/globalStorage/state.vscdb`. Only its `createdAt` and `lastUpdatedAt`
columns are read, through readers/_sqlite.py; the `value` column, which holds the conversation, is never selected.
The times are taken as milliseconds since 1970, as Claude Desktop's are (OBS-D23); a value that does not date to 2001
or later is an unreadable gap, never a date. The answers are likely, as two times per conversation do not date its
every turn. The agent transcripts under `~/.cursor/projects` (OBS-D18) have no reader yet, so day counts and the
last-active time are partial with no-reader. A write-ahead log the immutable read cannot see is not looked at.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from vigil.readers._common import _unknown, iso_from_epoch_ms, window_activity
from vigil.readers._sqlite import read_columns, unread_wal

STATE_RELPATH = Path("Library/Application Support/Cursor/User/globalStorage/state.vscdb")
_TABLE = "composerHeaders"
_TIMES = ("createdAt", "lastUpdatedAt")
_FIELDS = ("activity.active_days", "run.last_active_at", "run.ever_used")
_CLI_TRANSCRIPTS = "no-reader"


def default_grok_build_desktop_state_path(home: Path) -> Path:
    """The app's global state store for home (OBS-D18)."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return home / STATE_RELPATH


def _answer(value: object, missing: set[str] | None = None) -> dict[str, object]:
    answer: dict[str, object] = {"value": value, "strength": "likely", "basis": ["transcript"]}
    return answer | ({"coverage": "partial", "missing": sorted(missing)} if missing else {})


def _dated(value: object) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return iso_from_epoch_ms(value)


def read_grok_build_desktop_activity(state_path: Path, *, observed_at: datetime) -> dict[str, object]:
    """Active days, last-active time and use from the conversation headers' two times."""
    status, rows = read_columns(state_path, _TABLE, _TIMES)
    if status not in ("ok", "missing"):
        return {field: _unknown(status) for field in _FIELDS}
    gaps: set[str] = set()
    wal = unread_wal(state_path)
    if wal is not None:
        gaps.add(wal)
    times: list[str] = []
    for row in rows or []:
        for value in row:
            if value is None:
                continue
            when = _dated(value)
            if when is None:
                gaps.add("unreadable")
            else:
                times.append(when)
    days, last = window_activity(times, observed_at)
    missing = gaps | {_CLI_TRANSCRIPTS}
    reason = "unreadable" if "unreadable" in gaps else min(gaps, default="cannot-be-known-from-disk")
    if rows:
        used = _answer("yes")
    elif gaps:
        used = _unknown(reason)
    else:
        used = _answer("no")
    return {
        "activity.active_days": _answer(days, missing),
        "run.last_active_at": _answer(last, missing) if last is not None else _unknown(reason),
        "run.ever_used": used,
    }

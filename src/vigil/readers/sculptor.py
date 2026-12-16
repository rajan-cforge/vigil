"""Sculptor's activity from its task file names alone (OBS-D20, OBS-D22; observed on the owner's Mac, names only).

Each task is `~/.sculptor/logs/tasks/tsk_<ULID>.json`; a ULID's first ten characters are its creation time in
milliseconds, in Crockford's base 32 (case-insensitive). No file is opened: a task file may not even parse (OBS-D22).
The answers are likely, as a name dates a task's creation, not its every action. Tool uses are not read.

Its permission answers come from the vendor's documentation by installed version (claims HL1); no file is read for them.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from datetime import datetime
from pathlib import Path

from vigil.readers._common import _release, _unknown, iso_from_epoch_ms, window_activity

TASKS_RELPATH = Path(".sculptor/logs/tasks")
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_FIELDS = ("activity.active_days", "run.last_active_at", "run.ever_used")

_FIRST_DOCUMENTED = (0, 42, 0)
"""Claims HL1: the first version whose documentation says its Claude Code harness approves every tool."""
_PERMISSIONS = ("bypass_available", "starting_mode", "sandbox", "widest_in_force")


def default_sculptor_tasks_dir(home: Path) -> Path:
    """Sculptor's task folder for home (OBS-D20)."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return home / TASKS_RELPATH


def _created(name: str) -> str | None:
    """The creation time a tsk_<ULID>.json name holds, or None when the ULID is not one."""
    ulid = name[len("tsk_") : -len(".json")].upper()
    if len(ulid) != 26 or any(char not in _CROCKFORD for char in ulid):
        return None
    ms = 0
    for char in ulid[:10]:
        ms = ms * 32 + _CROCKFORD.index(char)
    return iso_from_epoch_ms(ms)


def _answer(value: object, missing: set[str]) -> dict[str, object]:
    answer: dict[str, object] = {"value": value, "strength": "likely", "basis": ["file-metadata"]}
    return answer | ({"coverage": "partial", "missing": sorted(missing)} if missing else {})


def read_sculptor_tasks(
    task_files: Sequence[Path] | None, *, observed_at: datetime, listing_gaps: Collection[str] = ()
) -> dict[str, object]:
    """Active days, last-active time and use from the task names the caller listed, with what the listing missed."""
    if task_files is None:
        return {field: _unknown("not-looked-at") for field in _FIELDS}
    names = [path.name for path in task_files if path.name.startswith("tsk_") and path.name.endswith(".json")]
    gaps = set(listing_gaps)
    if not names and gaps:
        return {field: _unknown(gaps) for field in _FIELDS}
    times = [when for when in map(_created, names) if when is not None]
    if len(times) < len(names):
        gaps.add("unreadable")
    if names and not times:  # Only names that are not task ULIDs: no evidence of use either way.
        return {field: _unknown(gaps) for field in _FIELDS}
    days, last = window_activity(times, observed_at)
    last_active = _answer(last, gaps) if last is not None else _unknown("cannot-be-known-from-disk")
    return {
        "activity.active_days": _answer(days, gaps),
        "run.last_active_at": last_active,
        "run.ever_used": _answer("yes" if times else "no", set()),
    }


def read_sculptor_permissions(version: object, *, version_gaps: Collection[str] = ()) -> dict[str, object]:
    """Sculptor's permission answers for the installed version (claims HL1), with why discovery read no version."""
    release = _release(version)
    if release is None:
        reason = "unreadable" if "unreadable" in version_gaps else "cannot-be-known-from-disk"
        return {f"permissions.agent.{name}": _unknown(reason) for name in _PERMISSIONS}
    answers: dict[str, object] = {
        f"permissions.agent.{name}": _unknown("undocumented-by-vendor") for name in _PERMISSIONS
    }
    if release >= _FIRST_DOCUMENTED:
        # The Pi harness's mode is the gap, and no mode is wider; a sandbox of its own is not documented. The widest
        # configured group is computed from rule sets, and Sculptor has none, so that field is not written.
        documented = {"strength": "likely", "basis": ["vendor-documentation"]}
        partial = {**documented, "coverage": "partial"}
        answers["permissions.agent.bypass_available"] = {**documented, "value": "yes"}
        answers["permissions.agent.starting_mode"] = {
            **partial,
            "value": "bypass",
            "missing": ["undocumented-by-vendor"],
            "determined_by": "built-in-default-for-version",
        }
        # The in-force answer follows the starting mode; launch flags are not read (record format, "Rule groups").
        answers["permissions.agent.widest_in_force"] = {
            **partial,
            "value": "bypass-mode",
            "missing": ["not-looked-at", "undocumented-by-vendor"],
        }
    return answers

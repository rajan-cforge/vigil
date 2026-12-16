"""Sculptor's activity from its task file names alone (PLAN item 3; OBS-D20, OBS-D22): each task file is named
tsk_<ULID>.json, and a ULID's first ten characters are its creation time in milliseconds. No file is opened. Names are
made here from invented times."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vigil.readers.sculptor import default_sculptor_tasks_dir, read_sculptor_permissions, read_sculptor_tasks
from vigil.record import validate_line

NOW = datetime(2026, 12, 10, 19, 0, 0, tzinfo=UTC)
_NOW_MS = 1796929200000
_DAY_MS = 86_400_000
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _ulid(ms: int, tail: str = "INVENTEDRANDOMTAIL") -> str:
    head = "".join(_CROCKFORD[(ms >> (5 * shift)) & 31] for shift in range(9, -1, -1))
    return head + tail[:16].ljust(16, "0").replace("I", "1").replace("L", "1").replace("O", "0").replace("U", "V")


def _task(folder: Path, name: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text("not json {", encoding="utf-8")  # OBS-D22: a task file may not parse; it is never opened
    return path


_LIKELY = {"strength": "likely", "basis": ["file-metadata"]}
_NOT_ON_DISK = "cannot-be-known-from-disk"


@pytest.mark.happy
def test_default_sculptor_tasks_dir_is_the_observed_folder(tmp_path: Path) -> None:
    assert default_sculptor_tasks_dir(tmp_path) == tmp_path / ".sculptor" / "logs" / "tasks"


@pytest.mark.unhappy
def test_default_sculptor_tasks_dir_refuses_a_home_that_is_not_a_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_sculptor_tasks_dir("home")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_sculptor_tasks_dates_each_task_by_the_time_in_its_name(tmp_path: Path) -> None:
    folder = tmp_path / "tasks"
    files = [
        _task(folder, f"tsk_{_ulid(_NOW_MS - 2 * _DAY_MS)}.json"),
        _task(folder, f"tsk_{_ulid(_NOW_MS - 2 * _DAY_MS + 60_000).lower()}.json"),  # ULIDs are case-insensitive
        _task(folder, f"tsk_{_ulid(_NOW_MS - 1_500)}.json"),
        _task(folder, f"tsk_{_ulid(_NOW_MS - 40 * _DAY_MS)}.json"),
    ]
    answers = read_sculptor_tasks(files, observed_at=NOW)
    assert answers["activity.active_days"] == {"value": 2, **_LIKELY}
    assert answers["run.last_active_at"] == {"value": "2026-12-10T18:59:58Z", **_LIKELY}
    assert answers["run.ever_used"] == {"value": "yes", **_LIKELY}


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "name",
    [
        "tsk_SHORT.json",
        "tsk_01ARZ3NDEKTSV4RRFFQ69G5FAU.json",  # U is not a Crockford digit
        f"tsk_{'Z' * 26}.json",  # past the year 9999
        f"tsk_{'0' * 26}.json",  # 1970
    ],
)
def test_read_sculptor_tasks_reads_a_task_name_it_cannot_date_as_an_unreadable_gap(tmp_path: Path, name: str) -> None:
    folder = tmp_path / "tasks"
    files = [_task(folder, f"tsk_{_ulid(_NOW_MS - 1_000)}.json"), _task(folder, name)]
    answers = read_sculptor_tasks(files, observed_at=NOW)
    gap = {"coverage": "partial", "missing": ["unreadable"]}
    assert answers["activity.active_days"] == {"value": 1, **_LIKELY, **gap}
    assert answers["run.last_active_at"]["missing"] == ["unreadable"]
    assert answers["run.ever_used"]["value"] == "yes"


@pytest.mark.unhappy
def test_read_sculptor_tasks_with_no_task_says_never_used_with_likely(tmp_path: Path) -> None:
    """Other files in the folder are not tasks. With none, not used here as far as the names show."""
    answers = read_sculptor_tasks([_task(tmp_path, "index.json")], observed_at=NOW)
    assert answers["activity.active_days"] == {"value": 0, **_LIKELY}
    assert answers["run.ever_used"] == {"value": "no", **_LIKELY}
    assert answers["run.last_active_at"] == {"value": None, "strength": "unknown", "reason": _NOT_ON_DISK}


@pytest.mark.unhappy
def test_read_sculptor_tasks_says_why_when_the_tasks_could_not_be_listed(tmp_path: Path) -> None:
    unknown = {"value": None, "strength": "unknown", "reason": "unreadable"}
    answers = read_sculptor_tasks([], observed_at=NOW, listing_gaps={"unreadable"})
    for field in ("activity.active_days", "run.last_active_at", "run.ever_used"):
        assert answers[field] == unknown, field
    answers = read_sculptor_tasks(None, observed_at=NOW)
    assert answers["run.ever_used"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.unhappy
def test_read_sculptor_tasks_takes_no_undatable_name_as_proof_of_use(tmp_path: Path) -> None:
    """A task-shaped name that is not a ULID is no task evidence: with only such names, all three are unreadable."""
    unknown = {"value": None, "strength": "unknown", "reason": "unreadable"}
    files = [_task(tmp_path, "tsk_SHORT.json"), _task(tmp_path, f"tsk_{'0' * 26}.json")]
    answers = read_sculptor_tasks(files, observed_at=NOW)
    for field in ("activity.active_days", "run.last_active_at", "run.ever_used"):
        assert answers[field] == unknown, field


@pytest.mark.happy
def test_read_sculptor_tasks_answers_pass_the_record_validator(tmp_path: Path) -> None:
    from tests.record import spec

    files = [_task(tmp_path, f"tsk_{_ulid(_NOW_MS - 1_000)}.json"), _task(tmp_path, "tsk_SHORT.json")]
    answers = read_sculptor_tasks(files, observed_at=NOW)
    line = spec.example(1)
    del line["run"]["instances"]
    line["run"].pop("last_active_on", None)
    for path, answer in answers.items():
        node = line
        *parents, last = path.split(".")
        for key in parents:
            node = node.setdefault(key, {})
        node[last] = answer
    assert validate_line(json.dumps(line)) == []


# --- HL1: the permission answers the vendor documents, from 0.42.0, for agents on its Claude Code harness.
_P = "permissions.agent."


@pytest.mark.happy
@pytest.mark.parametrize("version", ["0.42.0", "0.42.0rc1", "0.50.3", "1.0.0"])
def test_read_sculptor_permissions_answers_from_the_first_documented_version(version: str) -> None:
    """HL1 as amended: every session of the Claude Code harness starts with approvals off. The Pi harness is the gap,
    and no mode is wider. widest_configured is computed from rule sets, and Sculptor has none, so it is not written."""
    documented = {"strength": "likely", "basis": ["vendor-documentation"], "coverage": "partial"}
    assert read_sculptor_permissions(version) == {
        _P + "bypass_available": {"value": "yes", "strength": "likely", "basis": ["vendor-documentation"]},
        _P + "starting_mode": {
            **documented,
            "value": "bypass",
            "missing": ["undocumented-by-vendor"],
            "determined_by": "built-in-default-for-version",
        },
        _P + "widest_in_force": {
            **documented,
            "value": "bypass-mode",
            "missing": ["not-looked-at", "undocumented-by-vendor"],
        },
        _P + "sandbox": {"value": None, "strength": "unknown", "reason": "undocumented-by-vendor"},
    }


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("version", "gaps", "reason"),
    [
        ("0.41.9", (), "undocumented-by-vendor"),
        ("0.36.0", (), "undocumented-by-vendor"),
        ("0.9.0", (), "undocumented-by-vendor"),
        (None, (), "cannot-be-known-from-disk"),
        (None, ("not-looked-at", "unreadable"), "unreadable"),
        ("zq-nightly", (), "cannot-be-known-from-disk"),
        (42, (), "cannot-be-known-from-disk"),
        (["0.42.0"], (), "cannot-be-known-from-disk"),
    ],
)
def test_read_sculptor_permissions_never_answers_for_a_version_not_documented(
    version: object, gaps: tuple[str, ...], reason: str
) -> None:
    answers = read_sculptor_permissions(version, version_gaps=gaps)
    assert set(answers) == {_P + name for name in ("bypass_available", "starting_mode", "sandbox", "widest_in_force")}
    assert all(answer == {"value": None, "strength": "unknown", "reason": reason} for answer in answers.values())

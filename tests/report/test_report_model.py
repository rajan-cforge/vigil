"""The machine report's data: machine_view turns one read record file into plain values a page shows as text.

Fixtures are the record format's worked examples, read through read_record from a temporary file. Every unknown is
shown with its reason in plain words, never as none or a blank (INV-C; design ruling 8).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.record import spec
from vigil.record import VOCABULARIES, read_record
from vigil.report import model


def _view(tmp_path: Path, lines: list[dict]) -> dict:
    path = tmp_path / "vigil-example.jsonl"
    path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    return model.machine_view(read_record(path))


def _examples() -> list[dict]:
    return [spec.example(7), *(spec.example(number) for number in range(1, 7))]


def _strings(node: object) -> list[object]:
    if isinstance(node, dict):
        return [leaf for value in node.values() for leaf in _strings(value)]
    if isinstance(node, list):
        return [leaf for value in node for leaf in _strings(value)]
    return [node]


@pytest.mark.happy
def test_machine_view_of_the_worked_examples_lists_every_item_and_what_was_checked(tmp_path: Path) -> None:
    """Six items, the scan's facts, the readers and the registry ids looked for and not found."""
    view = _view(tmp_path, _examples())
    assert view["refused"] is None
    assert [row["name"] for row in view["agents"]] == [spec.example(n)["ai_agent"]["name"] for n in range(1, 7)]
    assert view["machine"]["scanned_at"] == "2027-12-02T17:00:00Z"
    assert view["checked"]["products"] == 7 + 2
    assert view["checked"]["not_found"] == ["example-meeting-assistant", "example-other-cli"]
    readers = {row["name"]: row["state"] for row in view["checked"]["readers"]}
    assert readers["install-identity"] == "Ran"
    assert readers["privacy-grants"] == "Skipped: not looked at, it needs Full Disk Access"
    assert readers["editor-extensions"] == "Failed: could not be read"
    assert view["problems"] == {
        "rejected_lines": 0,
        "invalid_values": 0,
        "unrecognised_values": 0,
        "item_refused": [],
    }


@pytest.mark.happy
def test_machine_view_describes_example_1_in_words(tmp_path: Path) -> None:
    """Example 1: running, runs any interpreter without asking, its credential kinds, last active."""
    row = _view(tmp_path, [spec.example(7), spec.example(1)])["agents"][0]
    assert row["type"] == "Agent" and row["status"] == "Running"
    assert row["without_asking"] == "Any interpreter (partial: not looked at, it needs the user's consent)"
    assert row["credentials"].startswith("AWS long-lived key")
    assert row["last_active"] == spec.example(1)["run"]["last_active_on"]["value"]


@pytest.mark.happy
def test_machine_view_counts_the_key_numbers(tmp_path: Path) -> None:
    """Agents and AI apps, how many run, how many act without asking beyond narrow rules, credentials in reach."""
    counts = _view(tmp_path, _examples())["counts"]
    items = [spec.example(n) for n in range(1, 7)]
    assert counts["agents"] == sum(1 for item in items if item["record_type"] == "agent")
    assert counts["ai_apps"] == sum(1 for item in items if item["record_type"] == "ai_app")
    assert counts["running"] == sum(1 for item in items if item["run"]["running"].get("value") == "yes")
    in_reach = spec.example(1)["credentials"]["in_reach"]["value"]
    assert counts["credentials_in_reach"] >= sum(entry["count"] for entry in in_reach)
    assert counts["act_without_asking"] >= 1


@pytest.mark.unhappy
def test_machine_view_shows_every_unknown_with_its_reason(tmp_path: Path) -> None:
    """An unknown answer reads 'Unknown: <reason>'; no cell is empty or None."""
    item = spec.example(1)
    item["run"]["running"] = {"value": None, "strength": "unknown", "reason": "no-reader"}
    item["permissions"]["agent"]["widest_configured"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    item["credentials"]["in_reach"] = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    row = _view(tmp_path, [spec.example(7), item])["agents"][0]
    assert row["status"] == "Unknown: no reader yet"
    assert row["without_asking"] == "Unknown: could not be read"
    assert row["credentials"] == "Unknown: not looked at in this version"
    assert all(value not in (None, "") for value in _strings(row))


@pytest.mark.unhappy
def test_machine_view_names_a_field_the_record_does_not_carry(tmp_path: Path) -> None:
    """A field left out of the record, or an AI app's agent-only field, reads as such, never as none."""
    item = spec.example(1)
    del item["run"]["last_active_on"], item["credentials"]
    row = _view(tmp_path, [spec.example(7), item])["agents"][0]
    assert row["last_active"] == "Not in this record"
    assert row["credentials"] == "Not in this record"
    app = _view(tmp_path, [spec.example(7), spec.example(2)])["agents"][0]
    assert app["type"] == "AI app" and app["without_asking"] == "Not applicable to an AI app"


@pytest.mark.unhappy
def test_machine_view_shows_invalid_and_unrecognised_values_as_such(tmp_path: Path) -> None:
    """A value the reader replaced is shown as invalid or unrecognised, and the counts are carried."""
    scan, item = spec.example(7), spec.example(1)
    item["run"]["running"]["value"] = "perhaps"
    for line in (scan, item):
        line["format"] = "vigil.record/1.2"
    view = _view(tmp_path, [scan, item])
    assert view["agents"][0]["status"] == "Unrecognised value"
    assert view["problems"]["unrecognised_values"] == 1
    item["format"] = scan["format"] = "vigil.record/1.0"
    view = _view(tmp_path, [scan, item])
    assert view["agents"][0]["status"] == "Invalid value" and view["problems"]["invalid_values"] == 1


@pytest.mark.unhappy
def test_machine_view_of_a_refused_file_says_so_and_shows_nothing_from_it(tmp_path: Path) -> None:
    """A file read_record refuses gives its sentence, no machine facts and no rows."""
    lines = _examples()
    for line in lines:
        line["format"] = "vigil.record/2.0"
    view = _view(tmp_path, lines)
    assert view["refused"] == "the record format version is not one this reader knows"
    assert view["agents"] == [] and view["machine"]["host"] == "Not in this record"


@pytest.mark.unhappy
def test_machine_view_without_a_scan_record_says_what_is_missing(tmp_path: Path) -> None:
    """Items without their scan record are listed; the scan facts read 'Not in this record'."""
    view = _view(tmp_path, [spec.example(1)])
    assert len(view["agents"]) == 1
    assert view["machine"]["scanned_at"] == "Not in this record"
    assert view["checked"]["products"] == "Not in this record" and view["checked"]["readers"] == []


@pytest.mark.unhappy
def test_machine_view_never_raises_on_hostile_shapes(tmp_path: Path) -> None:
    """Text where an answer should be, lists where text should be: the view still builds, with words."""
    item = spec.example(1)
    item["run"] = "running"
    item["ai_agent"]["name"] = ["not", "text"]
    item["credentials"]["in_reach"]["value"] = [7, {"kind": 7}, {"kind": "ssh-private-key", "count": "many"}]
    scan = spec.example(7)
    scan["scan_coverage"]["readers"] = {"x": "ran", "y": {"state": 7}}
    view = _view(tmp_path, [scan, item])
    assert all(isinstance(value, str | int) for value in _strings(view["agents"]))
    assert all(isinstance(value, str | int) for value in _strings(view["checked"]))


@pytest.mark.happy
@pytest.mark.parametrize(
    ("table", "row"),
    [("REASON_WORDS", "reason"), ("WIDEST_WORDS", "widest_configured"), ("CREDENTIAL_WORDS", "credential kind")],
)
def test_machine_view_has_plain_words_for_every_value_of_its_vocabularies(table: str, row: str) -> None:
    """Every reason, rule group and credential kind the format lists has plain words, and nothing else does."""
    words = getattr(model, table)
    assert set(words) == set(VOCABULARIES[row])
    assert all(isinstance(text, str) and text and text[0].isupper() for text in words.values())


@pytest.mark.unhappy
def test_machine_view_shows_a_whole_answer_the_reader_replaced_as_invalid(tmp_path: Path) -> None:
    """An answer with a strength outside its list is replaced whole by the reader and shown as invalid."""
    item = spec.example(1)
    item["run"]["running"]["strength"] = "certain"
    assert _view(tmp_path, [spec.example(7), item])["agents"][0]["status"] == "Invalid value"


@pytest.mark.unhappy
def test_machine_view_counts_no_unrecognised_widest_group_as_acting_without_asking(tmp_path: Path) -> None:
    """At a newer minor version an unrecognised widest group is kept as a marker; it is shown, and not counted."""
    scan, item = spec.example(7), spec.example(1)
    for line in (scan, item):
        line["format"] = "vigil.record/1.2"
    item["permissions"]["agent"]["widest_configured"] = {
        "value": "teleporter",
        "strength": "exact",
        "basis": ["settings-file"],
    }
    view = _view(tmp_path, [scan, item])
    assert view["counts"]["act_without_asking"] == 0
    assert isinstance(view["agents"][0]["without_asking"], str)


@pytest.mark.unhappy
@pytest.mark.parametrize("value", [{"vigil_reader": "unrecognised value", "value": "x"}, ["x"], 7])
def test_machine_view_takes_any_record_file_without_raising(value: object) -> None:
    """machine_view is public: a RecordFile built by hand with a widest group of any type is shown, never raised on."""
    from vigil.record import RecordFile

    item = spec.example(1)
    item["permissions"]["agent"]["widest_configured"]["value"] = value
    view = model.machine_view(RecordFile(scan=spec.example(7), items=(item,)))
    assert view["counts"]["act_without_asking"] == 0

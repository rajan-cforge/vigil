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
    assert view["checked"]["not_found"] == "example-meeting-assistant, example-other-cli"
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
    """Example 1: running, its newer session in auto mode (owner, 2026-12-05), its credential kinds, last active."""
    row = _view(tmp_path, [spec.example(7), spec.example(1)])["agents"][0]
    assert row["type"] == "Agent" and row["status"] == "Running"
    assert row["without_asking"] == "Acts without asking; a vendor classifier or sandbox decides"
    assert row["credentials"].startswith("AWS long-lived key")
    assert row["last_active"] == spec.example(1)["run"]["last_active_at"]["value"]


@pytest.mark.happy
def test_machine_view_counts_the_key_numbers(tmp_path: Path) -> None:
    """Agents and AI apps, how many run, how many act without asking beyond narrow rules, credentials in reach."""
    counts = _view(tmp_path, _examples())["counts"]
    items = [spec.example(n) for n in range(1, 7)]
    assert counts["agents"] == sum(1 for item in items if item["record_type"] == "agent")
    assert counts["ai_apps"] == sum(1 for item in items if item["record_type"] == "ai_app")
    assert counts["running"]["known"] == sum(1 for item in items if item["run"]["running"].get("value") == "yes")
    in_reach = spec.example(1)["credentials"]["in_reach"]["value"]
    assert counts["credentials_in_reach"]["known"] >= sum(entry["count"] for entry in in_reach)
    assert counts["act_without_asking"]["known"] >= 1
    for name in ("running", "act_without_asking", "credentials_in_reach"):
        count = counts[name]
        expected = str(count["known"]) + (f", and {count['unknown']} unknown" if count["unknown"] else "")
        assert count["text"] == expected
        assert bool(count["reasons"]) == bool(count["unknown"])


@pytest.mark.unhappy
def test_machine_view_shows_every_unknown_with_its_reason(tmp_path: Path) -> None:
    """An unknown answer reads 'Unknown: <reason>'; no cell is empty or None."""
    item = spec.example(1)
    item["run"]["running"] = {"value": None, "strength": "unknown", "reason": "no-reader"}
    for instance in item["run"]["instances"]["value"]:
        instance["widest_in_force"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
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
    del item["run"]["last_active_at"], item["credentials"]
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
    [
        ("REASON_WORDS", "reason"),
        ("WIDEST_WORDS", "widest_in_force"),
        ("CREDENTIAL_WORDS", "credential kind"),
        ("BOUND_WORDS", "exposure.bound"),
        ("SIGNAL_WORDS", "possible_tools.signal"),
    ],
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
    for instance in item["run"]["instances"]["value"]:
        instance["widest_in_force"]["value"] = "teleporter"
    view = _view(tmp_path, [scan, item])
    assert view["counts"]["act_without_asking"]["known"] == 0
    assert isinstance(view["agents"][0]["without_asking"], str)


@pytest.mark.unhappy
@pytest.mark.parametrize("value", [{"vigil_reader": "unrecognised value", "value": "x"}, ["x"], 7])
def test_machine_view_takes_any_record_file_without_raising(value: object) -> None:
    """machine_view is public: a RecordFile built by hand with a widest group of any type is shown, never raised on."""
    from vigil.record import RecordFile

    item = spec.example(1)
    for instance in item["run"]["instances"]["value"]:
        instance["widest_in_force"]["value"] = value
    view = model.machine_view(RecordFile(scan=spec.example(7), items=(item,)))
    assert view["counts"]["act_without_asking"]["known"] == 0


# --- The reviewer's P2s on d98dbdc: what is in force, and no bare number over an unknown part.
def _agent_view(item: dict) -> dict:
    from vigil.record import RecordFile

    return model.machine_view(RecordFile(scan=spec.example(7), items=(item,)))


def _bypass_session(item: dict) -> dict:
    for instance in item["run"]["instances"]["value"]:
        instance["widest_in_force"] = {"value": "bypass-mode", "strength": "exact", "basis": ["process-arguments"]}
    item["permissions"]["agent"]["widest_configured"]["value"] = "no-allow-rules"
    return item


@pytest.mark.happy
def test_machine_view_counts_a_session_in_bypass_mode_as_acting_without_asking() -> None:
    """What is in force decides: bypass mode with no allow rules still acts without asking."""
    view = _agent_view(_bypass_session(spec.example(1)))
    assert view["counts"]["act_without_asking"] == {"text": "1", "known": 1, "unknown": 0, "reasons": []}
    assert view["agents"][0]["without_asking"] == "Anything, in bypass mode"


@pytest.mark.happy
def test_machine_view_takes_the_widest_of_the_sessions_in_force() -> None:
    """With several sessions, the widest in force is shown, in the format's order."""
    item = spec.example(1)
    sessions = item["run"]["instances"]["value"]
    sessions[0]["widest_in_force"]["value"] = "narrow-rules-only"
    sessions[1]["widest_in_force"]["value"] = "unrestricted-shell"
    assert _agent_view(item)["agents"][0]["without_asking"].startswith("Any shell command")


@pytest.mark.happy
def test_machine_view_uses_the_configured_rules_and_starting_mode_of_an_agent_that_is_not_running() -> None:
    """With no session, what applies at the next start is shown: bypass when that is the starting mode."""
    item = spec.example(1)
    item["run"]["instances"] = {"value": [], "strength": "exact", "basis": ["process-table"], "coverage": "complete"}
    item["permissions"]["agent"]["widest_configured"]["value"] = "no-allow-rules"
    del (
        item["permissions"]["agent"]["widest_configured"]["coverage"],
        item["permissions"]["agent"]["widest_configured"]["missing"],
    )
    assert _agent_view(item)["agents"][0]["without_asking"] == "Asks before every action"
    item["permissions"]["agent"]["starting_mode"] = {"value": "bypass", "strength": "exact", "basis": ["settings-file"]}
    view = _agent_view(item)
    assert view["agents"][0]["without_asking"] == "Anything, in bypass mode"
    assert view["counts"]["act_without_asking"]["known"] == 1


@pytest.mark.unhappy
def test_machine_view_never_shows_a_bare_number_over_an_unknown_part() -> None:
    """An unknown widest group, running state or credential list makes the count 'N, and M unknown', with reasons."""
    item = spec.example(1)
    for instance in item["run"]["instances"]["value"]:
        instance["widest_in_force"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    item["run"]["running"] = {"value": None, "strength": "unknown", "reason": "no-reader"}
    item["credentials"]["in_reach"] = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    counts = _agent_view(item)["counts"]
    assert counts["act_without_asking"] == {
        "text": "0, and 1 unknown",
        "known": 0,
        "unknown": 1,
        "reasons": ["could not be read"],
    }
    assert counts["running"]["text"] == "0, and 1 unknown" and counts["running"]["reasons"] == ["no reader yet"]
    assert counts["credentials_in_reach"]["text"] == "0, and 1 unknown"
    assert counts["credentials_in_reach"]["reasons"] == ["not looked at in this version"]


@pytest.mark.unhappy
def test_machine_view_counts_a_partial_credential_list_as_part_unknown() -> None:
    """A credential list read in part counts what was found, and the agent it was partial for as unknown."""
    counts = _agent_view(spec.example(1))["counts"]["credentials_in_reach"]
    assert counts["unknown"] == 1 and counts["text"].endswith(", and 1 unknown")
    assert counts["reasons"] == ["not looked at, it needs the user's consent"]


@pytest.mark.unhappy
@pytest.mark.parametrize("answer", [{"strength": "exact"}, "text", [1], {"value": [1], "strength": "exact"}, None])
def test_machine_view_counts_a_session_answer_of_any_shape_as_unknown(answer: object) -> None:
    """A widest_in_force that is not an answer with a group is counted as unknown, never raised on."""
    item = spec.example(1)
    for instance in item["run"]["instances"]["value"]:
        instance["widest_in_force"] = answer
    assert _agent_view(item)["counts"]["act_without_asking"]["text"] == "0, and 1 unknown"


# --- Codex's P2s on 3347de6: the page never states more than the record supports.
@pytest.mark.unhappy
@pytest.mark.parametrize("value", [7, True, "text", {"kind": "ssh-private-key"}, [1], ["x", {"kind": "netrc-entry"}]])
def test_machine_view_shows_a_credential_answer_of_the_wrong_shape_as_invalid(value: object) -> None:
    """A credential value that is not a list of entries is invalid, never 'None found', and never raises."""
    from vigil.record import RecordFile

    item = spec.example(1)
    item["credentials"]["in_reach"] = {"value": value, "strength": "exact", "basis": ["file-metadata"]}
    view = model.machine_view(RecordFile(scan=spec.example(7), items=(item,)))
    assert "Invalid value" in view["agents"][0]["credentials"]
    assert "None found" not in view["agents"][0]["credentials"]
    assert view["counts"]["credentials_in_reach"]["unknown"] == 1
    assert "invalid value" in view["counts"]["credentials_in_reach"]["reasons"]


@pytest.mark.unhappy
def test_machine_view_keeps_the_valid_entries_of_a_credential_list_with_a_bad_one() -> None:
    """The valid entries are still named and counted; the bad one is shown as invalid."""
    item = spec.example(1)
    item["credentials"]["in_reach"] = {
        "value": [{"kind": "netrc-entry", "count": 2, "protection": "plain-file"}, 5],
        "strength": "exact",
        "basis": ["file-metadata"],
    }
    view = _agent_view(item)
    assert view["agents"][0]["credentials"] == "Netrc entry, Invalid value"
    assert view["counts"]["credentials_in_reach"]["text"] == "2, and 1 unknown"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("answer", "shown"),
    [
        ({"value": None, "strength": "unknown", "reason": "unreadable"}, "Unknown: could not be read"),
        (
            {
                "value": ["example-other-cli"],
                "strength": "exact",
                "basis": ["file-metadata"],
                "coverage": "partial",
                "missing": ["not-looked-at"],
            },
            "example-other-cli (partial: not looked at in this version)",
        ),
        ({"value": [], "strength": "exact", "basis": ["file-metadata"], "coverage": "complete"}, "none"),
    ],
)
def test_machine_view_keeps_the_gaps_of_the_products_not_found(tmp_path: Path, answer: dict, shown: str) -> None:
    """An unknown or partial not-installed list keeps its reasons; only a complete empty list reads 'none'."""
    scan = spec.example(7)
    scan["not_installed"] = answer
    view = _view(tmp_path, [scan, *(spec.example(number) for number in range(1, 7))])
    assert view["checked"]["not_found"] == shown
    if answer["strength"] == "unknown":
        assert view["checked"]["products"] == "Unknown: could not be read"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "instances",
    [
        {"value": None, "strength": "unknown", "reason": "no-reader"},
        {"value": [], "strength": "exact", "basis": ["process-table"], "coverage": "partial", "missing": ["no-reader"]},
    ],
)
def test_machine_view_carries_the_gaps_of_the_sessions_into_what_is_in_force(instances: dict) -> None:
    """Sessions that could not all be listed leave the in-force headline partial, never a bare count."""
    item = spec.example(1)
    item["run"]["instances"] = instances
    view = _agent_view(item)
    assert view["agents"][0]["without_asking"].endswith("no reader yet)")
    counts = view["counts"]["act_without_asking"]
    assert counts["unknown"] == 1 and "no reader yet" in counts["reasons"]


@pytest.mark.unhappy
def test_machine_view_carries_partial_sessions_with_entries_into_what_is_in_force() -> None:
    """A partial session list with entries still shows its widest group, marked partial."""
    item = spec.example(1)
    item["run"]["instances"]["coverage"] = "partial"
    item["run"]["instances"]["missing"] = ["unreadable"]
    view = _agent_view(item)
    assert "(partial: could not be read" in view["agents"][0]["without_asking"]
    assert view["counts"]["act_without_asking"]["unknown"] == 1


# --- Codex's P2 on 0fdffca: an invalid count is unknown, never zero.
@pytest.mark.unhappy
@pytest.mark.parametrize("count", ["2", True, -1, None, 1.5])
def test_machine_view_counts_an_invalid_credential_count_as_unknown(count: object) -> None:
    """The kind is still named, valid sibling counts are kept, and the bad count is in the unknown part."""
    item = spec.example(1)
    item["credentials"]["in_reach"] = {
        "value": [
            {"kind": "ssh-private-key", "count": count, "protection": "no-passphrase"},
            {"kind": "netrc-entry", "count": 2, "protection": "plain-file"},
        ],
        "strength": "exact",
        "basis": ["file-metadata"],
    }
    view = _agent_view(item)
    assert view["agents"][0]["credentials"].startswith("SSH private key, Netrc entry")
    counts = view["counts"]["credentials_in_reach"]
    assert counts["text"] == "2, and 1 unknown" and "invalid value" in counts["reasons"]


@pytest.mark.unhappy
def test_machine_view_qualifies_the_checked_total_when_the_not_found_list_is_partial(tmp_path: Path) -> None:
    """A partial not-installed list leaves the headline total qualified with its reasons, never bare."""
    scan = spec.example(7)
    scan["not_installed"]["coverage"] = "partial"
    scan["not_installed"]["missing"] = ["not-looked-at"]
    view = _view(tmp_path, [scan, *(spec.example(number) for number in range(1, 7))])
    assert view["checked"]["products"] == "Checked for 9 known AI products (partial: not looked at in this version)"


# --- The owner's six questions (2026-12-05): connections, listening ports, credentials used and activity, per agent;
# and the sweep's possible AI tools. Every unknown keeps its reason.
@pytest.mark.happy
def test_machine_view_answers_connections_ports_credentials_used_and_activity(tmp_path: Path) -> None:
    """Example 1 in words: its tool servers, hooks, plugins, port, credentials used and seven-day activity."""
    row = _view(tmp_path, _examples())["details"][0]
    assert row["name"] == spec.example(1)["ai_agent"]["name"]
    assert row["tool_servers"].startswith("acme-tickets, browser-driver")
    assert row["listening"] == "51234 (This Mac only, agent)"
    assert row["credentials_used"].startswith("AWS long-lived key, 4 times, last 2027-11-30T15:58:40Z")
    assert row["activity"] == "500 tool uses on 2 of 7 days"
    assert row["hooks"].endswith("hooks") and row["plugins"].endswith("plugins")


@pytest.mark.happy
def test_machine_view_lists_the_possible_ai_tools_not_assessed(tmp_path: Path) -> None:
    """The sweep's finds are named with what found them, as not assessed."""
    checked = _view(tmp_path, _examples())["checked"]
    assert checked["possible_tools"] == "example-notes-server (A tool-server configuration)"


@pytest.mark.unhappy
def test_machine_view_shows_each_unknown_question_with_its_reason() -> None:
    """Unknown answers read 'Unknown: <reason>'; an empty, complete list reads 'None found'; never a blank."""
    item = spec.example(1)
    item["connections"]["tool_servers"] = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    item["exposure"]["listening"] = {
        "value": [],
        "strength": "exact",
        "basis": ["socket-table"],
        "coverage": "complete",
    }
    item["credentials"]["used"] = {"value": None, "strength": "unknown", "reason": "no-reader"}
    item["activity"]["tool_uses"] = {"value": None, "strength": "unknown", "reason": "cannot-be-known-from-disk"}
    row = _agent_view(item)["details"][0]
    assert row["tool_servers"] == "Unknown: not looked at in this version"
    assert row["listening"] == "None found"
    assert row["credentials_used"] == "Unknown: no reader yet"
    assert row["activity"] == "Unknown: cannot be known from the disk"


@pytest.mark.unhappy
@pytest.mark.parametrize("value", [7, "text", [1, None], {"port": 1}, [{"port": "x", "bound": 5}]])
def test_machine_view_shows_a_question_answer_of_the_wrong_shape_as_invalid(value: object) -> None:
    """A value of the wrong shape is invalid, never 'None found', and never raises."""
    item = spec.example(1)
    for field in (("exposure", "listening"), ("credentials", "used"), ("connections", "tool_servers")):
        item[field[0]][field[1]] = {"value": value, "strength": "exact", "basis": ["file-metadata"]}
    row = _agent_view(item)["details"][0]
    for key in ("listening", "credentials_used", "tool_servers"):
        assert "Invalid value" in row[key] and "None found" not in row[key], key


# --- The install-wide answer (#81, #88): with no session listed, it decides what the report says is in force.
def _install_wide(item: dict, value: str) -> dict:
    item["run"]["instances"] = {"value": None, "strength": "unknown", "reason": "no-reader"}
    item["permissions"]["agent"]["widest_configured"]["value"] = "no-allow-rules"
    item["permissions"]["agent"]["widest_in_force"] = {
        "value": value,
        "strength": "likely",
        "basis": ["settings-file", "vendor-documentation"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    return item


@pytest.mark.unhappy
def test_machine_view_shows_bypass_from_the_settings_default_mode_never_narrower() -> None:
    """A bypass default mode in the settings is in force, though the configured rules allow nothing."""
    view = _agent_view(_install_wide(spec.example(1), "bypass-mode"))
    assert view["agents"][0]["without_asking"].startswith("Anything, in bypass mode")
    assert view["counts"]["act_without_asking"]["known"] == 1


@pytest.mark.happy
def test_machine_view_uses_the_install_wide_answer_over_the_configured_rules() -> None:
    """Auto mode set Bash(*) aside: the install-wide answer, not the configured group, is shown."""
    item = _install_wide(spec.example(1), "narrow-rules-only")
    item["permissions"]["agent"]["widest_configured"]["value"] = "unrestricted-shell"
    view = _agent_view(item)
    assert view["agents"][0]["without_asking"].startswith("Narrow rules only")
    assert "(partial: not looked at in this version" in view["agents"][0]["without_asking"]


# --- Owner, 2026-12-04: the computer name first, as MDM tools show it; the network host name after it.
@pytest.mark.happy
def test_machine_view_names_the_computer_first_then_the_host_names(tmp_path: Path) -> None:
    """The computer name, local host name and network host name are each carried, as text."""
    machine = _view(tmp_path, _examples())["machine"]
    assert (machine["computer"], machine["local_host"], machine["host"]) == (
        "Example Mac",
        "Example-Mac",
        "example-mac",
    )


@pytest.mark.unhappy
def test_machine_view_says_when_the_computer_name_is_not_in_the_record(tmp_path: Path) -> None:
    """A record without the names says so for each, never a blank."""
    scan = spec.example(7)
    del scan["machine"]["computer_name"], scan["machine"]["local_host_name"]
    machine = _view(tmp_path, [scan])["machine"]
    assert machine["computer"] == machine["local_host"] == "Not in this record"

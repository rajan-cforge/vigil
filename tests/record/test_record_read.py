"""The record file reader, as both reports use it ("What the fleet reader checks").

A line is rejected, counted and skipped only for bad JSON, a missing or malformed common field, or a limit breach.
Any other bad value is replaced by the invalid-value marker and counted; at a newer minor version an out-of-list
vocabulary value is kept beside the unrecognised-value marker. A file over the size limit, or of an unknown major
version, is refused by name. Fixtures are the worked examples; nothing reads the machine.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path

import pytest

from tests.record import spec
from tests.record.conftest import Product

INVALID = {"vigil_reader": "invalid value"}


def _unrecognised(value: object) -> dict:
    return {"vigil_reader": "unrecognised value", "value": value}


def _file(tmp_path: Path, lines: list[object], name: str = "vigil-example.jsonl") -> Path:
    path = tmp_path / name
    text = "".join((line if isinstance(line, str) else json.dumps(line)) + "\n" for line in lines)
    path.write_text(text, encoding="utf-8")
    return path


def _examples() -> list[dict]:
    return [spec.example(7), *(spec.example(number) for number in range(1, 7))]


def _read(product: Product, path: Path) -> object:
    return product.function("read_record")(path)


@pytest.mark.happy
def test_read_record_reads_the_worked_examples_unchanged(product: Product, tmp_path: Path) -> None:
    """The scan record and every item record are read as written, with nothing rejected or replaced."""
    lines = _examples()
    found = _read(product, _file(tmp_path, lines))
    assert found.refused is None
    assert found.scan == lines[0] and list(found.items) == lines[1:]
    assert (found.rejected_lines, found.invalid_values, found.unrecognised_values) == (0, 0, 0)


@pytest.mark.happy
def test_read_record_replaces_an_out_of_list_value_at_a_known_version(product: Product, tmp_path: Path) -> None:
    """At version 1.0 a value outside its vocabulary is an invalid value; the line is kept."""
    item = spec.example(1)
    item["install"]["kind"]["value"] = "teleporter"
    found = _read(product, _file(tmp_path, [spec.example(7), item]))
    assert found.rejected_lines == 0 and found.invalid_values == 1
    assert found.items[0]["install"]["kind"]["value"] == INVALID
    assert found.items[0]["ai_agent"] == item["ai_agent"]


@pytest.mark.happy
def test_read_record_keeps_an_out_of_list_value_at_a_newer_minor_version(product: Product, tmp_path: Path) -> None:
    """At a newer minor version a well-formed out-of-list value is kept, marked unrecognised, and counted."""
    scan, item = spec.example(7), spec.example(1)
    for line in (scan, item):
        line["format"] = "vigil.record/1.3"
        line["disclosure"] = {"omitted": ["future-names"], "source": "command-line"}
    item["install"]["kind"]["value"] = "teleporter"
    found = _read(product, _file(tmp_path, [scan, item]))
    assert found.rejected_lines == 0 and found.invalid_values == 0
    assert found.items[0]["install"]["kind"]["value"] == _unrecognised("teleporter")
    assert found.items[0]["disclosure"]["omitted"] == [_unrecognised("future-names")]
    assert found.unrecognised_values == 3


@pytest.mark.happy
def test_read_record_replaces_a_bad_answer_object_whole(product: Product, tmp_path: Path) -> None:
    """An answer without a strength, or unknown without a reason, invalidates that value only."""
    item = spec.example(1)
    del item["run"]["running"]["strength"]
    item["install"]["kind"]["strength"] = "unknown"
    found = _read(product, _file(tmp_path, [spec.example(7), item]))
    assert found.rejected_lines == 0
    assert found.items[0]["run"]["running"] == INVALID
    assert found.items[0]["install"]["kind"] == INVALID


@pytest.mark.happy
def test_read_record_replaces_a_string_with_a_control_character_or_past_its_cap(
    product: Product, tmp_path: Path
) -> None:
    """Every string is checked for control characters and length; a bad one is an invalid value."""
    item = spec.example(1)
    item["ai_agent"]["name"] = "Example\u001b[31m"
    item["tier_reason"] = "x" * 600
    found = _read(product, _file(tmp_path, [spec.example(7), item]))
    assert found.items[0]["ai_agent"]["name"] == INVALID and found.items[0]["tier_reason"] == INVALID
    assert found.invalid_values == 2


@pytest.mark.happy
def test_read_record_ignores_the_writers_disclosure_rules(product: Product, tmp_path: Path) -> None:
    """A real tool-server name is the writer's concern, not a malformed value: the reader keeps it."""
    item = spec.example(1)
    item["connections"]["tool_servers"]["value"][0]["name"] = "some-real-server"
    found = _read(product, _file(tmp_path, [spec.example(7), item]))
    assert found.items[0]["connections"]["tool_servers"]["value"][0]["name"] == "some-real-server"
    assert found.invalid_values == 0


def _without(line: dict, dotted: str) -> dict:
    line = copy.deepcopy(line)
    *parents, key = dotted.split(".")
    node = line
    for part in parents:
        node = node[part]
    del node[key]
    return line


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "bad",
    [
        "{not json",
        "[1, 2]",
        '"a string"',
        "nan",
        "\udcff",
        _without(spec.example(1), "scan.uid"),
        _without(spec.example(1), "format"),
        {**spec.example(1), "record_type": "teleporter"},
        {**spec.example(1), "format": "vigil.record/1.x"},
        {**spec.example(1), "observed_at": "yesterday"},
        {**spec.example(1), "machine": {"uid": "no"}},
        {**spec.example(1), "context": {"run_as": "root", "user_uid": "0f1e2d3c4b5a6978"}},
        {**spec.example(1), "disclosure": {"included": ["teleporter-names"], "source": "default"}},
        {**spec.example(1), "deep": [[[[[[[[[[[[[1]]]]]]]]]]]]]},
        {**spec.example(1), "wide": list(range(1001))},
    ],
    ids=[
        "bad-json",
        "a-list",
        "a-string",
        "nan",
        "lone-surrogate",
        "no-scan-uid",
        "no-format",
        "record-type",
        "format-shape",
        "observed-at",
        "machine-uid",
        "run-as",
        "included",
        "too-deep",
        "too-many-entries",
    ],
)
def test_read_record_rejects_and_counts_a_line_only_for_json_a_common_field_or_a_limit(
    product: Product, tmp_path: Path, bad: object
) -> None:
    """The bad line is skipped and counted; the lines around it are read."""
    path = tmp_path / "vigil-example.jsonl"
    middle = bad if isinstance(bad, str) else json.dumps(bad)
    lines = [json.dumps(spec.example(7)), middle, json.dumps(spec.example(2))]
    path.write_bytes("\n".join(lines).encode("utf-8", "surrogatepass") + b"\n")
    found = _read(product, path)
    assert found.refused is None and found.rejected_lines == 1
    assert [item["record_type"] for item in found.items] == ["ai_app"]


@pytest.mark.unhappy
def test_read_record_rejects_a_record_type_out_of_its_list_even_at_a_newer_minor_version(
    product: Product, tmp_path: Path
) -> None:
    """The reader cannot tell what such a line is, at any version."""
    item = spec.example(1)
    item["format"], item["record_type"] = "vigil.record/1.3", "teleporter"
    found = _read(product, _file(tmp_path, [spec.example(7), item]))
    assert found.rejected_lines == 1 and found.items == ()


@pytest.mark.unhappy
def test_read_record_rejects_a_line_past_the_line_size_limit(product: Product, tmp_path: Path) -> None:
    """A line over 1 MiB of UTF-8 is rejected without being parsed."""
    item = spec.example(1)
    item["padding"] = "x" * (1024 * 1024)
    found = _read(product, _file(tmp_path, [spec.example(7), item, spec.example(2)]))
    assert found.rejected_lines == 1 and len(found.items) == 1


@pytest.mark.unhappy
def test_read_record_rejects_items_past_the_item_limit(product: Product, tmp_path: Path) -> None:
    """Lines after the 500th item are rejected and counted."""
    found = _read(product, _file(tmp_path, [spec.example(7)] + [spec.example(2)] * 503))
    assert len(found.items) == 500 and found.rejected_lines == 3


@pytest.mark.unhappy
def test_read_record_refuses_a_file_of_an_unknown_major_version(product: Product, tmp_path: Path) -> None:
    """A record of another major version is refused by name; nothing from it is used."""
    lines = _examples()
    for line in lines:
        line["format"] = "vigil.record/2.0"
    found = _read(product, _file(tmp_path, lines))
    assert found.refused == "the record format version is not one this reader knows"
    assert found.scan is None and found.items == ()


@pytest.mark.unhappy
def test_read_record_refuses_a_file_past_the_size_limit(product: Product, tmp_path: Path) -> None:
    """A file over 16 MiB is refused by name before it is read."""
    path = _file(tmp_path, _examples())
    with path.open("r+b") as handle:
        handle.truncate(16 * 1024 * 1024 + 1)
    found = _read(product, path)
    assert found.refused == "the file is larger than the 16 MiB limit"
    assert found.scan is None and found.items == ()


@pytest.mark.unhappy
@pytest.mark.parametrize("where", ["missing", "a-folder", "not-a-path"])
def test_read_record_refuses_a_file_it_cannot_read_without_raising(
    product: Product, tmp_path: Path, where: str
) -> None:
    """A missing file, a folder, or something that is not a path is refused by a fixed message."""
    target: object = {"missing": tmp_path / "gone.jsonl", "a-folder": tmp_path, "not-a-path": 7}[where]
    found = _read(product, target)
    assert found.refused == "the file cannot be read"
    assert found.scan is None and found.items == ()


@pytest.mark.unhappy
def test_read_record_takes_a_file_without_a_scan_record_and_says_so(product: Product, tmp_path: Path) -> None:
    """Without a scan record first, the items are still read and scan is None for the report to name."""
    found = _read(product, _file(tmp_path, [spec.example(1), spec.example(2)]))
    assert found.scan is None and len(found.items) == 2


@pytest.mark.unhappy
def test_read_record_rejects_a_second_scan_record(product: Product, tmp_path: Path) -> None:
    """Line 1 is the scan record; a scan record later in the file is rejected and counted."""
    found = _read(product, _file(tmp_path, [spec.example(7), spec.example(1), spec.example(7)]))
    assert found.rejected_lines == 1 and len(found.items) == 1


@pytest.mark.unhappy
def test_read_record_never_repeats_what_it_read(product: Product, tmp_path: Path) -> None:
    """Refusals are fixed sentences; a hostile value never appears in them or in the counts."""
    marker = "zq-hostile-marker"
    lines = [json.dumps({"format": marker}), "{" + marker]
    for found in (_read(product, _file(tmp_path, lines)), _read(product, tmp_path / marker)):
        assert marker not in repr((found.refused, found.rejected_lines, found.invalid_values))


@pytest.mark.happy
def test_RecordFile_is_what_read_record_returns_and_starts_empty(product: Product, tmp_path: Path) -> None:
    """RecordFile holds the scan, the items and the counts; read_record returns one."""
    record_file = product.function("RecordFile")
    empty = record_file()
    assert (empty.scan, empty.items, empty.refused) == (None, (), None)
    assert isinstance(_read(product, _file(tmp_path, _examples())), record_file)


@pytest.mark.happy
def test_read_record_replaces_only_the_bad_entries_of_a_list(product: Product, tmp_path: Path) -> None:
    """In a list, only the entry that is bad is replaced: a known name or a well-formed id is kept."""
    scan = spec.example(7)
    scan["not_installed"]["value"] = ["example-other-cli", "NOT AN ID"]
    scan["format"] = "vigil.record/1.3"
    scan["disclosure"] = {"omitted": ["future-names", "server-names"], "source": "command-line"}
    found = _read(product, _file(tmp_path, [scan]))
    assert found.scan["not_installed"]["value"] == ["example-other-cli", INVALID]
    assert found.scan["disclosure"]["omitted"] == [_unrecognised("future-names"), "server-names"]
    assert (found.invalid_values, found.unrecognised_values) == (1, 1)


@pytest.mark.happy
def test_read_record_replaces_the_whole_answer_when_its_strength_is_out_of_list(
    product: Product, tmp_path: Path
) -> None:
    """A bad strength, reason or coverage makes the answer it belongs to an invalid value."""
    item = spec.example(1)
    item["install"]["kind"]["strength"] = "certain"
    found = _read(product, _file(tmp_path, [spec.example(7), item]))
    assert found.items[0]["install"]["kind"] == INVALID and found.invalid_values == 1


@pytest.mark.unhappy
@pytest.mark.parametrize("bad", ['{"format": "vigil.record/1.0", "x": NaN}', "[" * 5000 + "]" * 5000])
def test_read_record_rejects_nan_and_nesting_json_cannot_read(product: Product, tmp_path: Path, bad: str) -> None:
    """NaN is not JSON; nesting past what the parser can follow is rejected rather than raised."""
    found = _read(product, _file(tmp_path, [spec.example(7), bad]))
    assert found.rejected_lines == 1 and found.scan is not None


@pytest.mark.unhappy
def test_read_record_refuses_a_file_that_is_not_a_regular_file(product: Product, tmp_path: Path) -> None:
    """A named pipe is refused without waiting on it."""
    pipe = tmp_path / "vigil-example.jsonl"
    os.mkfifo(pipe)
    assert _read(product, pipe).refused == "the file cannot be read"


# --- Each bound and count, exactly.
@pytest.mark.happy
def test_read_record_reads_a_file_of_exactly_the_size_limit(product: Product, tmp_path: Path) -> None:
    """16 MiB is allowed; the last line, with no line end, is read whole."""
    lines = [json.dumps(spec.example(7)), json.dumps(spec.example(2))]
    head = "\n".join(lines) + "\n"
    item = spec.example(2)
    item["padding"] = ""
    tail_base = len(json.dumps(item).encode("utf-8"))
    rest = 16 * 1024 * 1024 - len(head.encode("utf-8")) - tail_base
    fillers = []
    while rest > 1024 * 1024:
        filler = spec.example(2)
        filler["padding"] = ""
        size = 1000 * 1000 - len(json.dumps(filler).encode("utf-8")) - 1
        filler["padding"] = "x" * size
        fillers.append(json.dumps(filler))
        rest -= size + len(json.dumps({**filler, "padding": ""}).encode("utf-8")) + 1
    item["padding"] = "x" * rest
    text = head + "".join(f"{line}\n" for line in fillers) + json.dumps(item)
    path = tmp_path / "vigil-example.jsonl"
    path.write_bytes(text.encode("utf-8"))
    assert path.stat().st_size == 16 * 1024 * 1024
    found = _read(product, path)
    assert found.refused is None and found.rejected_lines == 0
    assert len(found.items) == 2 + len(fillers)


@pytest.mark.happy
def test_read_record_reads_a_line_of_exactly_the_line_size_limit(product: Product, tmp_path: Path) -> None:
    """A line of exactly 1 MiB of UTF-8 is read; its over-long padding is one invalid value."""
    item = spec.example(2)
    item["padding"] = ""
    item["padding"] = "x" * (1024 * 1024 - len(json.dumps(item).encode("utf-8")))
    assert len(json.dumps(item).encode("utf-8")) == 1024 * 1024
    found = _read(product, _file(tmp_path, [spec.example(7), item]))
    assert found.rejected_lines == 0 and found.items[0]["padding"] == INVALID


@pytest.mark.happy
def test_read_record_counts_every_bad_entry_and_every_bad_line(product: Product, tmp_path: Path) -> None:
    """Counts add up across entries, lines and items: none is counted once for many."""
    first, second = spec.example(1), spec.example(1)
    for item in (first, second):
        for entry in item["credentials"]["in_reach"]["value"]:
            entry["count"] = -1
    scan = spec.example(7)
    scan["not_installed"]["value"] = ["BAD ONE", "BAD TWO"]
    lines = [scan, first, "{bad", second, "{bad", spec.example(7), spec.example(2)]
    found = _read(product, _file(tmp_path, lines))
    entries = len(first["credentials"]["in_reach"]["value"])
    assert found.invalid_values == 2 + 2 * entries
    assert found.rejected_lines == 3
    assert [item["record_type"] for item in found.items] == ["agent", "agent", "ai_app"]


@pytest.mark.happy
def test_read_record_counts_a_value_with_two_problems_once(product: Product, tmp_path: Path) -> None:
    """A name with a control character that is also too long is one invalid value."""
    item = spec.example(1)
    item["ai_agent"]["name"] = "\u0007" + "x" * 200
    found = _read(product, _file(tmp_path, [spec.example(7), item]))
    assert found.items[0]["ai_agent"]["name"] == INVALID and found.invalid_values == 1


@pytest.mark.happy
@pytest.mark.parametrize("minor", ["1", "12"])
def test_read_record_keeps_a_well_formed_value_only_as_unrecognised(
    product: Product, tmp_path: Path, minor: str
) -> None:
    """At any newer minor version an out-of-list value is unrecognised only if well formed; else it is invalid."""
    item = spec.example(1)
    item["format"] = f"vigil.record/1.{minor}"
    servers = item["connections"]["tool_servers"]["value"]
    servers[0]["transport"], servers[1]["transport"] = "future-transport", "bad\u0007"
    found = _read(product, _file(tmp_path, [spec.example(7), item]))
    shown = found.items[0]["connections"]["tool_servers"]["value"]
    assert [server["transport"] for server in shown] == [_unrecognised("future-transport"), INVALID]
    assert (found.unrecognised_values, found.invalid_values) == (1, 1)


@pytest.mark.happy
def test_read_record_replaces_a_bad_value_under_a_key_the_format_does_not_define(
    product: Product, tmp_path: Path
) -> None:
    """A field this reader does not know is still checked as text."""
    item = spec.example(1)
    item["future_field"] = "ok"
    item["future_bad"] = "bad\u0007"
    found = _read(product, _file(tmp_path, [spec.example(7), item]))
    assert found.items[0]["future_field"] == "ok" and found.items[0]["future_bad"] == INVALID


@pytest.mark.happy
def test_read_record_keeps_project_paths_a_record_includes(product: Product, tmp_path: Path) -> None:
    """With project-paths included a path is a well-formed project; only the bad one beside it is replaced."""
    item = spec.example(1)
    item["disclosure"] = {"included": ["project-paths"], "source": "command-line"}
    projects = [entry for entry in item["permissions"]["agent"]["rule_sets"]["value"] if "project" in entry]
    projects[0]["project"] = "~/work/acme"
    projects[1]["project"] = "~/work/b\u0007"
    scan = spec.example(7)
    scan["disclosure"] = item["disclosure"]
    found = _read(product, _file(tmp_path, [scan, item]))
    kept = [
        entry["project"] for entry in found.items[0]["permissions"]["agent"]["rule_sets"]["value"] if "project" in entry
    ]
    assert kept[:2] == ["~/work/acme", INVALID]


@pytest.mark.unhappy
def test_read_record_replaces_a_list_and_then_reaches_nothing_inside_it(product: Product, tmp_path: Path) -> None:
    """When a whole list is replaced, a problem with one of its entries reaches nothing and nothing raises."""
    scan = spec.example(7)
    scan["item_refused"] = ["B-ID", "A-ID"]
    found = _read(product, _file(tmp_path, [scan]))
    assert found.scan["item_refused"] == INVALID and found.invalid_values == 1


@pytest.mark.unhappy
def test_read_record_replaces_a_project_path_its_record_says_was_omitted(product: Product, tmp_path: Path) -> None:
    """With project-paths omitted, a path written anyway is replaced; the [omitted] beside it is kept."""
    scan, item = spec.example(7), spec.example(1)
    for line in (scan, item):
        line["disclosure"] = {"omitted": ["evidence", "project-paths"], "source": "command-line"}
    for instance in item["run"]["instances"]["value"]:
        instance["project"] = "[omitted]"
        instance["rule_sets"] = ["user", "project:[omitted]", "local:[omitted]"]
    for entry in item["permissions"]["agent"]["rule_sets"]["value"] + item["credentials"]["in_settings"]["value"]:
        if "project" in entry:
            entry["project"] = "[omitted]"
    item["run"]["instances"]["value"][1]["project"] = "~/work/leaked"
    found = _read(product, _file(tmp_path, [scan, item]))
    projects = [instance["project"] for instance in found.items[0]["run"]["instances"]["value"]]
    assert projects == ["[omitted]", INVALID] and found.invalid_values == 1

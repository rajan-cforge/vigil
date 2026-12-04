"""The record writer: lines built from findings, each checked by validate_line, written atomically.

Fixtures come from the worked examples: Example 7 gives the scan fields, Examples 1 and 2 give an agent and an
AI-enabled app, each split into the registry entry the writer is given and the field-path answers a reader returns.
"""

from __future__ import annotations

import json
import os
import stat
import uuid
from pathlib import Path

import pytest

from tests.record import spec
from tests.record.conftest import Product

VECTOR = spec.identifier_vector()
NOW = 1_796_000_000.9
SCAN_UID = uuid.UUID("3f6c1d0e-0000-4000-8000-000000000001")
OWNED_ITEM = {
    "format",
    "record_type",
    "observed_at",
    "scan",
    "machine",
    "disclosure",
    "context",
    "tier_reason",
    "flags",
}
OWNED_SCAN = {"format", "record_type", "observed_at", "disclosure", "context", "item_count", "item_refused"}
MARKER = "zq-machine-marker"


def _leaves(node: dict, prefix: str = "") -> dict[str, object]:
    """Flatten a record line to field paths: an answer object, a list or a plain value ends a path."""
    found: dict[str, object] = {}
    for key, value in node.items():
        path = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict) and "strength" not in value:
            found.update(_leaves(value, path))
        else:
            found[path] = value
    return found


def _agent(number: int) -> tuple[str, dict, dict[str, object]]:
    """Return (registry id, registry entry, field-path answers) for a worked example's item record."""
    line = spec.example(number)
    agent = line["ai_agent"]
    entry = {
        "name": agent["name"],
        "record_type": line["record_type"],
        "tier_reason": line["tier_reason"],
        "type_id": agent["type_id"],
        "type": agent["type"],
        "flags": [flag["value"] for flag in line["flags"]],
    }
    fields = {
        path: value
        for path, value in _leaves(line).items()
        if path.split(".")[0] not in OWNED_ITEM
        and path not in ("ai_agent.name", "ai_agent.uid", "ai_agent.type_id", "ai_agent.type")
    }
    return agent["uid"], entry, fields


def _scan_fields() -> dict[str, object]:
    line = spec.example(7)
    return {
        path: value
        for path, value in _leaves(line).items()
        if path.split(".")[0] not in OWNED_SCAN and path not in ("scan.uid", "machine.uid", "scan.registry_version")
    }


def _machine(*agents: tuple[str, dict, dict]) -> dict:
    return {
        "hardware_uuid": VECTOR["U"],
        "user_id": VECTOR["uid"],
        "now": NOW,
        "registry": {"version": "2026.12.1", "entries": {uid: entry for uid, entry, _fields in agents}},
    }


def _write(product: Product, out_dir: Path, agents: list[tuple[str, dict, dict]], **options: object) -> Path:
    write = product.function("write_record")
    return write(_machine(*agents), _scan_fields(), {uid: fields for uid, _entry, fields in agents}, out_dir, **options)


def _lines(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    assert text.endswith("\n")
    return [json.loads(line) for line in text.splitlines()]


@pytest.fixture(autouse=True)
def _fixed_scan_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(uuid, "uuid4", lambda: SCAN_UID)


# --- write_record: what it writes.
@pytest.mark.happy
def test_write_record_writes_the_scan_record_then_one_valid_line_per_item(product: Product, tmp_path: Path) -> None:
    """Line 1 is the scan record; each item follows in registry-id order; every line passes validate_line."""
    agents = [_agent(2), _agent(1)]
    path = _write(product, tmp_path, agents)
    lines = _lines(path)
    assert [line["record_type"] for line in lines] == ["scan", "agent", "ai_app"]
    assert [line["ai_agent"]["uid"] for line in lines[1:]] == sorted(uid for uid, _e, _f in agents)
    assert lines[0]["item_count"] == 2 and lines[0]["item_refused"] == []
    assert lines[0]["scan"]["registry_version"] == "2026.12.1"
    for line in lines:
        assert product.validate_line(json.dumps(line)) == []


@pytest.mark.happy
def test_write_record_common_fields_are_the_same_on_every_line(product: Product, tmp_path: Path) -> None:
    """format, observed_at, scan.uid, machine.uid, disclosure and context are written once and repeated."""
    lines = _lines(_write(product, tmp_path, [_agent(1), _agent(2)]))
    common = [
        (
            line["format"],
            line["observed_at"],
            line["scan"]["uid"],
            line["machine"]["uid"],
            line["disclosure"],
            line["context"],
        )
        for line in lines
    ]
    assert len(set(json.dumps(item, sort_keys=True) for item in common)) == 1
    first = lines[0]
    assert first["format"] == "vigil.record/1.0"
    assert first["observed_at"] == "2026-11-30T00:53:20Z"
    assert first["scan"]["uid"] == str(SCAN_UID)
    assert first["disclosure"] == {"included": [], "source": "default"}
    assert first["context"] == {"run_as": "user", "user_uid": VECTOR["context.user_uid"]}


@pytest.mark.happy
def test_write_record_derives_the_ids_of_the_document_test_vector(product: Product, tmp_path: Path) -> None:
    """machine.uid and context.user_uid follow the formulas under 'Identifiers'."""
    first = _lines(_write(product, tmp_path, [_agent(1)]))[0]
    assert first["machine"]["uid"] == VECTOR["machine.uid"]
    assert first["context"]["user_uid"] == VECTOR["context.user_uid"]


@pytest.mark.happy
def test_write_record_names_the_file_and_leaves_it_owner_only_with_no_partial(product: Product, tmp_path: Path) -> None:
    """vigil-<machine.uid>-<scan.uid>.jsonl, mode 600, and nothing else in the folder."""
    path = _write(product, tmp_path, [_agent(1)])
    assert path == tmp_path / f"vigil-{VECTOR['machine.uid']}-{SCAN_UID}.jsonl"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir()) == [path.name]


@pytest.mark.happy
def test_write_record_writes_a_scan_record_alone_when_no_agent_is_found(product: Product, tmp_path: Path) -> None:
    """No agent: the file holds the scan record only, with item_count 0."""
    lines = _lines(_write(product, tmp_path, []))
    assert len(lines) == 1 and lines[0]["item_count"] == 0 and lines[0]["item_refused"] == []


@pytest.mark.happy
@pytest.mark.parametrize(
    ("options", "included", "source"),
    [
        ({"include": ["server-names", "host-name"]}, ["host-name", "server-names"], "command-line"),
        ({"include": ["host-name"], "managed_include": ["rule-shapes"]}, ["rule-shapes"], "managed-preferences"),
        ({"include": ["host-name"], "managed_include": []}, [], "managed-preferences"),
        ({"include": []}, [], "default"),
    ],
    ids=["command-line", "managed-overrides", "managed-empty-still-decides", "nothing-included"],
)
def test_write_record_disclosure_follows_the_include_lists(
    product: Product, tmp_path: Path, options: dict, included: list, source: str
) -> None:
    """The managed list, when present, decides; otherwise --include; the names are written sorted."""
    first = _lines(_write(product, tmp_path, [_agent(2)], **options))[0]
    assert first["disclosure"] == {"included": included, "source": source}


@pytest.mark.happy
def test_write_record_machine_id_replaces_machine_uid_only(product: Product, tmp_path: Path) -> None:
    """--machine-id replaces machine.uid; the derived user id is still keyed on the hardware UUID."""
    path = _write(product, tmp_path, [_agent(2)], machine_id="ACME-host-0042")
    first = _lines(path)[0]
    assert first["machine"]["uid"] == "ACME-host-0042"
    assert first["context"]["user_uid"] == VECTOR["context.user_uid"]
    assert path.name == f"vigil-ACME-host-0042-{SCAN_UID}.jsonl"


# --- write_record: what it refuses, line by line. A refused item is named in item_refused and not written.
def _broken(number: int, path: str, value: object) -> tuple[str, dict, dict]:
    uid, entry, fields = _agent(number)
    return uid, entry, {**fields, path: value}


class _Unserialisable:
    pass


def _deep(levels: int) -> object:
    node: object = []
    for _ in range(levels):
        node = [node]
    return node


def _cyclic() -> dict:
    answer: dict = {"strength": "exact", "basis": ["registry"]}
    answer["value"] = [answer]
    return answer


REFUSED_LINES = [
    ("fails validate_line", "enabled", {"value": True, "strength": "exact", "basis": ["registry"]}),
    ("NaN", "install.copies", {"value": float("nan"), "strength": "exact", "basis": ["file-metadata"]}),
    (
        "an object json cannot write",
        "install.copies",
        {"value": _Unserialisable(), "strength": "exact", "basis": ["file-metadata"]},
    ),
    ("a set", "install.versions_on_disk", {"value": {"1.0"}, "strength": "exact", "basis": ["file-metadata"]}),
    ("bytes", "ai_agent.version", b"1.0"),
    ("nested past what json can write", "run.extra", _deep(100_000)),
    ("a cycle", "exposure.listening", _cyclic()),
    (
        "a lone surrogate",
        "install.certificate_name",
        {"value": "\ud800", "strength": "exact", "basis": ["code-signature"]},
    ),
    ("a field the writer owns", "tier_reason", "Something else."),
    ("a field under a plain value", "install.kind.value.deeper", "x"),
    ("a path with an empty part", "install..kind", "x"),
    ("a path that is not text", 7, "x"),
    ("a field given twice", "run", {"value": "x", "strength": "exact", "basis": ["registry"]}),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("label", "where", "value"), REFUSED_LINES, ids=[r[0] for r in REFUSED_LINES])
def test_write_record_refuses_a_line_it_cannot_write_and_names_it(
    product: Product, tmp_path: Path, label: str, where: object, value: object
) -> None:
    """The broken agent's line is not written, its id is in item_refused, and the other lines are written."""
    good, broken = _agent(2), _broken(1, where, value)
    lines = _lines(_write(product, tmp_path, [good, broken]))
    assert lines[0]["item_refused"] == [broken[0]], label
    assert lines[0]["item_count"] == 1
    assert [line["ai_agent"]["uid"] for line in lines[1:]] == [good[0]]


@pytest.mark.unhappy
def test_write_record_refuses_items_past_the_item_limit(product: Product, tmp_path: Path) -> None:
    """The reader refuses a file of more than 500 item records, so the writer writes 500 and names the rest."""
    uid, entry, fields = _agent(2)
    agents = [(f"example-{n:04d}", {**entry, "name": f"Example {n}"}, fields) for n in range(502)]
    lines = _lines(_write(product, tmp_path, agents))
    assert lines[0]["item_count"] == 500 and len(lines) == 501
    assert lines[0]["item_refused"] == ["example-0500", "example-0501"]


@pytest.mark.unhappy
def test_write_record_refuses_items_that_would_take_the_file_past_its_size_limit(
    product: Product, tmp_path: Path
) -> None:
    """The reader refuses a file over 16 MiB, so the writer stops adding lines before it and names the rest."""
    uid, entry, fields = _agent(2)
    ids = [f"example-{n:060d}"[:64] for n in range(1000)]
    big = {"value": ids, "strength": "exact", "basis": ["registry"], "coverage": "complete"}
    agents = [
        (f"example-{n:04d}", entry, {**fields, "permissions.agent.shared_settings_with": big}) for n in range(300)
    ]
    path = _write(product, tmp_path, agents)
    lines = _lines(path)
    assert path.stat().st_size <= 16 * 1024 * 1024
    assert lines[0]["item_count"] + len(lines[0]["item_refused"]) == 300
    assert lines[0]["item_refused"] and lines[0]["item_count"] == len(lines) - 1


# --- write_record: what makes it refuse the whole file. The message never repeats a value from the machine.
BAD_MACHINES = [
    ("hardware_uuid", "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"),
    ("hardware_uuid", 7),
    ("hardware_uuid", None),
    ("user_id", -1),
    ("user_id", True),
    ("user_id", "502"),
    ("now", float("nan")),
    ("now", float("inf")),
    ("now", "2026-12-03"),
    ("registry", []),
    ("registry", {"version": 7, "entries": {}}),
    ("registry", {"version": "1", "entries": []}),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("key", "value"), BAD_MACHINES, ids=[f"{k}-{v!r}" for k, v in BAD_MACHINES])
def test_write_record_refuses_a_machine_mapping_it_cannot_use(
    product: Product, tmp_path: Path, key: str, value: object
) -> None:
    """A machine mapping with a missing or malformed hardware UUID, user id, clock or registry: no file."""
    machine = _machine(_agent(2))
    machine[key] = value
    with pytest.raises(product.error) as refused:
        product.function("write_record")(machine, _scan_fields(), {}, tmp_path)
    assert list(tmp_path.iterdir()) == []
    assert repr(value) not in str(refused.value) or value in (None, True, -1)


@pytest.mark.unhappy
def test_write_record_refuses_an_agent_the_registry_does_not_know(product: Product, tmp_path: Path) -> None:
    """Every agent given is a registry entry; any other id is a defect in the scan, and no file is written."""
    uid, entry, fields = _agent(2)
    with pytest.raises(product.error):
        product.function("write_record")(_machine(), _scan_fields(), {uid: fields}, tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "options",
    [
        {"include": [MARKER]},
        {"managed_include": [MARKER]},
        {"include": "host-name"},
        {"include": [7]},
        {"machine_id": f"{MARKER} with spaces"},
        {"machine_id": "short"},
        {"machine_id": 12345678},
    ],
    ids=[
        "unknown-include",
        "unknown-managed",
        "include-as-text",
        "include-a-number",
        "machine-id-shape",
        "machine-id-short",
        "machine-id-number",
    ],
)
def test_write_record_refuses_an_option_outside_its_list_or_shape(
    product: Product, tmp_path: Path, options: dict
) -> None:
    """An --include name the format does not list, or a --machine-id of the wrong shape: no file, no value echoed."""
    with pytest.raises(product.error) as refused:
        _write(product, tmp_path, [_agent(2)], **options)
    assert MARKER not in str(refused.value)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.unhappy
def test_write_record_refuses_a_scan_record_that_fails_validation(product: Product, tmp_path: Path) -> None:
    """The scan record cannot be refused line by line: if it fails validate_line, no file is written."""
    write = product.function("write_record")
    fields = {**_scan_fields(), "machine.os": MARKER}
    with pytest.raises(product.error) as refused:
        write(_machine(_agent(2)), fields, {}, tmp_path)
    assert MARKER not in str(refused.value)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.unhappy
@pytest.mark.parametrize("where", ["scan.uid", "machine.uid", "item_count", "format", 7])
def test_write_record_refuses_scan_fields_that_overwrite_its_own(
    product: Product, tmp_path: Path, where: object
) -> None:
    """The writer owns the common fields, the ids and the counts; scan fields that set one are refused."""
    with pytest.raises(product.error):
        product.function("write_record")(_machine(), {**_scan_fields(), where: "x"}, {}, tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.unhappy
def test_write_record_stops_if_its_partial_name_already_exists(product: Product, tmp_path: Path) -> None:
    """The partial file is created new; if its name is taken, the scan stops and leaves what is there."""
    partial = tmp_path / f".vigil-{VECTOR['machine.uid']}-{SCAN_UID}.jsonl.partial"
    partial.write_text("someone else's", encoding="utf-8")
    with pytest.raises(product.error) as refused:
        _write(product, tmp_path, [_agent(2)])
    assert partial.read_text(encoding="utf-8") == "someone else's"
    assert str(tmp_path) not in str(refused.value)
    assert sorted(p.name for p in tmp_path.iterdir()) == [partial.name]


@pytest.mark.unhappy
def test_write_record_does_not_follow_a_link_planted_at_its_partial_name(product: Product, tmp_path: Path) -> None:
    """A symbolic link at the partial name is not followed; its target is left untouched."""
    target = tmp_path / "target.txt"
    target.write_text("untouched", encoding="utf-8")
    (tmp_path / f".vigil-{VECTOR['machine.uid']}-{SCAN_UID}.jsonl.partial").symlink_to(target)
    with pytest.raises(product.error):
        _write(product, tmp_path, [_agent(2)])
    assert target.read_text(encoding="utf-8") == "untouched"


@pytest.mark.unhappy
def test_write_record_interrupted_rename_leaves_no_file_and_no_partial(
    product: Product, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the rename fails, neither the final file nor the partial is left, and the error names no path."""

    def failing_replace(src: object, dst: object) -> None:
        raise OSError(f"cannot rename {src} to {dst}")

    monkeypatch.setattr(os, "replace", failing_replace)
    with pytest.raises(product.error) as refused:
        _write(product, tmp_path, [_agent(2)])
    assert list(tmp_path.iterdir()) == []
    assert str(tmp_path) not in str(refused.value)
    assert refused.value.__cause__ is None and refused.value.__suppress_context__


@pytest.mark.unhappy
def test_write_record_refuses_an_output_folder_it_cannot_write(product: Product, tmp_path: Path) -> None:
    """A missing output folder: no file, and the error names no path."""
    missing = tmp_path / "missing" / MARKER
    with pytest.raises(product.error) as refused:
        _write(product, missing, [_agent(2)])
    assert MARKER not in str(refused.value)


@pytest.mark.unhappy
def test_write_record_never_writes_a_value_from_a_refused_line_anywhere(
    product: Product, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A refused line's values appear in no file and on neither output stream."""
    broken = _broken(
        1, "install.certificate_name", {"value": MARKER * 9, "strength": "exact", "basis": ["code-signature"]}
    )
    path = _write(product, tmp_path, [_agent(2), broken])
    out = capsys.readouterr()
    assert MARKER not in path.read_text(encoding="utf-8") + out.out + out.err


# --- instance_uid: the formula under 'Identifiers', for the scan to use.
@pytest.mark.happy
@pytest.mark.parametrize("start", [VECTOR["start"], VECTOR["start_time"]])
def test_instance_uid_reproduces_the_document_test_vector(product: Product, start: float) -> None:
    """hex16(U:pid:start), with start rounded down to the whole second."""
    instance_uid = product.function("instance_uid")
    assert instance_uid(VECTOR["U"], VECTOR["pid"], start) == VECTOR["instance_uid"]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("hardware_uuid", "pid", "start"),
    [
        (VECTOR["U"].lower(), 1234, 1796000000),
        (VECTOR["U"], True, 1796000000),
        (VECTOR["U"], -1, 1796000000),
        (VECTOR["U"], 1234, float("nan")),
        (VECTOR["U"], 1234, -5),
        (VECTOR["U"], "1234", 1796000000),
        (None, 1234, 1796000000),
    ],
)
def test_instance_uid_refuses_inputs_outside_the_formula(
    product: Product, hardware_uuid: object, pid: object, start: object
) -> None:
    """A hardware UUID not as macOS prints it, a pid or start that is not a whole non-negative number: ValueError."""
    with pytest.raises(ValueError, match="instance_uid"):
        product.function("instance_uid")(hardware_uuid, pid, start)


@pytest.mark.unhappy
@pytest.mark.parametrize("which", ["answers", "registry entry"])
def test_write_record_refuses_an_agent_whose_answers_or_entry_are_not_a_mapping(
    product: Product, tmp_path: Path, which: str
) -> None:
    """An agent given as anything but a mapping of answers, or with a registry entry that is not one, is named."""
    uid, entry, fields = _agent(1)
    machine = _machine(_agent(2), (uid, entry, fields))
    agents = {_agent(2)[0]: _agent(2)[2], uid: fields}
    if which == "answers":
        agents[uid] = ["not", "a", "mapping"]
    else:
        machine["registry"]["entries"][uid] = ["not", "a", "mapping"]
    path = product.function("write_record")(machine, _scan_fields(), agents, tmp_path)
    assert _lines(path)[0]["item_refused"] == [uid]


@pytest.mark.unhappy
@pytest.mark.parametrize("machine", [[], "machine", None])
def test_write_record_refuses_a_machine_that_is_not_a_mapping(
    product: Product, tmp_path: Path, machine: object
) -> None:
    """The machine mapping must be a mapping; anything else refuses the file."""
    with pytest.raises(product.error):
        product.function("write_record")(machine, _scan_fields(), {}, tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.unhappy
def test_write_record_refuses_scan_fields_that_cannot_be_placed(product: Product, tmp_path: Path) -> None:
    """A scan field under a plain value cannot be placed; the scan record cannot be refused alone, so no file."""
    fields = {**_scan_fields(), "machine.os.deeper": "x"}
    with pytest.raises(product.error):
        product.function("write_record")(_machine(), fields, {}, tmp_path)
    assert list(tmp_path.iterdir()) == []

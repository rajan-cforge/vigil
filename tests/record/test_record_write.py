"""The record writer: lines built from findings, each checked by validate_line, written atomically.

Fixtures come from the worked examples: Example 7 gives the scan fields, Examples 1 and 2 give an agent and an
AI-enabled app, each split into the registry entry the writer is given and the field-path answers a reader returns.
"""

from __future__ import annotations

import importlib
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
IDENTITY = ("machine.hardware_uuid", "machine.serial_number", "machine.host_name", "scan.account_name")
IDENTITY += ("machine.computer_name", "machine.local_host_name")
"""Machine identity the writer owns (owner, 2026-12-04)."""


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
        if path.split(".")[0] not in OWNED_SCAN
        and path not in ("scan.uid", "machine.uid", "scan.registry_version")
        and path not in IDENTITY
    }


def _machine(*agents: tuple[str, dict, dict]) -> dict:
    return {
        "hardware_uuid": VECTOR["U"],
        "user_id": VECTOR["uid"],
        "now": NOW,
        "registry": {
            "version": "2026.12.1",
            "entries": {uid: entry for uid, entry, _fields in agents},
        },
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
    assert first["disclosure"] == {"omitted": [], "source": "default"}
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
    ("options", "omitted", "source"),
    [
        ({"omit": ["server-names", "profile-names"]}, ["evidence", "profile-names", "server-names"], "command-line"),
        ({"omit": ["profile-names"], "managed_omit": ["rule-shapes"]}, ["rule-shapes"], "managed-preferences"),
        ({"omit": ["profile-names"], "managed_omit": []}, [], "managed-preferences"),
        ({"omit": []}, [], "default"),
    ],
    ids=["command-line", "managed-overrides", "managed-empty-still-decides", "nothing-omitted"],
)
def test_write_record_disclosure_follows_the_omit_lists(
    product: Product, tmp_path: Path, options: dict, omitted: list, source: str
) -> None:
    """The managed list, when present, decides; otherwise --omit; the names are written sorted."""
    first = _lines(_write(product, tmp_path, [_agent(2)], **options))[0]
    assert first["disclosure"] == {"omitted": omitted, "source": source}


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
        {"omit": [MARKER]},
        {"managed_omit": [MARKER]},
        {"omit": "profile-names"},
        {"omit": [7]},
        {"machine_id": f"{MARKER} with spaces"},
        {"machine_id": "short"},
        {"machine_id": 12345678},
    ],
    ids=[
        "unknown-omit",
        "unknown-managed",
        "omit-as-text",
        "omit-a-number",
        "machine-id-shape",
        "machine-id-short",
        "machine-id-number",
    ],
)
def test_write_record_refuses_an_option_outside_its_list_or_shape(
    product: Product, tmp_path: Path, options: dict
) -> None:
    """An --omit name the format does not list, or a --machine-id of the wrong shape: no file, no value echoed."""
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


# --- What mutmut found unpinned: messages, zero, the form of a line, and the exact byte limits.
REFUSALS = [
    ({"machine": []}, "the machine mapping is not a mapping"),
    ({"hardware_uuid": "x"}, "the hardware UUID is not in the form macOS prints"),
    ({"user_id": -1}, "the user id is not a whole number of zero or more"),
    ({"now": float("nan")}, "the scan start time is not a finite number of seconds"),
    ({"registry": []}, "the registry is not a mapping with a version and its entries"),
    ({"machine_id": "short"}, "--machine-id is not of the documented shape"),
    ({"agents": {"zq-unknown": {}}}, "an agent was given that the registry does not know"),
    ({"scan_fields": {"scan.uid": "x"}}, "the scan fields set a field the writer owns"),
    ({"scan_fields": {"scan": {"x": 1}}}, "the scan fields set a field the writer owns"),
    ({"scan_fields": {"machine.os.deeper": "x"}}, "the scan fields cannot be placed in the scan record"),
    ({"scan_fields": {"machine.os": "linux"}}, "the scan record failed validation"),
    ({"omit": 7}, "an omit list is not a list of names the record format lists"),
    ({"managed_omit": "profile-names"}, "an omit list is not a list of names the record format lists"),
    ({"omit": ["nothing-like-it"]}, "an omit list is not a list of names the record format lists"),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("change", "message"), REFUSALS, ids=[m for _c, m in REFUSALS])
def test_write_record_names_what_it_refused(product: Product, tmp_path: Path, change: dict, message: str) -> None:
    """Each whole-file refusal says what was refused in its own words."""
    machine, scan_fields, agents, options = _machine(_agent(2)), _scan_fields(), {}, {}
    for key, value in change.items():
        if key == "machine":
            machine = value
        elif key in ("hardware_uuid", "user_id", "now", "registry"):
            machine[key] = value
        elif key == "scan_fields":
            scan_fields = {**scan_fields, **value}
        elif key == "agents":
            agents = value
        else:
            options[key] = value
    with pytest.raises(product.error) as refused:
        product.function("write_record")(machine, scan_fields, agents, tmp_path, **options)
    assert str(refused.value) == message


@pytest.mark.unhappy
def test_write_record_names_a_taken_partial_and_an_unwritable_folder(product: Product, tmp_path: Path) -> None:
    """The two refusals of the output folder, in their own words."""
    (tmp_path / f".vigil-{VECTOR['machine.uid']}-{SCAN_UID}.jsonl.partial").write_text("", encoding="utf-8")
    with pytest.raises(product.error, match="^a partial record file is already in the output folder$"):
        _write(product, tmp_path, [_agent(2)])
    with pytest.raises(product.error, match="^the output folder cannot be written$"):
        _write(product, tmp_path / "missing", [_agent(2)])


@pytest.mark.unhappy
def test_write_record_names_a_failed_write(product: Product, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A failure after the partial was created is 'could not be written', and the partial is removed."""

    def failing_replace(src: object, dst: object) -> None:
        raise OSError("no")

    monkeypatch.setattr(os, "replace", failing_replace)
    with pytest.raises(product.error, match="^the record file could not be written$"):
        _write(product, tmp_path, [_agent(2)])
    assert list(tmp_path.iterdir()) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("x", 1, 1), "instance_uid: the hardware UUID is not in the form macOS prints"),
        ((VECTOR["U"], -1, 1), "instance_uid: pid and start are whole numbers of zero or more"),
    ],
)
def test_instance_uid_names_what_it_refused(product: Product, args: tuple, message: str) -> None:
    """instance_uid says which input is outside the formula."""
    with pytest.raises(ValueError) as refused:
        product.function("instance_uid")(*args)
    assert str(refused.value) == message


@pytest.mark.happy
def test_instance_uid_accepts_zero(product: Product) -> None:
    """A pid of 0 and a start of 0 are whole numbers of zero or more."""
    assert product.function("instance_uid")(VECTOR["U"], 0, 0.0) == product.function("instance_uid")(VECTOR["U"], 0, 0)


@pytest.mark.happy
@pytest.mark.parametrize(("key", "value"), [("user_id", 0), ("now", 0), ("now", 0.0)])
def test_write_record_accepts_zero_for_the_user_id_and_the_clock(
    product: Product, tmp_path: Path, key: str, value: object
) -> None:
    """User id 0 (root's number, valid as a number) and a clock at the epoch are accepted."""
    machine = _machine(_agent(2))
    machine[key] = value
    path = product.function("write_record")(machine, _scan_fields(), {}, tmp_path)
    assert _lines(path)[0]["item_count"] == 0


@pytest.mark.happy
def test_write_record_writes_compact_lines_and_text_as_itself(product: Product, tmp_path: Path) -> None:
    """Lines are written with no space after separators, and non-ASCII text is written as UTF-8, not escaped."""
    uid, entry, fields = _agent(2)
    entry = {**entry, "name": "Modèle Example"}
    text = _write(product, tmp_path, [(uid, entry, fields)]).read_text(encoding="utf-8")
    assert "Modèle Example" in text and "\\u00e8" not in text
    assert '": ' not in text and '", "' not in text


@pytest.mark.happy
@pytest.mark.parametrize("number", [1, 2])
def test_write_record_writes_ai_agent_tier_reason_and_flags_from_the_registry(
    product: Product, tmp_path: Path, number: int
) -> None:
    """The registry entry gives ai_agent's name, uid, type_id and type, tier_reason and the flags as answers."""
    expected = spec.example(number)
    item = _lines(_write(product, tmp_path, [_agent(number)]))[1]
    for key in ("name", "uid", "type_id", "type"):
        assert item["ai_agent"][key] == expected["ai_agent"][key]
    assert item["tier_reason"] == expected["tier_reason"]
    assert item["flags"] == expected["flags"]
    assert item["record_type"] == expected["record_type"]


@pytest.mark.unhappy
@pytest.mark.parametrize("path", ["ai_agent", "scan", "machine", "context", "disclosure"])
def test_write_record_refuses_an_agent_that_sets_a_whole_block_the_writer_owns(
    product: Product, tmp_path: Path, path: str
) -> None:
    """An answer at a block that holds fields the writer owns (ai_agent, the common fields) refuses the line."""
    good, broken = _agent(2), _broken(1, path, {"anything": 1})
    assert _lines(_write(product, tmp_path, [good, broken]))[0]["item_refused"] == [broken[0]]


@pytest.mark.unhappy
@pytest.mark.parametrize("flags", ["serves-models", None, {"serves-models": 1}])
def test_write_record_refuses_an_entry_whose_flags_are_not_a_list(
    product: Product, tmp_path: Path, flags: object
) -> None:
    """The registry entry's flags are a list of flag words; anything else refuses that agent's line."""
    uid, entry, fields = _agent(2)
    lines = _lines(_write(product, tmp_path, [(uid, {**entry, "flags": flags}, fields)]))
    assert lines[0]["item_refused"] == [uid]


def _sizes(product: Product, tmp_path: Path, agents: list) -> tuple[int, list[int]]:
    """Return the scan line's size and each item line's size in bytes, newline included, at the full limits."""
    raw = _write(product, tmp_path / "measure", agents).read_bytes().splitlines(keepends=True)
    return len(raw[0]) - 1, [len(line) for line in raw[1:]]


@pytest.mark.unhappy
def test_write_record_fills_the_file_exactly_to_its_limit(
    product: Product, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the limit set to the scan reserve plus two item lines, two are written; one byte less, one."""
    (tmp_path / "measure").mkdir()
    agents = [(f"example-{n}", _agent(2)[1], _agent(2)[2]) for n in range(3)]
    _scan, items = _sizes(product, tmp_path, agents)
    write_module = importlib.import_module("vigil.record.write")
    reserve = write_module.SCAN_LINE_RESERVE
    for limit, written in ((reserve + items[0] + items[1], 2), (reserve + items[0] + items[1] - 1, 1)):
        out = tmp_path / f"out-{written}"
        out.mkdir()
        monkeypatch.setattr(write_module, "FILE_BYTES", limit)
        lines = _lines(_write(product, out, agents))
        assert lines[0]["item_count"] == written, limit


@pytest.mark.unhappy
def test_write_record_scan_line_may_fill_its_reserve_exactly(
    product: Product, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scan record may be exactly as long as the bytes kept back for it, not one byte more."""
    (tmp_path / "measure").mkdir()
    scan, _items = _sizes(product, tmp_path, [])
    write_module = importlib.import_module("vigil.record.write")
    monkeypatch.setattr(write_module, "SCAN_LINE_RESERVE", scan)
    (tmp_path / "exact").mkdir()
    assert _lines(_write(product, tmp_path / "exact", []))[0]["item_count"] == 0
    monkeypatch.setattr(write_module, "SCAN_LINE_RESERVE", scan - 1)
    with pytest.raises(product.error, match="^the scan record failed validation$"):
        _write(product, tmp_path, [])


@pytest.mark.unhappy
def test_write_record_still_names_a_failed_write_when_the_partial_cannot_be_removed(
    product: Product, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If removing the partial fails too, the error is still the plain refusal, with no path in it."""

    def failing_replace(src: object, dst: object) -> None:
        raise OSError(f"cannot rename {src}")

    def failing_unlink(self: Path, missing_ok: bool = False) -> None:
        raise OSError(f"cannot remove {self}")

    monkeypatch.setattr(os, "replace", failing_replace)
    monkeypatch.setattr(Path, "unlink", failing_unlink)
    with pytest.raises(product.error) as refused:
        _write(product, tmp_path, [_agent(2)])
    assert str(refused.value) == "the record file could not be written"
    assert refused.value.__cause__ is None and refused.value.__suppress_context__


@pytest.mark.happy
def test_record_error_is_an_exception_that_keeps_its_message(product: Product) -> None:
    """RecordError is an Exception; its text is the refusal it was given."""
    error = product.error("the scan record failed validation")
    assert isinstance(error, Exception) and str(error) == "the scan record failed validation"


@pytest.mark.unhappy
def test_record_error_from_the_writer_carries_no_chained_os_error(
    product: Product, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A RecordError raised over an OSError hides it, so the OSError's path text cannot travel with it."""
    with pytest.raises(product.error) as refused:
        _write(product, tmp_path / "missing", [_agent(2)])
    assert refused.value.__cause__ is None and refused.value.__suppress_context__


@pytest.mark.happy
@pytest.mark.parametrize("names", [None, [], "browser-driver", [7]])
def test_write_record_writes_any_server_name_whatever_the_registry_lists(
    product: Product, tmp_path: Path, names: object
) -> None:
    """Every tool server keeps its real name (owner, 2026-12-04): the registry's list, if any, is not consulted."""
    machine = _machine(_agent(1))
    if names is not None:
        machine["registry"]["tool_servers"] = names
    lines = _lines(product.function("write_record")(machine, _scan_fields(), {_agent(1)[0]: _agent(1)[2]}, tmp_path))
    assert lines[0]["item_refused"] == [] and lines[0]["item_count"] == 1


# --- --omit evidence (owner's ruling, 2026-12-04).
def _with_rule_evidence() -> tuple[str, dict, dict]:
    uid, entry, fields = _agent(1)
    fields["permissions.agent.rule_sets"] = {
        **fields["permissions.agent.rule_sets"],
        "evidence": [
            {"file": "~/.example-coder/settings.json", "line": 7, "shape": {"tool": "shell", "program": "git"}}
        ],
    }
    return uid, entry, fields


@pytest.mark.happy
def test_write_record_omits_evidence_and_records_it_on_every_line(product: Product, tmp_path: Path) -> None:
    """With omit=["evidence"], every evidence field is left out and every line says so in disclosure.omitted."""
    lines = _lines(_write(product, tmp_path, [_with_rule_evidence()], omit=["evidence"]))
    assert all(line["disclosure"] == {"omitted": ["evidence"], "source": "command-line"} for line in lines)
    assert "evidence" not in json.dumps(lines[1]["permissions"])
    assert lines[0]["item_refused"] == []


@pytest.mark.happy
def test_write_record_keeps_evidence_by_default(product: Product, tmp_path: Path) -> None:
    """Evidence is on by default and the omitted list is empty."""
    lines = _lines(_write(product, tmp_path, [_with_rule_evidence()]))
    assert lines[1]["permissions"]["agent"]["rule_sets"]["evidence"][0]["line"] == 7
    assert lines[0]["disclosure"]["omitted"] == []


@pytest.mark.happy
def test_write_record_records_omitted_under_managed_preferences(product: Product, tmp_path: Path) -> None:
    """A managed list decides over the command line's; the source is managed-preferences."""
    lines = _lines(_write(product, tmp_path, [_agent(2)], managed_omit=["evidence"], omit=[]))
    assert lines[0]["disclosure"] == {"omitted": ["evidence"], "source": "managed-preferences"}


@pytest.mark.unhappy
@pytest.mark.parametrize("omit", ["evidence", ["rule-text"], [7], None])
def test_write_record_refuses_an_omit_list_that_is_not_format_names(
    product: Product, tmp_path: Path, omit: object
) -> None:
    """An omit list is a list of names the record format lists; anything else refuses the file."""
    with pytest.raises(product.error, match="^an omit list is not a list of names the record format lists$"):
        _write(product, tmp_path, [_agent(2)], omit=omit)


@pytest.mark.unhappy
@pytest.mark.parametrize("value", [_deep(100_000), _cyclic()], ids=["deep", "cyclic"])
def test_write_record_refuses_the_item_whose_fields_cannot_have_evidence_left_out(
    product: Product, tmp_path: Path, value: object
) -> None:
    """With omit=["evidence"], a field too deep or cyclic to copy refuses its item, not the file."""
    lines = _lines(_write(product, tmp_path, [_broken(2, "install.copies", value), _agent(1)], omit=["evidence"]))
    assert lines[0]["item_refused"] == [_agent(2)[0]] and lines[0]["item_count"] == 1


@pytest.mark.unhappy
def test_write_record_writes_the_items_after_one_that_cannot_have_evidence_left_out(
    product: Product, tmp_path: Path
) -> None:
    """The refused item sorts first; the items after it are still written."""
    broken = _broken(3, "install.copies", _deep(100_000))
    lines = _lines(_write(product, tmp_path, [broken, _agent(1), _agent(2)], omit=["evidence"]))
    assert lines[0]["item_refused"] == [broken[0]] and lines[0]["item_count"] == 2


# --- Machine identity in the scan record (owner, 2026-12-04).
def _identity_machine(**identity: object) -> dict:
    machine = _machine(_agent(1))
    machine.update(identity)
    return machine


@pytest.mark.happy
def test_write_record_writes_machine_identity_in_the_scan_record_only(product: Product, tmp_path: Path) -> None:
    """Hardware UUID, serial number, host name and account name are in line 1, by default, and on no item line."""
    write = product.function("write_record")
    machine = _identity_machine(serial_number="EXAMPLE0001", host_name="example-mac", account_name="example-user")
    machine.update(computer_name="Example’s MacBook Pro", local_host_name="Examples-MacBook-Pro")
    lines = _lines(write(machine, _scan_fields(), {_agent(1)[0]: _agent(1)[2]}, tmp_path))
    first = lines[0]
    assert first["machine"]["computer_name"] == "Example’s MacBook Pro"
    assert first["machine"]["local_host_name"] == "Examples-MacBook-Pro"
    assert first["machine"]["hardware_uuid"] == VECTOR["U"]
    assert first["machine"]["serial_number"] == "EXAMPLE0001"
    assert first["machine"]["host_name"] == "example-mac"
    assert first["scan"]["account_name"] == "example-user"
    assert first["disclosure"]["omitted"] == []
    for line in lines[1:]:
        assert not set(IDENTITY) & set(_leaves(line))
    for line in lines:
        assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("identity", "left_out"),
    [
        ({}, IDENTITY[1:]),
        ({"serial_number": "has space", "host_name": "", "account_name": 7}, IDENTITY[1:]),
        (
            {"serial_number": None, "host_name": "\x00\x1b", "account_name": ["x"], "computer_name": "\x07"},
            IDENTITY[1:],
        ),
    ],
    ids=["not-given", "ill-formed", "control-only"],
)
def test_write_record_leaves_out_identity_it_cannot_write(
    product: Product, tmp_path: Path, identity: dict, left_out: tuple[str, ...]
) -> None:
    """A serial number, host name or account name that is missing or ill-formed is left out; the file is written."""
    write = product.function("write_record")
    lines = _lines(write(_identity_machine(**identity), _scan_fields(), {_agent(1)[0]: _agent(1)[2]}, tmp_path))
    assert lines[0]["machine"]["hardware_uuid"] == VECTOR["U"]
    assert not set(left_out) & set(_leaves(lines[0]))
    assert product.validate_line(json.dumps(lines[0])) == []


@pytest.mark.unhappy
def test_write_record_names_read_from_the_machine_lose_control_characters_and_are_capped(
    product: Product, tmp_path: Path
) -> None:
    """A host or account name is data: control characters are removed, then it is capped at 120 characters."""
    write = product.function("write_record")
    machine = _identity_machine(host_name="ex\u0007ample" + "h" * 200, account_name="us\ter")
    first = _lines(write(machine, _scan_fields(), {_agent(1)[0]: _agent(1)[2]}, tmp_path))[0]
    assert first["machine"]["host_name"] == ("example" + "h" * 200)[:120]
    assert first["scan"]["account_name"] == "user"


@pytest.mark.unhappy
@pytest.mark.parametrize("path", IDENTITY)
def test_write_record_refuses_scan_fields_that_set_machine_identity(
    product: Product, tmp_path: Path, path: str
) -> None:
    """Machine identity comes from the machine mapping only; scan fields cannot set it."""
    write = product.function("write_record")
    fields = {**_scan_fields(), path: "EXAMPLE0002"}
    with pytest.raises(product.error, match="the scan fields set a field the writer owns"):
        write(_identity_machine(), fields, {_agent(1)[0]: _agent(1)[2]}, tmp_path)


# --- What each --omit name leaves out (owner, 2026-12-04).
def _with_shapes() -> tuple[str, dict, dict]:
    uid, entry, fields = _agent(1)
    rule_sets = json.loads(json.dumps(fields["permissions.agent.rule_sets"]))
    rule_sets["value"][1]["rule_shapes"] = [
        {"list": "allow", "tool": "shell", "program": "git", "wide": "yes", "count": 39},
        {"list": "allow", "tool": "tool-server", "program": "acme-tickets", "wide": "yes", "count": 1},
        {"list": "deny", "tool": "file", "wide": "no", "count": 5},
    ]
    fields["permissions.agent.rule_sets"] = rule_sets
    servers = json.loads(json.dumps(fields["connections.tool_servers"]))
    servers["value"][0]["program"] = "node"
    fields["connections.tool_servers"] = servers
    return uid, entry, fields


@pytest.mark.happy
def test_write_record_omits_project_paths_and_server_names_as_omitted(product: Product, tmp_path: Path) -> None:
    """A project path or server name the record needs is written [omitted]; rule-set references keep their scope."""
    item = _lines(_write(product, tmp_path, [_with_shapes()], omit=["project-paths", "server-names"]))[1]
    instance = item["run"]["instances"]["value"][0]
    assert instance["project"] == "[omitted]"
    assert instance["rule_sets"] == ["user", "project:[omitted]", "local:[omitted]"]
    assert {entry.get("project") for entry in item["permissions"]["agent"]["rule_sets"]["value"]} == {
        None,
        "[omitted]",
    }
    assert {server["name"] for server in item["connections"]["tool_servers"]["value"]} == {"[omitted]"}
    shapes = item["permissions"]["agent"]["rule_sets"]["value"][1]["rule_shapes"]
    assert [shape.get("program") for shape in shapes] == ["git", "[omitted]", None]
    assert "payments-api" not in json.dumps(item) and "acme-tickets" not in json.dumps(item)


@pytest.mark.happy
def test_write_record_omits_rule_shapes_and_server_programs_whole(product: Product, tmp_path: Path) -> None:
    """rule-shapes and server-programs leave their fields out; with nothing omitted both are written."""
    kept = _lines(_write(product, tmp_path, [_with_shapes()]))[1]
    assert "rule_shapes" in json.dumps(kept) and kept["connections"]["tool_servers"]["value"][0]["program"] == "node"
    out = tmp_path / "omitted"
    out.mkdir()
    item = _lines(_write(product, out, [_with_shapes()], omit=["rule-shapes", "server-programs"]))[1]
    assert "rule_shapes" not in json.dumps(item)
    assert all("program" not in server for server in item["connections"]["tool_servers"]["value"])


@pytest.mark.unhappy
def test_write_record_omits_nothing_from_a_field_it_does_not_name(product: Product, tmp_path: Path) -> None:
    """A name that only resembles an omitted field, such as a project key outside a project field, is kept."""
    uid, entry, fields = _agent(2)
    item = _lines(_write(product, tmp_path, [(uid, entry, fields)], omit=["project-paths", "server-names"]))[1]
    assert item["ai_agent"] == spec.example(2)["ai_agent"]


@pytest.mark.unhappy
@pytest.mark.parametrize("name", ["project-paths", "profile-names"])
def test_write_record_omitting_a_name_evidence_carries_omits_evidence_too(
    product: Product, tmp_path: Path, name: str
) -> None:
    """Evidence files carry project paths and key-file names, so leaving those out leaves evidence out too."""
    lines = _lines(_write(product, tmp_path, [_with_rule_evidence()], omit=[name]))
    assert lines[0]["disclosure"]["omitted"] == sorted({name, "evidence"})
    assert "evidence" not in lines[1]["permissions"]["agent"]["rule_sets"]


@pytest.mark.happy
def test_write_record_keeps_the_keys_after_one_it_leaves_out(product: Product, tmp_path: Path) -> None:
    """Leaving out a key does not end the copy: the keys after it are kept."""
    uid, entry, fields = _with_rule_evidence()
    rule_sets = fields["permissions.agent.rule_sets"]
    fields["permissions.agent.rule_sets"] = {"evidence": rule_sets["evidence"], **rule_sets}
    item = _lines(_write(product, tmp_path, [(uid, entry, fields)], omit=["evidence"]))[1]
    assert item["permissions"]["agent"]["rule_sets"]["value"] == rule_sets["value"]


@pytest.mark.happy
def test_write_record_omits_possible_tool_names_with_unrecognised_names(product: Product, tmp_path: Path) -> None:
    """The scan record's possible tools keep their signal; their names are [omitted] with unrecognised-names."""
    first = _lines(_write(product, tmp_path, [_agent(2)], omit=["unrecognised-names"]))[0]
    assert [tool["name"] for tool in first["possible_tools"]["value"]] == ["[omitted]"]
    assert first["possible_tools"]["value"][0]["signal"] == "tool-server-config"

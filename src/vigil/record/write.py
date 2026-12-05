"""Build the record lines from findings, check each with validate_line, and write the file atomically.

docs/record-format.md, "The file", "Every line" and "Identifiers". The writer takes the machine mapping (hardware
UUID, user id, clock and registry) and, per agent, a mapping from record field path to answer object. It never reads
the machine. A line it cannot write, or that fails validate_line, is not written: its registry id is named in the
scan record's item_refused. A RecordError refuses the whole file; its message never repeats a value it was given.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import time
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path

from vigil.record.validate import validate_line
from vigil.record.vocab import in_vocabulary

FORMAT = "vigil.record/1.0"
ITEM_LIMIT = 500
FILE_BYTES = 16 * 1024 * 1024
SCAN_LINE_RESERVE = 64 * 1024
"""Bytes kept back for the scan record, which is built last and written first."""

_HARDWARE_UUID = re.compile(r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}")
_MACHINE_ID = re.compile(r"[A-Za-z0-9-]{8,64}")
_ITEM_OWNED = frozenset({"format", "record_type", "observed_at", "scan", "machine", "disclosure", "context"})
_ITEM_OWNED |= {"tier_reason", "flags", "ai_agent.name", "ai_agent.uid", "ai_agent.type_id", "ai_agent.type"}
_SCAN_OWNED = frozenset({"format", "record_type", "observed_at", "scan.uid", "machine.uid", "disclosure", "context"})
_SCAN_OWNED |= {"scan.registry_version", "item_count", "item_refused"}
_OMITTED = "[omitted]"
_IDENTIFIER_OMITS = frozenset({"credential-identifiers", "profile-names", "account-names"})
"""Omit names that leave out every credentials.in_reach[].identifiers list, whose names they cover."""
_SERVERS = "connections.tool_servers.value[]"
_REFERENCES = "run.instances.value[].rule_sets[]"
_SCAN_OWNED |= {"machine.hardware_uuid", "machine.serial_number", "machine.host_name", "scan.account_name"}
_SCAN_OWNED |= {"machine.computer_name", "machine.local_host_name"}
_SERIAL = re.compile(r"[A-Za-z0-9]{1,32}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
NAME_LIMIT = 120
"""A name read from the machine loses its control characters and is then capped ('Names read from the machine')."""


class RecordError(Exception):
    """The whole record file is refused. The message names what was refused, never a value."""


def _hex16(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _whole(number: object) -> bool:
    return type(number) is int and number >= 0


def _seconds(number: object) -> bool:
    return type(number) in (int, float) and math.isfinite(number) and number >= 0


def instance_uid(hardware_uuid: str, pid: int, start: float) -> str:
    """Return hex16(U:pid:start), start rounded down to the whole second ('Identifiers')."""
    if not (isinstance(hardware_uuid, str) and _HARDWARE_UUID.fullmatch(hardware_uuid)):
        raise ValueError("instance_uid: the hardware UUID is not in the form macOS prints")
    if not _whole(pid) or not _seconds(start):
        raise ValueError("instance_uid: pid and start are whole numbers of zero or more")
    return _hex16(f"{hardware_uuid}:{pid}:{math.floor(start)}")


def _owns(path: str, owned: frozenset[str]) -> bool:
    return any(path == name or path.startswith(f"{name}.") or name.startswith(f"{path}.") for name in owned)


def _place(line: dict, path: object, value: object) -> bool:
    """Put a value at a dotted path; False when the path is not text or runs into a value already placed."""
    if not isinstance(path, str) or not all(path.split(".")):
        return False
    *parents, key = path.split(".")
    node = line
    for part in parents:
        node = node.setdefault(part, {})
        if not isinstance(node, dict):
            return False
    if key in node:
        return False
    node[key] = value
    return True


def _text(line: dict) -> str | None:
    """Serialise one line, or None when json cannot write it. NaN is written, then refused by validate_line."""
    try:
        return json.dumps(line, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        return None


def _check_machine(machine: object) -> tuple[str, int, float, str, Mapping[str, Mapping], frozenset[str]]:
    if not isinstance(machine, Mapping):
        raise RecordError("the machine mapping is not a mapping")
    hardware_uuid, user_id, now = machine.get("hardware_uuid"), machine.get("user_id"), machine.get("now")
    if not (isinstance(hardware_uuid, str) and _HARDWARE_UUID.fullmatch(hardware_uuid)):
        raise RecordError("the hardware UUID is not in the form macOS prints")
    if not _whole(user_id):
        raise RecordError("the user id is not a whole number of zero or more")
    if not _seconds(now):
        raise RecordError("the scan start time is not a finite number of seconds")
    registry = machine.get("registry")
    version = registry.get("version") if isinstance(registry, Mapping) else None
    entries = registry.get("entries") if isinstance(registry, Mapping) else None
    if not isinstance(version, str) or not isinstance(entries, Mapping):
        raise RecordError("the registry is not a mapping with a version and its entries")
    return hardware_uuid, user_id, now, version, entries


def _omit(node: object, omitted: list[str], path: str = "") -> object:
    """Return a copy with what the omit names leave out ("How a company leaves things out")."""
    if isinstance(node, list):
        return [_omit(value, omitted, f"{path}[]") for value in node]
    if not isinstance(node, dict):
        if "project-paths" in omitted and isinstance(node, str) and path.endswith(".value[].project"):
            return _OMITTED
        if "project-paths" in omitted and isinstance(node, str) and path == _REFERENCES and ":" in node:
            return f"{node.split(':')[0]}:{_OMITTED}"
        if "unrecognised-names" in omitted and path == "possible_tools.value[].name":
            return _OMITTED
        return _OMITTED if "server-names" in omitted and path == _SERVERS + ".name" else node
    copy: dict = {}
    for key, value in node.items():
        dropped = {"evidence": "evidence", "rule_shapes": "rule-shapes"}.get(str(key))
        if key == "identifiers" and _IDENTIFIER_OMITS & set(omitted):
            continue
        if dropped in omitted or (key == "program" and path == _SERVERS and "server-programs" in omitted):
            continue
        server = key == "program" and node.get("tool") == "tool-server" and "server-names" in omitted
        copy[key] = _OMITTED if server else _omit(value, omitted, f"{path}.{key}" if path else str(key))
    return copy


def _omitted(omit: object) -> list[str]:
    names = not isinstance(omit, str) and isinstance(omit, Sequence)
    if not names or not all(in_vocabulary("disclosure.omitted", name) for name in omit):
        raise RecordError("an omit list is not a list of names the record format lists")
    return sorted(set(omit))


def _identity(machine: Mapping[str, object], hardware_uuid: str) -> dict[str, str]:
    """Machine identity for the scan record (owner, 2026-12-04); a value that cannot be written is left out."""
    found = {"machine.hardware_uuid": hardware_uuid}
    serial = machine.get("serial_number")
    if isinstance(serial, str) and _SERIAL.fullmatch(serial):
        found["machine.serial_number"] = serial
    names = ("host_name", "computer_name", "local_host_name")
    for key, path in (*((name, f"machine.{name}") for name in names), ("account_name", "scan.account_name")):
        name = machine.get(key)
        name = _CONTROL.sub("", name)[:NAME_LIMIT] if isinstance(name, str) else ""
        if name:
            found[path] = name
    return found


def _disclosure(omit: object, managed_omit: object) -> dict[str, object]:
    names, source = (managed_omit, "managed-preferences") if managed_omit is not None else (omit, "command-line")
    omitted = _omitted(names)
    omitted = sorted({*omitted, "evidence"}) if {"project-paths", "profile-names"} & set(omitted) else omitted
    return {"omitted": omitted, "source": "default" if source == "command-line" and not omitted else source}


def _common(record_type: object, observed_at: str, scan_uid: str, machine_uid: str, shared: dict) -> dict:
    return {
        "format": FORMAT,
        "record_type": record_type,
        "observed_at": observed_at,
        "scan": {"uid": scan_uid},
        "machine": {"uid": machine_uid},
        **json.loads(json.dumps(shared)),
    }


def _item_line(parts: tuple[str, str, str, dict], uid: str, entry: object, fields: object) -> str | None:
    """Build and check one item line; None when it cannot be written or fails validate_line."""
    if not isinstance(entry, Mapping) or not isinstance(fields, Mapping):
        return None
    flags = entry.get("flags")
    if not isinstance(flags, list):
        return None
    line = {
        **_common(entry.get("record_type"), *parts),
        "ai_agent": {"name": entry.get("name"), "uid": uid, "type_id": entry.get("type_id"), "type": entry.get("type")},
        "tier_reason": entry.get("tier_reason"),
        "flags": [{"value": f, "strength": "exact", "basis": ["registry"]} for f in flags],
    }
    for path, value in fields.items():
        if not isinstance(path, str) or _owns(path, _ITEM_OWNED) or not _place(line, path, value):
            return None
    text = _text(line)
    return text if text is not None and validate_line(text) == [] else None


def write_record(
    machine: Mapping[str, object],
    scan_fields: Mapping[str, object],
    agents: Mapping[str, Mapping[str, object]],
    out_dir: Path,
    *,
    omit: Sequence[str] = (),
    managed_omit: Sequence[str] | None = None,
    machine_id: str | None = None,
) -> Path:
    """Write one record file: the scan record, then one checked line per agent; return its path."""
    hardware_uuid, user_id, now, registry_version, entries = _check_machine(machine)
    if machine_id is not None and not (isinstance(machine_id, str) and _MACHINE_ID.fullmatch(machine_id)):
        raise RecordError("--machine-id is not of the documented shape")
    if not isinstance(agents, Mapping) or any(uid not in entries for uid in agents):
        raise RecordError("an agent was given that the registry does not know")
    if not isinstance(scan_fields, Mapping) or any(
        not isinstance(p, str) or _owns(p, _SCAN_OWNED) for p in scan_fields
    ):
        raise RecordError("the scan fields set a field the writer owns")
    disclosure = _disclosure(omit, managed_omit)
    omitted = disclosure["omitted"]
    machine_uid = machine_id if machine_id is not None else _hex16(hardware_uuid)
    scan_uid = str(uuid.uuid4())
    shared = {
        "disclosure": disclosure,
        "context": {"run_as": "user", "user_uid": _hex16(f"{hardware_uuid}:{user_id}")},
    }
    observed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(math.floor(now)))
    parts = (observed_at, scan_uid, machine_uid, shared)

    written: list[str] = []
    refused: list[str] = []
    size = 0
    for uid in sorted(agents):
        try:
            fields = _omit(agents[uid], omitted)
        except RecursionError:
            refused.append(uid)
            continue
        text = _item_line(parts, uid, entries[uid], fields)
        if (
            text is None
            or len(written) >= ITEM_LIMIT
            or size + len(text.encode("utf-8")) + 1 > FILE_BYTES - SCAN_LINE_RESERVE
        ):
            refused.append(uid)
            continue
        written.append(text)
        size += len(text.encode("utf-8")) + 1

    scan_line = _common("scan", *parts)
    scan_line["scan"]["registry_version"] = registry_version
    for path, value in _identity(machine, hardware_uuid).items():
        _place(scan_line, path, value)
    for path, value in _omit(dict(scan_fields), omitted).items():
        if not _place(scan_line, path, value):
            raise RecordError("the scan fields cannot be placed in the scan record")
    scan_line["item_count"] = len(written)
    scan_line["item_refused"] = sorted(refused)
    scan_text = _text(scan_line)
    if scan_text is None or validate_line(scan_text) != [] or len(scan_text.encode("utf-8")) > SCAN_LINE_RESERVE:
        raise RecordError("the scan record failed validation")
    return _write_atomically(Path(out_dir), f"vigil-{machine_uid}-{scan_uid}.jsonl", [scan_text, *written])


def _write_atomically(out_dir: Path, name: str, lines: list[str]) -> Path:
    """Write .<name>.partial, created new with mode 600, flush it to disk, then rename it.

    O_CREAT with O_EXCL fails on any existing name, a symbolic link included, so a planted link is never followed.
    """
    final, partial = out_dir / name, out_dir / f".{name}.partial"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        descriptor = os.open(partial, flags, 0o600)
    except FileExistsError:
        raise RecordError("a partial record file is already in the output folder") from None
    except OSError:
        raise RecordError("the output folder cannot be written") from None
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write("".join(f"{line}\n" for line in lines).encode())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(partial, final)
    except OSError:
        with contextlib.suppress(OSError):
            partial.unlink()
        raise RecordError("the record file could not be written") from None
    return final

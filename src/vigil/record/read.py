"""Read one record file as a report does: docs/record-format.md, "What the fleet reader checks".

Every file is untrusted input. A line is rejected, counted and skipped only when it is not JSON, a common field is
missing or malformed, or it breaches a limit. Any other value validate_line finds bad is replaced by INVALID and
counted; at a newer minor version a value outside its vocabulary is kept, marked unrecognised, and counted. The
writer's own disclosure rules are not the reader's to enforce. A file over the size limit, one that cannot be read,
or one of an unknown major version is refused by a fixed sentence. Nothing here raises on a file's content, and no
message repeats what was read.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from vigil.record.validate import LINE_BYTES, _scalar, validate_line
from vigil.record.vocab import in_vocabulary
from vigil.record.write import FILE_BYTES, ITEM_LIMIT

INVALID: dict[str, str] = {"vigil_reader": "invalid value"}
"""Stands in for a value that is not well formed ("invalid value")."""
UNRECOGNISED = "unrecognised value"

_FORMAT = re.compile(r"vigil\.record/([0-9]{1,6})\.([0-9]{1,6})")
_COMMON = ("format", "record_type", "observed_at", "scan.uid", "machine.uid", "disclosure", "context")
_OPEN_AT_NEWER = frozenset({"disclosure.included[]", "disclosure.source", "context.run_as"})
_VOCABULARY = "not a value of the "
_ANSWER_PARTS = frozenset({"strength", "reason", "coverage", "basis", "missing"})
_WRITERS_RULES = ("a replacement name or a name the registry knows",)
_TOKENS = re.compile(r"\[\]|[^.\[\]]+")
_TOO_BIG = "the file is larger than the 16 MiB limit"
_UNREADABLE = "the file cannot be read"
_UNKNOWN_MAJOR = "the record format version is not one this reader knows"


@dataclass(frozen=True)
class RecordFile:
    """One record file as read: its scan record, its item records, and what was refused, rejected or replaced."""

    scan: dict | None = None
    items: tuple[dict, ...] = ()
    refused: str | None = None
    rejected_lines: int = 0
    invalid_values: int = 0
    unrecognised_values: int = 0


class _Reject(Exception):
    """The line is rejected and counted."""


class _UnknownMajor(Exception):
    """The file is of a major version this reader does not know."""


def _bytes(path: object) -> bytes | str:
    """Return the file's bytes, or the sentence that refuses it."""
    if not isinstance(path, str | os.PathLike):
        return _UNREADABLE
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except (OSError, ValueError):
        return _UNREADABLE
    try:
        with os.fdopen(descriptor, "rb") as handle:
            status = os.fstat(handle.fileno())
            if not stat.S_ISREG(status.st_mode):
                return _UNREADABLE
            if status.st_size > FILE_BYTES:
                return _TOO_BIG
            data = handle.read(FILE_BYTES + 1)
    except OSError:
        return _UNREADABLE
    return _TOO_BIG if len(data) > FILE_BYTES else data


def _refuse_constant(_name: str) -> float:
    raise _Reject


def _replace(node: object, tokens: list[str], make: Callable[[object], object | None]) -> int:
    """Replace every node the tokens reach with make(node), where it gives one; return how many were replaced."""
    head, rest = tokens[0], tokens[1:]
    if head == "[]":
        children = list(range(len(node))) if isinstance(node, list) else []
    else:
        children = [key for key in (node if isinstance(node, dict) else ()) if head in ("*", key)]
    count = 0
    for key in children:
        if rest:
            count += _replace(node[key], rest, make)
            continue
        new = make(node[key])
        if new is not None:
            node[key] = new
            count += 1
    return count


def _maker(path: str, message: str, newer: bool, line: dict) -> tuple[Callable[[object], object | None], bool]:
    """How to replace a bad value: (make, unrecognised). A scalar is replaced only if it is itself the bad one."""
    vocabulary = message[len(_VOCABULARY) : -len(" vocabulary")] if message.startswith(_VOCABULARY) else None
    unrecognised = newer and vocabulary is not None

    def make(node: object) -> object | None:
        if vocabulary is not None and not isinstance(node, dict | list) and in_vocabulary(vocabulary, node):
            return None
        if vocabulary is None and not isinstance(node, dict | list) and not _scalar(path, node, line):
            return None
        if node == INVALID or (isinstance(node, dict) and node.get("vigil_reader") == UNRECOGNISED):
            return None
        return {"vigil_reader": UNRECOGNISED, "value": node} if unrecognised else dict(INVALID)

    return make, unrecognised


def _common(path: str) -> bool:
    return any(path == name or path.startswith((f"{name}.", f"{name}[")) for name in _COMMON)


def _line(raw: bytes) -> tuple[dict, int, int]:
    """Read one line: (the line with bad values replaced, invalid count, unrecognised count), or raise _Reject."""
    if len(raw) > LINE_BYTES:
        raise _Reject
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_refuse_constant)
        probe = json.dumps({**data, "format": "vigil.record/1.0"}) if isinstance(data, dict) else ""
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _Reject from None
    shape = (
        _FORMAT.fullmatch(data.get("format"))
        if isinstance(data, dict) and isinstance(data.get("format"), str)
        else None
    )
    if shape is None:
        raise _Reject
    if int(shape.group(1)) != 1:
        raise _UnknownMajor
    newer = int(shape.group(2)) > 0
    problems = validate_line(probe)
    invalid = unrecognised = 0
    for problem in dict.fromkeys(problems):
        path, _, message = problem.partition(": ")
        if path == "line" or message == "more entries than the limit" or path == "record_type":
            raise _Reject
        if _common(path) and not (newer and path in _OPEN_AT_NEWER and message.startswith(_VOCABULARY)):
            raise _Reject
        if any(rule in message for rule in _WRITERS_RULES):
            continue
        tokens = _TOKENS.findall(path)
        if tokens[-1] in _ANSWER_PARTS:
            tokens = tokens[:-1] or tokens
        make, marks_unrecognised = _maker(path, message, newer, data)
        count = _replace(data, tokens, make)
        if marks_unrecognised:
            unrecognised += count
        else:
            invalid += count
    return data, invalid, unrecognised


def read_record(path: Path) -> RecordFile:
    """Read one record file; never raises on its content."""
    data = _bytes(path)
    if isinstance(data, str):
        return RecordFile(refused=data)
    scan: dict | None = None
    items: list[dict] = []
    rejected = invalid = unrecognised = 0
    for number, raw in enumerate(data.splitlines()):
        try:
            line, bad, kept = _line(raw)
        except _UnknownMajor:
            return RecordFile(refused=_UNKNOWN_MAJOR)
        except _Reject:
            rejected += 1
            continue
        if line.get("record_type") == "scan":
            if number != 0:
                rejected += 1
                continue
            scan = line
        elif len(items) >= ITEM_LIMIT:
            rejected += 1
            continue
        else:
            items.append(line)
        invalid += bad
        unrecognised += kept
    return RecordFile(scan, tuple(items), None, rejected, invalid, unrecognised)

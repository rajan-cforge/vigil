"""Shared helpers for locating permission evidence and reducing rule shapes."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from itertools import chain, islice
from pathlib import Path

from vigil.readers._json_stream import MAX_JSON_DEPTH, JsonStream
from vigil.readers._rule_stream import stream_json_rule
from vigil.readers.credentials._identifiers import _unique_map
from vigil.readers.credentials.identifiers import _read_text
from vigil.record.vocab import RULE_GROUP_PROGRAMS

_Shape = dict[str, str]
_Mark = tuple[int, _Shape | None]
_Location = tuple[Path, int, _Shape | None]
_MAX_EVIDENCE = 128
_PRIVATE_HOME = re.compile(r"^/(?:Users/(?!Shared(?:/|$))[^/]+|home/[^/]+|(?:private/)?var/root)(?:/|$)")
_TOOLS = {
    "Bash": "shell",
    "command": "shell",
    "unsandboxed": "shell",
    "Read": "file",
    "Edit": "file",
    "Write": "file",
    "Glob": "file",
    "Grep": "file",
    "read_file": "file",
    "write_file": "file",
    "WebFetch": "web",
    "WebSearch": "web",
    "Agent": "subagent",
    "Task": "subagent",
}
_SHELL_PROGRAMS = frozenset(program for group in RULE_GROUP_PROGRAMS.values() for program in group) | {
    "cat",
    "echo",
    "ls",
    "pwd",
}
_PROGRAM = re.compile(r"(?:[A-Za-z_][A-Za-z_0-9]*=[^\s'\"]+\s+)*([A-Za-z0-9._+-]{1,40})(?=[\s:*()]|$)")


def _settings_home(path: Path, suffix: Path) -> Path | None:
    """Infer a home only from a documented user-settings suffix."""
    return path.parents[len(suffix.parts) - 1] if path.parts[-len(suffix.parts) :] == suffix.parts else None


def _evidence_file(path: Path, home: Path | None) -> str | None:
    if (
        not path.is_absolute()
        or ".." in path.parts
        or any(part.startswith(("-Users-", "-home-")) for part in path.parts)
    ):
        return None
    if home is not None and path != home and path.is_relative_to(home):
        file = "~/" + path.relative_to(home).as_posix()
    else:
        file = path.as_posix()
        if _PRIVATE_HOME.match(file):
            return None
    return file if len(file.encode("utf-8", errors="replace")) <= 512 and file.isprintable() else None


def _add_evidence(answer: dict[str, object], facts: Iterable[_Location], home: Path | None) -> None:
    if answer["strength"] == "unknown":
        return
    existing = answer.get("evidence")
    entries = list(existing) if isinstance(existing, list) else []
    limited = False
    for path, line, shape in facts:
        if len(entries) >= _MAX_EVIDENCE:
            limited = True
            break
        file = _evidence_file(path, home)
        if file is None:
            limited = True
            continue
        entry: dict[str, object] = {"file": file, "line": line}
        if shape is not None:
            entry["shape"] = shape
        entries.append(entry)
    if entries:
        answer["evidence"] = sorted(entries, key=lambda entry: (entry["file"], entry["line"]))
    if limited:
        missing = answer.get("missing")
        answer.update(coverage="partial", missing=sorted({"not-looked-at", *(missing or [])}))


def _remember_mark(marks: list[_Mark], mark: _Mark) -> None:
    if len(marks) <= _MAX_EVIDENCE:
        marks.append(mark)


def _rule_mark(
    stream: JsonStream, classify: Callable[[Iterator[str]], str], tool: str | None = "wrapped"
) -> tuple[bytes, str, _Mark]:
    """Take the source line and an allowlisted rule shape from the existing rule stream."""
    stream.ws()
    line = stream.line
    shape: _Shape | None = None

    def inspect(chars: Iterator[str]) -> str:
        nonlocal shape
        if tool is None or tool == "other":
            if tool == "other":
                shape = {"tool": tool}
            return classify(chars)
        prefix = list(islice(chars, 81))
        head = "".join(prefix).lstrip()
        if tool == "wrapped":
            name, separator, rest = head.partition("(")
            reduced = None if name.startswith("mcp__") or name == "mcp" else _TOOLS.get(name.strip(), "other")
            command = rest if separator else ""
        else:
            reduced, command = tool, head
        if reduced is not None:
            shape = {"tool": reduced}
            if reduced == "shell":
                match = _PROGRAM.match(command.lstrip())
                program = match[1] if match else "[other]"
                shape["program"] = program if program in _SHELL_PROGRAMS else "[other]"
        return classify(chain(prefix, chars))

    digest, group = stream_json_rule(stream, inspect)
    return digest, group, (line, shape)


def _at_file(path: Path, marks: Iterable[_Mark]) -> Iterator[_Location]:
    return ((path, line, shape) for line, shape in marks)


def _bound_document(document: dict) -> None:
    stack = [(document, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise ValueError
        if isinstance(node, dict):
            stack.extend((value, depth + 1) for value in node.values())
        elif isinstance(node, list):
            stack.extend((value, depth + 1) for value in node)


def _load_json_object(home: Path, relative: Path) -> tuple[dict | None, str | None]:
    source, _, gap = _read_text(home, relative)
    if source is None:
        return None, gap
    try:
        document = _parse_json_object(source)
    except (ValueError, RecursionError):
        return None, "unreadable"
    return document, None


def _parse_json_object(source: str) -> dict:
    document = json.loads(source, object_pairs_hook=_unique_map)
    if not isinstance(document, dict):
        raise ValueError
    _bound_document(document)
    return document

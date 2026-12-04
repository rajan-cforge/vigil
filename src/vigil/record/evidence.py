"""Check the evidence an answer carries: where it was read, never what the file said.

docs/record-format.md, "Evidence". An answer object or a credentials.in_reach entry may carry ``evidence``, a list
of ``{file, line, shape}``. Problems name field paths only; a path read from the machine is never repeated.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from vigil.record.vocab import in_vocabulary

_KEYS = frozenset({"file", "line", "shape"})
_PROGRAM = re.compile(r"[A-Za-z0-9._+-]{1,40}|\[other\]")
_PROGRAM_TOOLS = frozenset({"shell", "tool-server"})
_HOME_IN_FULL = re.compile(r"/(Users/(?!Shared(/|$))[^/]+|home/[^/]+|(private/)?var/root)(/|$)")
_HOME_ENCODED = re.compile(r"(^|/)-(Users|home)-")
"""A folder named after an absolute path, as some agents name per-project folders: it holds the user name."""
_IN_REACH_ENTRY = "credentials.in_reach.value[]"


def _holders(node: object, shown: Callable[[str], str]) -> Iterator[tuple[str, dict]]:
    """Yield every mapping that holds an evidence key, with its field path (keys passed through shown)."""
    stack: list[tuple[str, object]] = [("", node)]
    while stack:
        here, current = stack.pop()
        if isinstance(current, dict):
            if "evidence" in current:
                yield here, current
            stack.extend((f"{here}.{shown(key)}" if here else shown(key), child) for key, child in current.items())
        elif isinstance(current, list):
            stack.extend((f"{here}[]", child) for child in current)


def _file_ok(file: object) -> bool:
    if not isinstance(file, str):
        return False
    if not (file.startswith("~/") or file.startswith("/")) or _HOME_IN_FULL.match(file) or _HOME_ENCODED.search(file):
        return False
    parts = file.split("/")
    # Canonical form only: no repeated slash, no . or .. part, no trailing slash. A home folder cannot hide.
    return all(part not in ("", ".", "..") for part in parts[1:])


def _shape_ok(shape: object) -> bool:
    if not isinstance(shape, dict) or not set(shape) <= {"tool", "program"}:
        return False
    tool, program = shape.get("tool"), shape.get("program")
    if not in_vocabulary("rule_shapes[].tool", tool):
        return False
    if tool not in _PROGRAM_TOOLS:
        return "program" not in shape
    return isinstance(program, str) and bool(_PROGRAM.fullmatch(program))


def _entry(where: str, entry: dict, credential: bool, servers: set[str]) -> list[str]:
    problems: list[str] = []
    if not set(entry) <= _KEYS:
        problems.append(f"{where}: keys are file, line and shape only")
    if not _file_ok(entry.get("file")):
        problems.append(f"{where}.file: a path, the home folder written as ~")
    if credential and ("line" in entry or "shape" in entry):
        problems.append(f"{where}: a credential entry carries file only")
    if "line" in entry and not (type(entry["line"]) is int and entry["line"] >= 1):
        problems.append(f"{where}.line: a whole number, 1 or more")
    shape = entry.get("shape")
    if "shape" in entry and not _shape_ok(shape):
        problems.append(f"{where}.shape: tool and program only, in the reduced form")
    elif isinstance(shape, dict) and shape.get("tool") == "tool-server" and shape.get("program") not in servers:
        problems.append(f"{where}.shape.program: not a tool-server name in this record")
    return problems


def _server_names(line: dict) -> set[str]:
    connections = line.get("connections")
    servers = connections.get("tool_servers") if isinstance(connections, dict) else None
    value = servers.get("value") if isinstance(servers, dict) else None
    entries = value if isinstance(value, list) else []
    return {entry["name"] for entry in entries if isinstance(entry, dict) and isinstance(entry.get("name"), str)}


def _omitted_problems(line: dict) -> list[str]:
    """Return the problems in disclosure.omitted: a sorted list of vocabulary names without repeats."""
    disclosure = line.get("disclosure")
    if not isinstance(disclosure, dict) or "omitted" not in disclosure:
        return []
    names = disclosure["omitted"]
    valid = isinstance(names, list) and all(in_vocabulary("disclosure.omitted", name) for name in names)
    if not valid or names != sorted(set(names)):
        return ["disclosure.omitted: a sorted list of names from the vocabulary"]
    return []


def evidence_problems(line: dict, shown: Callable[[str], str]) -> list[str]:
    """Return the problems in every evidence field of one parsed line; ``shown`` masks keys read from the machine."""
    disclosure = line.get("disclosure")
    omitted = isinstance(disclosure, dict) and isinstance(disclosure.get("omitted"), list)
    omitted = omitted and "evidence" in disclosure["omitted"]
    servers = _server_names(line)
    problems = _omitted_problems(line)
    for path, holder in _holders(line, shown):
        if "strength" not in holder and path != _IN_REACH_ENTRY:
            problems.append(f"{path}.evidence: only on an answer or a credential entry")
            continue
        if path.startswith("activity."):
            problems.append(f"{path}.evidence: activity answers carry no evidence")
        if omitted:
            problems.append(f"{path}.evidence: left out when disclosure.omitted names evidence")
        evidence = holder["evidence"]
        if not isinstance(evidence, list) or not evidence or not all(isinstance(e, dict) for e in evidence):
            problems.append(f"{path}.evidence: a list of {{file, line, shape}} objects")
            continue
        credential = path.startswith("credentials.")
        for entry in evidence:
            problems.extend(_entry(f"{path}.evidence[]", entry, credential, servers))
    return list(dict.fromkeys(problems))

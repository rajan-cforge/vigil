"""Read the record format document: its vocabulary tables, limits, formulas and worked examples.

Nothing here is hand-copied from the document. Every vocabulary, pattern, limit,
test vector and example the tests use is parsed out of
``docs/record-format.md`` at run time, so the document and the tests
cannot drift apart.
"""

from __future__ import annotations

import functools
import json
import re
from pathlib import Path

DOCUMENT = Path(__file__).resolve().parents[2] / "docs" / "record-format.md"

# Vocabulary rows whose "Values" cell is not a closed list of words.
TYPE_ID_ROW = "ai_agent.type_id / type"
MEMBERSHIP_ROW = "rule group membership"
DEFAULT_MODE_ROW = "rule-set default_mode"
REFERENCE_ROW = "rule_sets reference"
PROJECT_ROW = "project reference"
POWERS_ROW = "extension powers"
REGISTRY_ID_ROW = "registry id"
VERSION_ROW = "version string"
YES_NO_ROW = "yes/no answers"
READER_REASON_ROW = "reader reason in scan_coverage.readers"
TEAM_ID_ROW = "install.team_id"
PORT_ROW = "port"
FEATURES_ROW = "registry features"

_HEADING = re.compile(r"^(#+) (.*)$")
_BACKTICKED = re.compile(r"`([^`]*)`")
_PARENTHESISED = re.compile(r"\([^()]*\)")
_REFERS = re.compile(r"^The `([^`]+)` values")


@functools.lru_cache(maxsize=1)
def document_text() -> str:
    """Return the whole design document."""
    return DOCUMENT.read_text(encoding="utf-8")


def section(title: str) -> str:
    """Return the body of the section with this exact heading, up to the next heading of the same or a higher level."""
    lines = document_text().splitlines()
    for start, line in enumerate(lines):
        match = _HEADING.match(line)
        if match and match.group(2).strip() == title:
            level = len(match.group(1))
            body: list[str] = []
            for following in lines[start + 1 :]:
                nxt = _HEADING.match(following)
                if nxt and len(nxt.group(1)) <= level:
                    break
                body.append(following)
            return "\n".join(body)
    raise LookupError(f"the document has no section headed {title!r}")


def split_row(line: str) -> list[str]:
    """Split one markdown table row into cells; a pipe that is escaped or inside backticks is text."""
    cells: list[str] = []
    current: list[str] = []
    in_code = False
    previous = ""
    for char in line.strip():
        if char == "`":
            in_code = not in_code
        if char == "|" and previous == "\\":
            current[-1] = "|"
        elif char == "|" and not in_code:
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        previous = char
    cells.append("".join(current).strip())
    return cells[1:-1]


def tables(text: str) -> list[list[list[str]]]:
    """Return every markdown table in the text as rows of cells, without header and separator rows."""
    found: list[list[list[str]]] = []
    block: list[str] = []
    for line in [*text.splitlines(), ""]:
        if line.lstrip().startswith("|"):
            block.append(line)
            continue
        if len(block) > 2:
            found.append([split_row(row) for row in block[2:]])
        block = []
    return found


def _table_starting(text: str, first_cell: str) -> list[list[str]]:
    for table in tables(text):
        if table[0][0] == first_cell:
            return table
    raise LookupError(f"no table whose first row starts with {first_cell!r}")


def _plain(cell: str) -> str:
    return cell.replace("`", "").strip()


def _own_words(cell: str) -> tuple[str, ...]:
    """Return the backticked words of the first sentence of a cell, ignoring parenthesised notes.

    A semicolon ends the list only when words follow it; ``; `x``` continues it.
    """
    first_sentence = re.split(r"\.(?:\s|$)|;\s+(?!`)", _PARENTHESISED.sub("", cell))[0]
    return tuple(_BACKTICKED.findall(first_sentence))


def _pattern_in(cell: str) -> str | None:
    for word in _BACKTICKED.findall(cell):
        if word.startswith("^") and word.endswith("$"):
            return word
    return None


@functools.lru_cache(maxsize=1)
def vocabulary_cells() -> dict[str, str]:
    """Return the raw Values cell of every row of the "Vocabularies" table, keyed by the Field cell without
    backticks.
    """
    rows = tables(section("Vocabularies"))[0]
    cells = {_plain(row[0]): row[1] for row in rows}
    if len(cells) != len(rows):
        raise LookupError("the Vocabularies table names a field twice")
    return cells


@functools.lru_cache(maxsize=1)
def patterns() -> dict[str, str]:
    """Return the regular expression of every vocabulary row that is checked by shape and not against a list."""
    found = {name: _pattern_in(cell) for name, cell in vocabulary_cells().items()}
    return {name: pattern for name, pattern in found.items() if pattern}


@functools.lru_cache(maxsize=1)
def vocabularies() -> dict[str, tuple[str, ...]]:
    """Return every closed vocabulary in document order, keyed by the Field cell without backticks.

    A cell that opens "The `X` values" stands for the values of row X followed by its own words.
    """
    cells = vocabulary_cells()
    not_closed = {TYPE_ID_ROW, MEMBERSHIP_ROW, PORT_ROW, FEATURES_ROW, *patterns()}
    closed: dict[str, tuple[str, ...]] = {}
    referring: dict[str, str] = {}
    for name, cell in cells.items():
        if name in not_closed:
            continue
        refers = _REFERS.match(cell)
        if refers:
            referring[name] = refers.group(1)
        else:
            closed[name] = _own_words(cell)
    for name, target in referring.items():
        closed[name] = (*closed[target], *_own_words(cells[name])[1:])
    if "Registry features" not in cells[FEATURES_ROW]:
        raise LookupError("the registry features row no longer points at the Registry features table")
    closed[FEATURES_ROW] = tuple(registry_features())
    return {name: closed[name] for name in cells if name in closed}


@functools.lru_cache(maxsize=1)
def port_range() -> tuple[int, int]:
    """Return the lowest and highest port the ``port`` row allows."""
    numbers = re.findall(r"\d+", vocabulary_cells()[PORT_ROW])
    if len(numbers) != 2:
        raise LookupError("the port row does not give a range of two numbers")
    return int(numbers[0]), int(numbers[1])


@functools.lru_cache(maxsize=1)
def registry_features() -> dict[str, tuple[str, ...]]:
    """Return the "Registry features" table: each feature key, in document order, with the fields it brings in."""
    found: dict[str, tuple[str, ...]] = {}
    for row in tables(section("Registry features"))[0]:
        found[_plain(row[0])] = tuple(_BACKTICKED.findall(_PARENTHESISED.sub("", row[1])))
    return found


def _written_rule() -> str:
    match = re.search(r"\*\*Which fields are written\.\*\*(.*?)\n- \*\*", section("Strength"), flags=re.DOTALL)
    if match is None:
        raise LookupError("the Strength section has no Which fields are written rule")
    return " ".join(match.group(1).split())


@functools.lru_cache(maxsize=1)
def always_written() -> dict[str, tuple[str, ...]]:
    """Return the fields every item record, and every agent record besides, always carries, and those written when
    running.

    Keys: ``item`` (every item record), ``agent`` (every agent record also) and
    ``agent_when_running`` (on an agent record, written when ``run.running`` is ``yes``).
    """
    text = _written_rule()
    parts = re.search(
        r"Every item record always carries:(.*?)\. Every agent record also always carries:(.*?)\."
        r" On an agent record,(.*?) are written when `run\.running` is `yes`",
        text,
    )
    if parts is None:
        raise LookupError("the Which fields are written rule is not in the expected form")
    item, agent, running = (tuple(_BACKTICKED.findall(part)) for part in parts.groups())
    return {"item": item, "agent": agent, "agent_when_running": running}


@functools.lru_cache(maxsize=1)
def signature_exception() -> dict[str, object]:
    """Return the machine-dependent exception under ``signed-program``: which fields drop out on which value."""
    match = re.search(
        r"Under `signed-program`, `([^`]+)` and `([^`]+)` are left out when `([^`]+)` is `([^`]+)`",
        " ".join(section("Strength").split()),
    )
    if match is None:
        raise LookupError("the Strength section does not state the signed-program exception")
    return {"fields": (match.group(1), match.group(2)), "when_field": match.group(3), "when_value": match.group(4)}


@functools.lru_cache(maxsize=1)
def ai_app_feature_keys() -> tuple[str, ...]:
    """Return the feature keys the "Registry features" section says decide fields on an AI-enabled app record."""
    match = re.search(
        r"On an AI-enabled app record the same keys decide(.*?)\.\s*$", section("Registry features"), re.S
    )
    if match is None:
        raise LookupError("the Registry features section says nothing about the AI-enabled app record")
    named = set(_BACKTICKED.findall(match.group(1)))
    keys = tuple(key for key, fields in registry_features().items() if named & set(fields))
    if not named <= {field for key in keys for field in registry_features()[key]}:
        raise LookupError("the AI-enabled app sentence names a field no feature row holds")
    return keys


@functools.lru_cache(maxsize=1)
def ai_app_record_fields() -> tuple[str, ...]:
    """Return the dotted fields the "AI-enabled app record" section lists, expanding ``install`` (``kind``, ...)."""
    text = " ".join(section("AI-enabled app record").split())
    names: list[str] = []
    for prefix, inner in re.findall(r"`([a-z_]+)` \(([^)]*)\)", text):
        names.extend(f"{prefix}.{word}" for word in _BACKTICKED.findall(inner))
    names.extend(_BACKTICKED.findall(re.sub(r"`[a-z_]+` \([^)]*\)", "", text)))
    return tuple(names)


@functools.lru_cache(maxsize=1)
def window_days() -> int:
    """Return the length of the activity window the Agent record table states."""
    match = re.search(r"The window is always (\d+) days", section("Agent record"))
    if match is None:
        raise LookupError("the Agent record table does not state the activity window")
    return int(match.group(1))


@functools.lru_cache(maxsize=1)
def version_order_pairs() -> tuple[tuple[str, str], ...]:
    """Return the (higher, lower) version pairs the OCSF table's ``version`` row states, "x above y" and "x below y"."""
    row = next(row for row in tables(section("OCSF"))[0] if row[0].startswith("`ai_agent.name`"))
    pairs = [(high, low) for high, low in re.findall(r"`([^`]+)` above `([^`]+)`", row[2])]
    pairs.extend((high, low) for low, high in re.findall(r"`([^`]+)` below `([^`]+)`", row[2]))
    return tuple(pairs)


def version_separators() -> str:
    """Return the characters the OCSF table's ``version`` row splits versions on."""
    row = next(row for row in tables(section("OCSF"))[0] if row[0].startswith("`ai_agent.name`"))
    match = re.search(r"Versions are split on ((?:`[^`]+`(?:, | and )?)+)", row[2])
    if match is None:
        raise LookupError("the OCSF table does not say what versions are split on")
    return "".join(_BACKTICKED.findall(match.group(1)))


@functools.lru_cache(maxsize=1)
def vocabulary_common_fields() -> dict[str, tuple[str, ...]]:
    """Return, from each of the three places that name them, the common fields that are also vocabulary fields."""
    pattern = r"The four common fields that are also vocabulary fields \(([^)]*)\)"
    found: dict[str, tuple[str, ...]] = {}
    for title in ("Versioning", "Vocabularies"):
        match = re.search(pattern, section(title))
        if match is None:
            raise LookupError(f"the {title} section does not name the vocabulary-bound common fields")
        found[title] = tuple(_BACKTICKED.findall(match.group(1)))
    reader = re.search(
        r"- Four common fields are also vocabulary fields\.(.*?)\n- ", section("What the fleet reader checks"), re.S
    )
    if reader is None:
        raise LookupError("the reader section does not state the rule for the vocabulary-bound common fields")
    rows = vocabulary_cells()
    found["What the fleet reader checks"] = tuple(
        dict.fromkeys(word for word in _BACKTICKED.findall(reader.group(1)) if word in rows)
    )
    return found


@functools.lru_cache(maxsize=1)
def agent_types() -> dict[int, str | None]:
    """Return the ``ai_agent.type_id`` numbers with their fixed ``type`` caption, or ``None`` where the caption is
    free.
    """
    pairs: dict[int, str | None] = {}
    for part in vocabulary_cells()[TYPE_ID_ROW].split(","):
        words = _BACKTICKED.findall(part)
        pairs[int(words[0])] = words[1] if len(words) > 1 else None
    return pairs


@functools.lru_cache(maxsize=1)
def rule_group_programs() -> dict[str, tuple[str, ...]]:
    """Return, for each rule group whose row lists them, the programs, rules or tool names in that group."""
    groups: dict[str, tuple[str, ...]] = {}
    for row in _table_starting(section("Rule groups"), "`unrestricted-shell`"):
        listed = tuple(_BACKTICKED.findall(row[1]))
        if listed:
            groups[_plain(row[0])] = listed
    return groups


@functools.lru_cache(maxsize=1)
def rule_group_rows() -> tuple[str, ...]:
    """Return every group named in the first column of the rule-group table."""
    return tuple(_plain(row[0]) for row in _table_starting(section("Rule groups"), "`unrestricted-shell`"))


@functools.lru_cache(maxsize=1)
def dropped_groups() -> dict[str, tuple[tuple[str, ...], tuple[str, ...]]]:
    """Return, per starting mode that sets rules aside, the groups dropped for certain and those possibly dropped."""
    modes: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    for row in _table_starting(section("Rule groups"), "`auto`"):
        certain, possible = tuple(_BACKTICKED.findall(row[1])), tuple(_BACKTICKED.findall(row[2]))
        if row[0].startswith("`") and not row[1].startswith(NOT_ARISING):
            modes[_plain(row[0])] = (certain, possible)
    return modes


NOT_ARISING = "Does not arise"


@functools.lru_cache(maxsize=1)
def modes_without_a_range() -> dict[str, str]:
    """Return each starting mode whose row in "What each starting mode sets aside" says the range does not arise."""
    return {
        _plain(row[0]): row[1]
        for row in _table_starting(section("Rule groups"), "`auto`")
        if row[0].startswith("`") and row[1].startswith(NOT_ARISING)
    }


@functools.lru_cache(maxsize=1)
def omit_names() -> tuple[str, ...]:
    """Return the ``--omit`` names from the "How a company leaves things out" table."""
    return tuple(_plain(row[0]) for row in tables(section("How a company leaves things out"))[0])


@functools.lru_cache(maxsize=1)
def common_fields() -> tuple[str, ...]:
    """Return the dotted names of the fields the "Every line" table says each line carries."""
    names: list[str] = []
    for row in tables(section("Every line"))[0]:
        names.extend(_BACKTICKED.findall(row[0]))
    return tuple(names)


@functools.lru_cache(maxsize=1)
def format_name() -> str:
    """Return the ``format`` string of version 1.0 from the "Every line" table."""
    for row in tables(section("Every line"))[0]:
        if _plain(row[0]) == "format":
            return _plain(row[1]).strip('"')
    raise LookupError("the Every line table has no format row")


@functools.lru_cache(maxsize=1)
def scan_record_fields() -> tuple[str, ...]:
    """Return the dotted field names the "Scan record (line 1)" table lists."""
    names: list[str] = []
    for row in tables(section("Scan record (line 1)"))[0]:
        names.extend(_BACKTICKED.findall(row[0]))
    return tuple(names)


@functools.lru_cache(maxsize=1)
def machine_id_pattern() -> str:
    """Return the shape the "Identifiers" table requires of a ``--machine-id`` value."""
    for row in tables(section("Identifiers"))[0]:
        pattern = _pattern_in(row[1])
        if _plain(row[0]) == "machine.uid" and pattern:
            return pattern
    raise LookupError("the Identifiers table gives no pattern for machine.uid")


@functools.lru_cache(maxsize=1)
def identifier_vector() -> dict[str, object]:
    """Return the document's identifier test vector: the inputs and the three expected ids."""
    match = re.search(r"Test vector:(.*?)\n\n", section("Identifiers"), flags=re.DOTALL)
    if match is None:
        raise LookupError("the Identifiers section has no test vector")
    text = " ".join(match.group(1).split())

    def find(pattern: str) -> str:
        found = re.search(pattern, text)
        if found is None:
            raise LookupError(f"the test vector has nothing matching {pattern!r}")
        return found.group(1)

    return {
        "U": find(r"`U` = `([^`]+)`"),
        "uid": int(find(r"`uid` (\d+)")),
        "pid": int(find(r"`pid` (\d+)")),
        "start_time": float(find(r"start time of ([\d.]+) seconds")),
        "start": int(find(r"`start` is (\d+)")),
        "machine.uid": find(r"`machine\.uid` is `([0-9a-f]{16})`"),
        "context.user_uid": find(r"`context\.user_uid` is `([0-9a-f]{16})`"),
        "instance_uid": find(r"`instance_uid` is `([0-9a-f]{16})`"),
    }


@functools.lru_cache(maxsize=1)
def yes_no_paths() -> frozenset[str]:
    """Return where each yes/no answer the vocabulary row lists sits in a line, as a path with ``[]`` for a list
    entry.
    """
    listed = _BACKTICKED.findall(vocabulary_cells()[YES_NO_ROW].split("The fields:")[1])
    paths: list[str] = []
    for name in listed:
        if "." not in name and name != "enabled":
            paths[-1] = f"{paths[-1]}.{name}"
        elif name.startswith("rule_shapes[]."):
            paths.append(f"permissions.agent.rule_sets.value[].{name}")
        elif "[]." in name:
            paths.append(name.replace("[].", ".value[]."))
        else:
            paths.append(f"{name}.value")
    return frozenset(paths)


def _number(text: str) -> int:
    match = re.search(r"([\d,]+)\s*(MiB)?", text)
    if match is None:
        raise LookupError(f"no number in limit cell {text!r}")
    value = int(match.group(1).replace(",", ""))
    return value * 1024 * 1024 if match.group(2) else value


@functools.lru_cache(maxsize=1)
def limits() -> dict[str, int]:
    """Return the reader limits as ``file``, ``line``, ``items``, ``depth``, ``entries``, ``tier_reason``, ``path``
    and ``string``.
    """
    short = {
        "File size": "file",
        "Line size": "line",
        "Item records": "items",
        "Nesting depth": "depth",
        "Entries": "entries",
    }
    parsed: dict[str, int] = {}
    for row in _table_starting(section("What the fleet reader checks"), "File size"):
        if row[0] == "String length":
            for part in row[1].split(";"):
                key = "tier_reason" if "tier_reason" in part else "path" if "a path" in part else "string"
                parsed[key] = _number(part)
            continue
        key = next(name for prefix, name in short.items() if row[0].startswith(prefix))
        parsed[key] = _number(row[1])
    return parsed


@functools.lru_cache(maxsize=1)
def examples() -> dict[int, dict]:
    """Return the worked examples, keyed by their number, each parsed from the first json block under its heading."""
    found: dict[int, dict] = {}
    text = document_text()
    headings = list(re.finditer(r"^## Example (\d+):.*$", text, flags=re.MULTILINE))
    for index, heading in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        block = re.search(r"```json\n(.*?)\n```", text[heading.end() : end], flags=re.DOTALL)
        if block is None:
            raise LookupError(f"Example {heading.group(1)} has no json block")
        found[int(heading.group(1))] = json.loads(block.group(1))
    return found


def example(number: int) -> dict:
    """Return a fresh deep copy of one worked example, safe to change."""
    return json.loads(json.dumps(examples()[number]))

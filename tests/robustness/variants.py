"""The hostile-variant catalogue of the bad-input harness: every way one opened file is made bad.

`variants(path, data, limit, outside)` returns (name, change) pairs for one file. A change is a `Fault` kind name
(`permission`, `eio`, `vanish`) or a function that rewrites the file in place; `restore` puts the seed file back.
"""

from __future__ import annotations

import contextlib
import json
import os
import plistlib
import shutil
import sqlite3
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path

Change = Callable[[], None] | str
SIX_TYPES: tuple[tuple[str, object], ...] = (
    ("number", 1),
    ("boolean", True),
    ("string", "text"),
    ("list", []),
    ("map", {}),
    ("null", None),
)
EVERY_TYPE = os.environ.get("VIGIL_HARNESS_FULL") == "1"
"""Each key replaced by each of the six types is some 7,300 whole scans, more than a CI job has time for. By default
each key is replaced by one type, taken in turn so every type is used evenly; VIGIL_HARNESS_FULL=1 runs all six."""
DEEP = 10_000
KEY_DEPTH = 3
VALID = " (still valid content)"
"""Marks a variant that leaves the file well formed with another meaning: a list replaced by an empty list, a map
by an empty map, a text by another text, an empty line-based file. Checks 1 and 3 hold for it as for any other; check
2 cannot, because a different known answer is the right answer for different valid content."""
OTHER_VALID_FORMS = {
    ("package.json", ("bin",), "string"),
    ("jsonl", ("message", "content"), "string"),
    ("jsonl", ("message", "content"), "list"),
}
"""Replacements of another type that the file's own format allows, by file name or kind: npm takes `bin` as one path
as well as a map; a transcript message's content is a text or a list of blocks, and the readers take both."""


def _other_valid_form(path: Path, kind: str, keys: tuple[str, ...], name: str) -> bool:
    if (path.name, keys, name) in OTHER_VALID_FORMS or (kind, keys, name) in OTHER_VALID_FORMS:
        return True
    # A plugin's flat server file: a top-level key that is not a map is taken as a note, not a server
    # (tests/readers/test_claude_code_plugins.py holds that form), so the file stays valid with one server fewer.
    return path.name == ".mcp.json" and len(keys) == 1 and keys[0] != "mcpServers" and name != "map"


LONG_LINE = 1024 * 1024 + 1
"""No reader documents a per-line limit (each bounds the whole file), so the long line is one over 1 MiB."""


def kind_of(path: Path, data: bytes) -> str:
    """json, jsonl, toml, plist, sqlite or text, from the file's name and first bytes."""
    if data.startswith(b"SQLite format 3\0"):
        return "sqlite"
    if path.suffix == ".plist":
        return "plist"
    if path.suffix in (".jsonl", ".toml"):
        return path.suffix[1:]
    if path.suffix == ".json":
        return "json"
    return "text"


def _clear(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        with contextlib.suppress(FileNotFoundError):
            path.unlink()


def restore(path: Path, data: bytes, info: os.stat_result) -> None:
    """Put the seed file back: its bytes, mode and times; a write-ahead log a variant left beside it goes."""
    _clear(path)
    _clear(path.with_name(path.name + "-wal"))
    path.write_bytes(data)
    path.chmod(info.st_mode & 0o7777)
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))


def _write(path: Path, data: bytes) -> Callable[[], None]:
    def change() -> None:
        _clear(path)
        path.write_bytes(data)

    return change


def _oversize(path: Path, data: bytes, limit: int) -> Callable[[], None]:
    def change() -> None:
        path.write_bytes(data)
        os.truncate(path, limit + 1)  # Sparse: the bytes past the seed content are never written.

    return change


def _replaced(node: object, keys: tuple[str, ...], value: object) -> object:
    """A copy of a parsed document with the value at a key path replaced; lists are walked through."""
    if isinstance(node, list):
        return [_replaced(item, keys, value) for item in node]
    if not isinstance(node, dict) or keys[0] not in node:
        return node
    copy = dict(node)
    copy[keys[0]] = value if len(keys) == 1 else _replaced(node[keys[0]], keys[1:], value)
    return copy


def _same_type(node: object, keys: tuple[str, ...], value: object) -> bool:
    """Whether the seed holds a value of the replacement's own type at the key path, in every place it occurs."""
    if isinstance(node, list):
        found = [_same_type(item, keys, value) for item in node if isinstance(item, list | dict)]
        return bool(found) and all(found)
    if not isinstance(node, dict) or keys[0] not in node:
        return True
    held = node[keys[0]]
    return type(held) is type(value) if len(keys) == 1 else _same_type(held, keys[1:], value)


def _key_paths(node: object, depth: int = KEY_DEPTH) -> Iterator[tuple[str, ...]]:
    if isinstance(node, list):
        seen: set[tuple[str, ...]] = set()
        for item in node:
            for keys in _key_paths(item, depth):
                if keys not in seen:
                    seen.add(keys)
                    yield keys
    elif isinstance(node, dict) and depth:
        for key, value in node.items():
            yield (key,)
            yield from ((key, *rest) for rest in _key_paths(value, depth - 1))


def _toml_value(value: object) -> str:
    if value is None:
        return "null"  # TOML has no null: the bare word is what a hand edit would leave.
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{json.dumps(k)} = {_toml_value(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    return json.dumps(value) if isinstance(value, str) else str(value)


def _toml(table: dict, prefix: tuple[str, ...] = ()) -> str:
    """Write a parsed TOML document back: scalars and arrays first, then one [table] per nested map."""
    lines = [f"{json.dumps(k)} = {_toml_value(v)}" for k, v in table.items() if not (isinstance(v, dict) and v)]
    text = "\n".join(lines) + "\n" if lines else ""
    for key, value in table.items():
        if isinstance(value, dict) and value:
            name = ".".join(json.dumps(part) for part in (*prefix, key))
            text += f"\n[{name}]\n" + _toml(value, (*prefix, key))
    return text


def _parsed(kind: str, data: bytes) -> tuple[object, Callable[[object], bytes]] | None:
    """The seed document and a function that writes a changed one back, for the formats that have keys."""
    try:
        if kind == "json":
            return json.loads(data), lambda doc: json.dumps(doc, indent=1).encode()
        if kind == "jsonl":
            rows = [json.loads(line) for line in data.splitlines() if line.strip()]
            return rows, lambda doc: b"".join(json.dumps(row).encode() + b"\n" for row in doc)
        if kind == "toml":
            return tomllib.loads(data.decode()), lambda doc: _toml(doc).encode()
        if kind == "plist":
            binary = plistlib.FMT_BINARY if data.startswith(b"bplist") else plistlib.FMT_XML
            return plistlib.loads(data), lambda doc: plistlib.dumps(doc, fmt=binary)
    except (ValueError, plistlib.InvalidFileException):
        return None
    return None


def _roots(kind: str) -> Iterator[tuple[str, bytes]]:
    xml = {"number": "<integer>1</integer>", "boolean": "<true/>", "string": "<string>text</string>"}
    xml |= {"list": "<array/>", "map": "<dict/>", "null": ""}
    for name, value in SIX_TYPES:
        text = json.dumps(value).encode()
        if kind == "plist":
            text = f'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">{xml[name]}</plist>\n'.encode()
        elif kind == "jsonl":
            text = (text + b"\n") * 3
        yield name, text + (b"" if kind == "jsonl" else b"\n")


def _deep(kind: str, data: bytes) -> Iterator[tuple[str, bytes]]:
    if kind == "toml":
        yield "arrays", b"a = " + b"[" * DEEP + b"]" * DEEP + b"\n"
        yield "tables", b"[" + b"a." * (DEEP - 1) + b"a]\nb = 1\n"
    elif kind == "plist":
        body = b"<dict><key>a</key>" * DEEP + b"<string>x</string>" + b"</dict>" * DEEP
        yield "dicts", b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">' + body + b"</plist>\n"
    else:
        lines = data if kind == "jsonl" else b""
        yield "arrays", b"[" * DEEP + b"]" * DEEP + b"\n" + lines
        yield "objects", b'{"a":' * DEEP + b"1" + b"}" * DEEP + b"\n" + lines


def _sqlite(path: Path, data: bytes) -> Iterator[tuple[str, Callable[[], None]]]:
    source = sqlite3.connect(path)
    try:
        tables = [row[0] for row in source.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        columns = {t: [row[1] for row in source.execute(f"PRAGMA table_info([{t}])")] for t in tables}  # noqa: S608
    finally:
        source.close()

    def build(statements: list[tuple[str, tuple]]) -> Callable[[], None]:
        def change() -> None:
            _clear(path)
            target = sqlite3.connect(path)
            try:
                for statement, values in statements:
                    target.execute(statement, values)
                target.commit()
            finally:
                target.close()

        return change

    odd = ("text", b"\x00blob", 1.5, -1, 2**62, None)
    wrong: list[tuple[str, tuple]] = []
    for table, names in columns.items():
        wrong.append((f"CREATE TABLE [{table}] ({', '.join(f'[{n}]' for n in names)})", ()))
        marks = ", ".join("?" for _ in names)
        for shift in range(len(odd)):
            row = tuple(odd[(shift + i) % len(odd)] for i in range(len(names)))
            wrong.append((f"INSERT INTO [{table}] VALUES ({marks})", row))  # noqa: S608 - seed table names
    yield "sqlite corrupt header", _write(path, b"Not a database\x00\x01" + data[16:])
    yield "sqlite empty database", build([("PRAGMA user_version = 7", ())])
    yield (
        "sqlite missing table",
        build([("CREATE TABLE unrelated (a, b)", ()), ("INSERT INTO unrelated VALUES (1, 2)", ())]),
    )
    yield "sqlite wrong column types", build(wrong)
    yield "sqlite wal file with bytes", lambda: path.with_name(path.name + "-wal").write_bytes(b"\x37\x7f\x06\x82" * 64)


def variants(path: Path, data: bytes, limit: int, outside: Path) -> list[tuple[str, Change]]:
    """Every hostile variant of one opened file (the catalogue of the mission brief, item 3)."""
    kind = kind_of(path, data)
    blank = VALID if kind in ("jsonl", "toml", "text") else ""
    # A JSONL file cut short is what a session being written looks like: the readers take it as it is, by design.
    live = VALID if kind == "jsonl" else ""
    found: list[tuple[str, Change]] = [
        ("empty file" + blank, _write(path, b"")),
        ("whitespace only" + blank, _write(path, b" \n\t \r\n")),
        ("invalid UTF-8", _write(path, b"\xff\xfe\xc3\x28" + data[: len(data) // 3] + b"\xed\xa0\x80")),
        ("NUL and binary bytes", _write(path, bytes(range(256)) * 4 + b"\x00" * 64)),
        ("seed content cut in half" + live, _write(path, data[: len(data) // 2])),
        ("one byte over the size limit", _oversize(path, data, limit)),
    ]
    if kind != "sqlite":
        found += [(f"nesting {DEEP} deep ({name})", _write(path, text)) for name, text in _deep(kind, data)]
        for name, text in _roots(kind):
            same = name == "map" and kind in ("json", "jsonl", "plist")
            found.append((f"root replaced by {name}" + (VALID if same else ""), _write(path, text)))
    parsed = _parsed(kind, data)
    if parsed is not None:
        document, dump = parsed
        for turn, keys in enumerate(_key_paths(document)):
            for name, value in SIX_TYPES if EVERY_TYPE else (SIX_TYPES[turn % len(SIX_TYPES)],):
                if kind == "plist" and value is None:
                    continue  # A property list has no null.
                label = f"key {'.'.join(keys)} replaced by {name}"
                if _same_type(document, keys, value) or _other_valid_form(path, kind, keys, name):
                    label += VALID
                found.append((label, _write(path, dump(_replaced(document, keys, value)))))

    def directory() -> None:
        _clear(path)
        path.mkdir()

    def link() -> None:
        target = outside / f"linked-{path.name}"
        target.write_bytes(data)
        _clear(path)
        path.symlink_to(target)

    found += [("a directory in place of the file", directory), ("a link to a file outside the home", link)]
    found += [("open raises PermissionError", "permission"), ("open raises OSError EIO", "eio")]
    found.append(("the file vanishes between listing and open", "vanish"))
    if kind in ("jsonl", "text", "toml"):
        lines = data.splitlines(keepends=True)
        middle = len(lines) // 2
        bad = b'{"broken": [\xff \x00 = = [[\n'
        found.append(("one bad line among good lines", _write(path, b"".join([*lines[:middle], bad, *lines[middle:]]))))
        long = b'{"type": "' + b"x" * LONG_LINE + b'"}\n' if kind == "jsonl" else b"x" * LONG_LINE + b"\n"
        found.append(("one line over the limit", _write(path, b"".join([*lines[:middle], long, *lines[middle:]]))))
    if kind == "sqlite":
        found += list(_sqlite(path, data))
    return found


MANY_ENTRIES = 10_001
"""One more than the scan's file-list limit."""
ABSENCE = " (the absence rule)"
"""Marks the variant that removes a probed path: the record format's answer for an absent path is the right one."""


def probe_variants(path: Path, aside: Path) -> list[tuple[str, Change, Callable[[], None]]]:
    """The listing variants for one path the scan lists or probes without opening: (name, change, undo)."""
    held = aside / f"held-{path.name}"
    is_folder = path.is_dir() and not path.is_symlink()
    suffix = next((child.suffix for child in sorted(path.iterdir()) if child.suffix), "") if is_folder else ""

    def back() -> None:
        if held.exists() or held.is_symlink():
            _clear(path)
            held.rename(path)

    def hide() -> None:
        path.rename(held)

    def other_kind() -> None:
        hide()
        if is_folder:
            path.write_bytes(b"not a folder\n")
        else:
            path.mkdir()

    def link() -> None:
        hide()
        path.symlink_to(held)

    found: list[tuple[str, Change, Callable[[], None]]] = [
        ("probed path missing" + ABSENCE, hide, back),
        ("probed path is not a directory" if is_folder else "probed path is a directory", other_kind, back),
        ("probing raises PermissionError", "probe-permission", back),
        ("probed path is a link", link, back),
    ]
    if not is_folder:
        return found
    added: list[Path] = []

    def clean() -> None:
        while added:
            _clear(added.pop())

    def entry(kind: str) -> Callable[[], None]:
        def change() -> None:
            new = path / f"harness-{kind}{suffix}"
            added.append(new)
            if kind == "file":
                new.write_bytes(b"")
            elif kind == "folder":
                new.mkdir()
            elif kind == "link":
                new.symlink_to(aside)
            else:
                os.mkfifo(new)

        return change

    def many() -> None:
        for number in range(MANY_ENTRIES):
            new = path / f"harness-{number:05d}{suffix}"
            added.append(new)
            new.write_bytes(b"")

    # A new regular file named as its neighbours are is valid content: the right answer may well differ.
    found += [(f"an entry that is a {kind}", entry(kind), clean) for kind in ("folder", "link", "pipe")]
    found += [("an entry that is a file" + VALID, entry("file"), clean), ("many entries" + VALID, many, clean)]
    return found

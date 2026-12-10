"""Bounded TOML evidence scanner for declared keys and safe literal choices."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Literal

from vigil.readers._common import _MAX_TOML_BYTES as _MAX_BYTES

_MAX_DEPTH = 32
_HORIZONTAL = (9, 32)
_NEWLINE = (10, 13)
_QUOTES = (34, 39)
_BARE_KEY = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
_DECIMAL = b"0123456789"
_BASES = {98: b"01", 111: b"01234567", 120: b"0123456789abcdefABCDEF"}
_SERVER_ROOT = ("mcp_servers",)
_SERVER_NAME_LIMIT = 120
_SERVER_NAME = re.compile(r"[a-zA-Z0-9_-]{1,120}")
_SECRET_LIKE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:gh[pousr]_|github_pat_|glpat-|npm_|xox[abprs]-|sk-|AIza|AKIA|ASIA)"
    r"|[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}"
    r"|(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{32,}"
    r"|(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{32,}"
)
_ESCAPES = {34: '"', 92: "\\", 98: "\b", 102: "\f", 110: "\n", 114: "\r", 116: "\t"}

_Key = str | bytes
_Value = str | bool
_Pattern = tuple[str, ...]
_Status = Literal["read", "missing", "unreadable"]
_Form = Literal["header", "string", "array", "table", "bare"]
_FORMS: dict[int, _Form] = {34: "string", 39: "string", 91: "array", 123: "table"}
_LITERALS = {116: (b"true", True), 102: (b"false", False), 105: (b"inf", None), 110: (b"nan", None)}


class _InvalidToml(ValueError):
    """Abort a scan without retaining input in the error."""


@dataclass(frozen=True)
class _Fact:
    path: _Pattern
    groups: tuple[bytes, ...]
    line: int
    value: _Value | None
    form: _Form
    key_has_marker: bool
    server_name: str | None = None


def _matching(characters: Iterable[str], choices: Iterable[str]) -> str | None:
    remaining = tuple(choices)
    length = 0
    for char in characters:
        remaining = tuple(choice for choice in remaining if choice[length : length + 1] == char)
        length += 1
    return next((choice for choice in remaining if len(choice) == length), None)


class _Toml:
    def __init__(
        self,
        source: BinaryIO,
        fields: Mapping[_Pattern, frozenset[_Value]],
        key_parts: frozenset[str],
        server_names: bool,
    ) -> None:
        self.source = source
        self.fields = fields
        self.capture_server_names = server_names
        self.server_names: dict[bytes, str] = {}
        self.known = frozenset(key for pattern in fields for key in pattern if key != "*")
        self.markers = {hashlib.sha256(part.casefold().encode()).digest() for part in key_parts}
        self.marked: set[bytes] = set()
        self.byte = -1
        self.line = 1
        self.remaining = _MAX_BYTES
        self.facts: list[_Fact] = []
        self.take()

    def take(self) -> int:
        previous = self.byte
        self.line += previous == 10
        current = self.source.read(1)
        if current and self.remaining == 0:
            raise _InvalidToml
        self.remaining -= bool(current)
        self.byte = current[0] if current else -1
        return previous

    def expect(self, char: int) -> None:
        if self.take() != char:
            raise _InvalidToml

    def space(self, *, lines: bool = False) -> None:
        while self.byte in _HORIZONTAL:
            self.take()
        if lines:
            while self.byte in (35, *_NEWLINE):
                self.end()
                while self.byte in _HORIZONTAL:
                    self.take()

    def end(self) -> None:
        self.space()
        if self.byte == 35:
            while self.byte not in (-1, *_NEWLINE):
                self.character()
        if self.byte == 13:
            self.take()
            self.expect(10)
        elif self.byte == 10:
            self.take()
        elif self.byte != -1:
            raise _InvalidToml

    def character(self) -> str:
        char = self.take()
        if char < 0 or char < 32 and char not in (9, *_NEWLINE) or char == 127:
            raise _InvalidToml
        if char < 128:
            return chr(char)
        width = 2 if 194 <= char <= 223 else 3 if 224 <= char <= 239 else 4 if 240 <= char <= 244 else 0
        if not width:
            raise _InvalidToml
        return bytes([char, *(self.take() for _ in range(width - 1))]).decode("utf-8")

    def escape(self) -> str:
        char = self.take()
        if char in _ESCAPES:
            return _ESCAPES[char]
        if char in (85, 117):
            count = 4 if char == 117 else 8
            digits = bytes(self.take() for _ in range(count))
            if any(digit not in b"0123456789abcdefABCDEF" for digit in digits):
                raise _InvalidToml
            value = int(digits, 16)
            if 0xD800 <= value <= 0xDFFF:
                raise _InvalidToml
            return chr(value)
        raise _InvalidToml

    def quoted(self, *, key: bool) -> Iterator[str]:
        delimiter = self.take()
        multiline = False
        if self.byte == delimiter:
            self.take()
            if key or self.byte != delimiter:
                return
            multiline = True
            self.take()
            if self.byte in _NEWLINE:
                self.end()
        while True:
            if self.byte == delimiter:
                self.take()
                if not multiline:
                    return
                run = 1
                while self.byte == delimiter and run < 5:
                    run += 1
                    self.take()
                yield from (chr(delimiter) for _ in range(run if run < 3 else run - 3))
                if run >= 3:
                    return
            elif self.byte == 92 and delimiter == 34:
                self.take()
                if multiline and self.byte in (*_HORIZONTAL, *_NEWLINE):
                    self.space()
                    if self.byte not in _NEWLINE:
                        raise _InvalidToml
                    while self.byte in (*_HORIZONTAL, *_NEWLINE):
                        self.take()
                else:
                    yield self.escape()
            else:
                if not multiline and self.byte in _NEWLINE:
                    raise _InvalidToml
                yield self.character()

    def keys(self) -> Iterator[str]:
        if self.byte in _QUOTES:
            yield from self.quoted(key=True)
        else:
            if self.byte < 0 or self.byte not in _BARE_KEY:
                raise _InvalidToml
            while self.byte >= 0 and self.byte in _BARE_KEY:
                yield chr(self.take())

    def key(self, *, capture_server_name: bool = False) -> _Key:
        characters: list[str] = []
        digest = hashlib.sha256()
        part = hashlib.sha256()
        whole = hashlib.sha256()
        marked = False

        def feed(previous: str, char: str, following: str) -> None:
            nonlocal part, whole, marked
            alphanumeric = char.isalnum()
            if not alphanumeric:
                marked |= whole.digest() in self.markers
                whole = hashlib.sha256()
            if not alphanumeric or (
                char.isupper() and previous.isalnum() and (not previous.isupper() or following.islower())
            ):
                marked |= part.digest() in self.markers
                part = hashlib.sha256()
            if alphanumeric:
                encoded = char.casefold().encode("utf-8")
                part.update(encoded)
                whole.update(encoded)

        def track() -> Iterator[str]:
            previous = char = ""
            for following in self.keys():
                digest.update(following.encode("utf-8"))
                if capture_server_name and len(characters) <= _SERVER_NAME_LIMIT:
                    characters.append(following)
                if self.markers:
                    feed(previous, char, following)
                    previous, char = char, following
                yield following
            if self.markers:
                feed(previous, char, "")
                feed(char, "", "")

        match = _matching(track(), self.known)
        key_id = digest.digest()
        if marked or part.digest() in self.markers:
            self.marked.add(key_id)
        if characters:
            name = "".join(characters)
            if _SERVER_NAME.fullmatch(name) and not _SECRET_LIKE.search(name):
                self.server_names[key_id] = name
        return key_id if match is None else match

    def path(self, *, table: tuple[_Key, ...] | None = None) -> tuple[_Key, ...]:
        self.space()
        parts: list[_Key] = []

        def append_part() -> None:
            capture = self.capture_server_names and table is not None and (*table, *parts) == _SERVER_ROOT
            parts.append(self.key(capture_server_name=capture))

        append_part()
        self.space()
        while self.byte == 46:
            if len(parts) >= _MAX_DEPTH:
                raise _InvalidToml
            self.take()
            self.space()
            append_part()
            self.space()
        return tuple(parts)

    def value(self, choices: frozenset[_Value], depth: int = 0) -> _Value | None:
        if depth > _MAX_DEPTH:
            raise _InvalidToml
        self.space()
        if self.byte in _QUOTES:
            return _matching(self.quoted(key=False), (choice for choice in choices if isinstance(choice, str)))
        if self.byte in (91, 123):
            self.container(depth)
            return None
        signed = self.byte in (43, 45)
        if signed:
            self.take()
        if self.byte in _LITERALS:
            if signed and self.byte in (116, 102):
                raise _InvalidToml
            spelling, value = _LITERALS[self.byte]
            for char in spelling:
                self.expect(char)
            return value if value in choices else None
        self.number(signed)
        return None

    def digits(self, alphabet: bytes, *, separators: bool = True) -> tuple[int, bool]:
        count = 0
        separated = False
        while True:
            if self.byte < 0 or self.byte not in alphabet:
                raise _InvalidToml
            self.take()
            count += 1
            if separators and self.byte == 95:
                self.take()
                separated = True
            elif self.byte < 0 or self.byte not in alphabet:
                return count, separated

    def fixed_digits(self) -> None:
        for _ in range(2):
            if not 48 <= self.take() <= 57:
                raise _InvalidToml

    def clock(self) -> None:
        self.expect(58)
        self.fixed_digits()
        self.expect(58)
        self.fixed_digits()
        if self.byte == 46:
            self.take()
            self.digits(_DECIMAL, separators=False)

    def date(self) -> None:
        self.expect(45)
        self.fixed_digits()
        self.expect(45)
        self.fixed_digits()
        if self.byte == 32:
            self.take()
            if not 48 <= self.byte <= 57:
                return
        elif self.byte in (84, 116):
            self.take()
        else:
            return
        self.fixed_digits()
        self.clock()
        if self.byte in (90, 122):
            self.take()
        elif self.byte in (43, 45):
            self.take()
            self.fixed_digits()
            self.expect(58)
            self.fixed_digits()

    def number(self, signed: bool) -> None:
        zero = self.byte == 48
        if zero:
            self.take()
        if zero and not signed and self.byte in _BASES:
            self.digits(_BASES[self.take()])
            return
        count, separated = (0, False) if zero and not 48 <= self.byte <= 57 else self.digits(_DECIMAL)
        count += zero
        if not signed and not separated and count == 4 and self.byte == 45:
            self.date()
            return
        if not signed and not separated and count == 2 and self.byte == 58:
            self.clock()
            return
        if zero and count != 1:
            raise _InvalidToml
        if self.byte == 46:
            self.take()
            self.digits(_DECIMAL)
        if self.byte in (69, 101):
            self.take()
            if self.byte in (43, 45):
                self.take()
            self.digits(_DECIMAL)

    def container(self, depth: int) -> None:
        array = self.take() == 91
        closing = 93 if array else 125
        self.space(lines=array)
        if self.byte == closing:
            self.take()
            return
        while True:
            if not array:
                self.path()
                self.expect(61)
            self.value(frozenset(), depth + 1)
            self.space(lines=array)
            if self.byte == closing:
                self.take()
                return
            self.expect(44)
            self.space(lines=array)
            if array and self.byte == closing:
                self.take()
                return

    def pattern(self, path: tuple[_Key, ...]) -> _Pattern | None:
        return next(
            (
                pattern
                for pattern in self.fields
                if len(path) == len(pattern)
                and all(key == "*" or key == part for key, part in zip(pattern, path, strict=True))
            ),
            None,
        )

    def remember(self, pattern: _Pattern, path: tuple[_Key, ...], line: int, value: _Value | None, form: _Form) -> None:
        groups = tuple(
            hashlib.sha256(part.encode("utf-8")).digest() if isinstance(part, str) else part
            for key, part in zip(pattern, path, strict=True)
            if key == "*"
        )
        key_has_marker = pattern[-1] == "*" and groups[-1] in self.marked
        name = self.server_names.get(groups[0]) if pattern[:2] == ("mcp_servers", "*") else None
        self.facts.append(_Fact(pattern, groups, line, value, form, key_has_marker, name))

    def document(self) -> tuple[_Fact, ...]:
        table: tuple[_Key, ...] = ()
        assignments: set[tuple[_Key, ...]] = set()
        tables: set[tuple[_Key, ...]] = set()
        self.space(lines=True)
        while self.byte != -1:
            line = self.line
            if self.byte == 91:
                self.take()
                array = self.byte == 91
                if array:
                    self.take()
                table = self.path(table=())
                self.expect(93)
                if array:
                    self.expect(93)
                    assignments = {path for path in assignments if path[: len(table)] != table}
                elif table in tables:
                    raise _InvalidToml
                tables.add(table)
                pattern = self.pattern(table)
                if pattern is not None:
                    self.remember(pattern, table, line, None, "array" if array else "header")
            else:
                path = (*table, *self.path(table=table))
                if path in assignments:
                    raise _InvalidToml
                assignments.add(path)
                self.expect(61)
                self.space()
                form = _FORMS.get(self.byte, "bare")
                pattern = self.pattern(path)
                value = self.value(self.fields[pattern] if pattern is not None else frozenset())
                if pattern is not None:
                    self.remember(pattern, path, line, value, form)
            self.end()
            self.space(lines=True)
        return tuple(self.facts)


def scan_toml(
    path: Path,
    fields: Mapping[_Pattern, frozenset[_Value]],
    *,
    key_parts: frozenset[str] = frozenset(),
    server_names: bool = False,
) -> tuple[_Status, tuple[_Fact, ...]]:
    """Select declared evidence and optionally capture only safe MCP server names."""
    if not path.is_absolute():
        return "unreadable", ()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return "missing", ()
    except (OSError, ValueError):
        return "unreadable", ()
    try:
        with os.fdopen(fd, "rb", buffering=0) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_BYTES:
                return "unreadable", ()
            return "read", _Toml(source, fields, key_parts, server_names).document()
    except (OSError, ValueError):
        return "unreadable", ()

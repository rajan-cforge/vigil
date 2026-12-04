"""Bounded TOML evidence scanner for declared keys and safe literal choices."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Literal

_MAX_BYTES = 512 * 1024
_MAX_DEPTH = 32
_HORIZONTAL = (9, 32)
_NEWLINE = (10, 13)
_QUOTES = (34, 39)
_BARE_KEY = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
_NUMERIC = b"0123456789ABCDEFabcdefxoObB_+-.TtZz:"
_ESCAPES = {34: '"', 92: "\\", 98: "\b", 102: "\f", 110: "\n", 114: "\r", 116: "\t"}

_Key = str | bytes
_Value = str | bool
_Pattern = tuple[str, ...]
_Status = Literal["read", "missing", "unreadable"]
_Form = Literal["header", "string", "array", "table", "bare"]
_FORMS: dict[int, _Form] = {34: "string", 39: "string", 91: "array", 123: "table"}


@dataclass(frozen=True)
class _Fact:
    path: _Pattern
    groups: tuple[bytes, ...]
    line: int
    value: _Value | None
    form: _Form


def _matching(characters: Iterable[str], choices: Iterable[str]) -> str | None:
    remaining = tuple(choices)
    length = 0
    for char in characters:
        remaining = tuple(choice for choice in remaining if choice[length : length + 1] == char)
        length += 1
    return next((choice for choice in remaining if len(choice) == length), None)


class _Toml:
    def __init__(self, source: BinaryIO, fields: Mapping[_Pattern, frozenset[_Value]]) -> None:
        self.source = source
        self.fields = fields
        self.known = frozenset(key for pattern in fields for key in pattern if key != "*")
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
            raise ValueError("TOML exceeds the byte budget")
        self.remaining -= bool(current)
        self.byte = current[0] if current else -1
        return previous

    def expect(self, char: int) -> None:
        if self.take() != char:
            raise ValueError("unexpected TOML syntax")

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
            raise ValueError("extra TOML content on a line")

    def character(self) -> str:
        char = self.take()
        if char < 0 or char < 32 and char not in (9, *_NEWLINE) or char == 127:
            raise ValueError("invalid TOML character")
        if char < 128:
            return chr(char)
        width = 2 if 194 <= char <= 223 else 3 if 224 <= char <= 239 else 4 if 240 <= char <= 244 else 0
        if not width:
            raise ValueError("invalid TOML encoding")
        return bytes([char, *(self.take() for _ in range(width - 1))]).decode("utf-8")

    def escape(self) -> str:
        char = self.take()
        if char in _ESCAPES:
            return _ESCAPES[char]
        if char in (85, 117):
            count = 4 if char == 117 else 8
            digits = bytes(self.take() for _ in range(count))
            if any(digit not in b"0123456789abcdefABCDEF" for digit in digits):
                raise ValueError("invalid TOML Unicode escape")
            value = int(digits, 16)
            if 0xD800 <= value <= 0xDFFF:
                raise ValueError("invalid TOML Unicode scalar")
            return chr(value)
        raise ValueError("invalid TOML escape")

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
                        raise ValueError("invalid TOML line continuation")
                    while self.byte in (*_HORIZONTAL, *_NEWLINE):
                        self.take()
                else:
                    yield self.escape()
            else:
                if not multiline and self.byte in _NEWLINE:
                    raise ValueError("unclosed TOML string")
                yield self.character()

    def keys(self) -> Iterator[str]:
        if self.byte in _QUOTES:
            yield from self.quoted(key=True)
        else:
            if self.byte < 0 or self.byte not in _BARE_KEY:
                raise ValueError("expected a TOML key")
            while self.byte >= 0 and self.byte in _BARE_KEY:
                yield chr(self.take())

    def key(self) -> _Key:
        digest = hashlib.sha256()

        def track() -> Iterator[str]:
            for char in self.keys():
                digest.update(char.encode("utf-8"))
                yield char

        match = _matching(track(), self.known)
        return digest.digest() if match is None else match

    def path(self) -> tuple[_Key, ...]:
        self.space()
        parts = [self.key()]
        self.space()
        while self.byte == 46:
            if len(parts) >= _MAX_DEPTH:
                raise ValueError("TOML path exceeds nesting limit")
            self.take()
            self.space()
            parts.append(self.key())
            self.space()
        return tuple(parts)

    def value(self, choices: frozenset[_Value], depth: int = 0) -> _Value | None:
        if depth > _MAX_DEPTH:
            raise ValueError("TOML value exceeds nesting limit")
        self.space()
        if self.byte in _QUOTES:
            return _matching(self.quoted(key=False), (choice for choice in choices if isinstance(choice, str)))
        if self.byte in (91, 123):
            self.container(depth)
            return None
        signed = self.byte in (43, 45)
        if signed:
            self.take()
        if self.byte in (116, 102, 105, 110):
            if signed and self.byte in (116, 102):
                raise ValueError("a TOML sign needs a number")
            literals: dict[int, tuple[bytes, bool | None]] = {
                116: (b"true", True),
                102: (b"false", False),
                105: (b"inf", None),
                110: (b"nan", None),
            }
            spelling, value = literals[self.byte]
            for char in spelling:
                self.expect(char)
            return value if value in choices else None
        if not 48 <= self.byte <= 57:
            raise ValueError("expected a TOML value")
        while self.byte >= 0 and self.byte in _NUMERIC:
            self.take()
        return None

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
        self.facts.append(_Fact(pattern, groups, line, value, form))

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
                table = self.path()
                self.expect(93)
                if array:
                    self.expect(93)
                    assignments = {path for path in assignments if path[: len(table)] != table}
                elif table in tables:
                    raise ValueError("repeated TOML table")
                tables.add(table)
                pattern = self.pattern(table)
                if pattern is not None:
                    self.remember(pattern, table, line, None, "header")
            else:
                path = (*table, *self.path())
                if path in assignments:
                    raise ValueError("repeated TOML assignment")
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


def scan_toml(path: Path, fields: Mapping[_Pattern, frozenset[_Value]]) -> tuple[_Status, tuple[_Fact, ...]]:
    """Return only declared key paths, opaque group IDs, and explicitly allowed literals."""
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
            return "read", _Toml(source, fields).document()
    except (OSError, ValueError):
        return "unreadable", ()

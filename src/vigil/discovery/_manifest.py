"""Read only selected string fields from an installation manifest."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

_MAX_BYTES = 512 * 1024
_MAX_DEPTH = 48
_MAX_FIELD = 160
_SPACE = {9, 10, 13, 32}
_ESCAPES = {34: 34, 47: 47, 92: 92, 98: 8, 102: 12, 110: 10, 114: 13, 116: 9}


class _Manifest:
    def __init__(self, source: BinaryIO) -> None:
        self.source = source
        self.remaining = _MAX_BYTES
        self.byte = -1
        self.advance()

    def advance(self) -> int:
        previous = self.byte
        chunk = self.source.read(1)
        if chunk and self.remaining == 0:
            raise ValueError("manifest exceeds the read limit")
        self.remaining -= bool(chunk)
        self.byte = chunk[0] if chunk else -1
        return previous

    def space(self) -> None:
        while self.byte in _SPACE:
            self.advance()

    def expect(self, literal: bytes) -> None:
        for char in literal:
            if self.advance() != char:
                raise ValueError("malformed manifest")

    def characters(self) -> Iterator[str]:
        self.expect(b'"')
        while (char := self.advance()) != 34:
            if char < 32:
                raise ValueError("invalid manifest character")
            if char == 92:
                char = self.advance()
                if char == 117:
                    digits = [self.advance() for _ in range(4)]
                    if any(digit not in b"0123456789abcdefABCDEF" for digit in digits):
                        raise ValueError("invalid manifest escape")
                    char = int(bytes(digits), 16)
                elif char in _ESCAPES:
                    char = _ESCAPES[char]
                else:
                    raise ValueError("invalid manifest escape")
            elif char >= 128:
                width = 2 if 194 <= char <= 223 else 3 if 224 <= char <= 239 else 4 if 240 <= char <= 244 else 0
                if not width:
                    raise ValueError("invalid manifest encoding")
                char = ord(bytes([char, *(self.advance() for _ in range(width - 1))]).decode("utf-8"))
            yield chr(char)

    def key(self, names: set[str]) -> str | None:
        candidates = names
        length = 0
        for char in self.characters():
            if candidates:
                candidates = {name for name in candidates if name[length : length + 1] == char}
                length += 1
        return next((name for name in candidates if len(name) == length), None)

    def digits(self) -> None:
        if not 48 <= self.byte <= 57:
            raise ValueError("invalid manifest number")
        while 48 <= self.byte <= 57:
            self.advance()

    def number(self) -> None:
        if self.byte == 45:
            self.advance()
        if self.byte == 48:
            self.advance()
        else:
            self.digits()
        if self.byte == 46:
            self.advance()
            self.digits()
        if self.byte in (69, 101):
            self.advance()
            if self.byte in (43, 45):
                self.advance()
            self.digits()

    def value(self, depth: int) -> None:
        if depth > _MAX_DEPTH:
            raise ValueError("manifest nesting exceeds the limit")
        if self.byte in (123, 91):
            self.container(depth, set())
        elif self.byte == 34:
            for _ in self.characters():
                pass
        elif self.byte in (116, 102, 110):
            self.expect({116: b"true", 102: b"false", 110: b"null"}[self.byte])
        else:
            self.number()

    def selected_string(self, *, optional: bool) -> str:
        text = []
        too_long = False
        for char in self.characters():
            if len(text) < _MAX_FIELD:
                text.append(char)
            elif optional:
                too_long = True
            else:
                raise ValueError("manifest field exceeds the limit")
        return "" if too_long else "".join(text)

    def container(
        self, depth: int, names: set[str], *, command: str | None = None, optional: str | None = None
    ) -> dict[str, str]:
        is_object = self.advance() == 123
        end = 125 if is_object else 93
        fields: dict[str, str] = {}
        self.space()
        if self.byte == end:
            self.advance()
            return fields
        while True:
            key = self.key(names) if is_object else None
            if is_object:
                self.space()
                self.expect(b":")
                self.space()
            if key is None:
                self.value(depth + 1)
            else:
                if key in fields:
                    raise ValueError("duplicate manifest field")
                is_bin = command is not None and key == "bin"
                can_ignore = is_bin or key == optional
                if command is not None and is_bin and self.byte == 123:
                    entries = self.container(depth + 1, {command}, optional=command)
                    fields[key] = entries.get(command, "")
                elif can_ignore and self.byte != 34:
                    self.value(depth + 1)
                    fields[key] = ""
                else:
                    fields[key] = self.selected_string(optional=can_ignore)
            self.space()
            separator = self.advance()
            if separator == end:
                return fields
            if separator != 44:
                raise ValueError("malformed manifest separator")
            self.space()


def _manifest_fields(
    path: Path, names: set[str], *, command: str | None = None, optional: str | None = None
) -> dict[str, str] | None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb", buffering=0) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_BYTES:
            raise ValueError("manifest must be a bounded regular file")
        manifest = _Manifest(source)
        manifest.space()
        if manifest.byte != 123:
            raise ValueError("manifest must be an object")
        fields = manifest.container(0, names, command=command, optional=optional)
        manifest.space()
        if manifest.byte != -1:
            raise ValueError("unexpected content after manifest")
        return fields

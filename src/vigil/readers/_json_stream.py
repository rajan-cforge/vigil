"""Unbuffered byte-by-byte JSON and JSONL stream scanner for INV-A safe readers.

Reads regular files opened non-blocking with ``buffering=0``, enforcing ``max_bytes`` on
every read. Object keys and selected string values are matched incrementally against
caller-declared static strings without collecting input text; unselected keys yield
``UNKNOWN_KEY``; skipped strings and numbers validate RFC 8259 / RFC 3629 grammar with
parser state only. Every yielded key reports its 1-based line number.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Collection
from pathlib import Path
from typing import BinaryIO, TypeVar

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 64
UNKNOWN_KEY: object = object()
_WS = frozenset(b" \t\r\n")
_INLINE_WS = frozenset(b" \t")
_SIMPLE_ESCAPES = {
    34: '"',
    92: "\\",
    47: "/",
    98: "\b",
    102: "\f",
    110: "\n",
    114: "\r",
    116: "\t",
}
_T = TypeVar("_T")


class BadJson(ValueError):
    """Raised internally when a JSON or JSONL stream is malformed or exceeds bounds."""


class JsonStream:
    """Byte-by-byte JSON scanner that never buffers unselected keys, strings, or numbers."""

    def __init__(self, source: BinaryIO, *, max_bytes: int = MAX_FILE_BYTES) -> None:
        self._source = source
        self._max_bytes = max_bytes
        self._bytes_read = 0
        self._peeked: int | None = None
        self._line = 1

    @property
    def line(self) -> int:
        """Return the 1-based line number of the next unread byte in the stream."""
        return self._line

    def _peek(self) -> int:
        if self._peeked is None:
            chunk = self._source.read(1)
            if chunk:
                self._bytes_read += 1
                if self._bytes_read > self._max_bytes:
                    raise BadJson
                self._peeked = chunk[0]
            else:
                self._peeked = -1
        return self._peeked

    def _next(self) -> int:
        byte = self._peek()
        self._peeked = None
        if byte == 10:
            self._line += 1
        return byte

    def ws(self) -> int:
        """Advance past JSON whitespace and return the next byte or -1 at EOF."""
        while (byte := self._peek()) in _WS:
            self._next()
        return byte

    def _expect(self, literal: bytes) -> None:
        if any(self._next() != expected for expected in literal):
            raise BadJson

    def _read_hex4(self) -> int:
        value = 0
        for _ in range(4):
            hx = self._next()
            if 48 <= hx <= 57:
                digit = hx - 48
            elif 65 <= hx <= 70:
                digit = hx - 55
            elif 97 <= hx <= 102:
                digit = hx - 87
            else:
                raise BadJson
            value = (value << 4) | digit
        return value

    def _read_cont(self) -> int:
        byte = self._next()
        if not 0x80 <= byte <= 0xBF:
            raise BadJson
        return byte & 0x3F

    def _next_string_char(self) -> str | None:
        byte = self._next()
        if byte == 34:
            return None
        if byte < 0x20:
            raise BadJson
        if byte == 92:
            esc = self._next()
            if esc in _SIMPLE_ESCAPES:
                return _SIMPLE_ESCAPES[esc]
            if esc != 117:
                raise BadJson
            code = self._read_hex4()
            if 0xD800 <= code <= 0xDBFF:
                if self._next() != 92 or self._next() != 117:
                    raise BadJson
                low = self._read_hex4()
                if not 0xDC00 <= low <= 0xDFFF:
                    raise BadJson
                return chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00))
            if 0xDC00 <= code <= 0xDFFF:
                raise BadJson
            return chr(code)
        if byte < 0x80:
            return chr(byte)
        if 0xC2 <= byte <= 0xDF:
            return chr(((byte & 0x1F) << 6) | self._read_cont())
        if 0xE0 <= byte <= 0xEF:
            b1 = self._next()
            if not 0x80 <= b1 <= 0xBF or (byte == 0xE0 and b1 < 0xA0) or (byte == 0xED and b1 >= 0xA0):
                raise BadJson
            return chr(((byte & 0x0F) << 12) | ((b1 & 0x3F) << 6) | self._read_cont())
        if 0xF0 <= byte <= 0xF4:
            b1 = self._next()
            if not 0x80 <= b1 <= 0xBF or (byte == 0xF0 and b1 < 0x90) or (byte == 0xF4 and b1 >= 0x90):
                raise BadJson
            b2 = self._read_cont()
            return chr(((byte & 0x07) << 18) | ((b1 & 0x3F) << 12) | (b2 << 6) | self._read_cont())
        raise BadJson

    def match_string(self, allowed: Collection[str]) -> str | object:
        """Scan a JSON string and return the matching static string from allowed, or UNKNOWN_KEY."""
        if self._next() != 34:
            raise BadJson
        candidates = tuple(allowed)
        pos = 0
        while (ch := self._next_string_char()) is not None:
            if candidates:
                candidates = tuple(c for c in candidates if pos < len(c) and c[pos] == ch)
            pos += 1
        return next((c for c in candidates if len(c) == pos), UNKNOWN_KEY)

    def _skip_number(self) -> None:
        if self._peek() == 45:
            self._next()
        first = self._next()
        if first == 48:
            if 48 <= self._peek() <= 57:
                raise BadJson
        elif 49 <= first <= 57:
            while 48 <= self._peek() <= 57:
                self._next()
        else:
            raise BadJson
        if self._peek() == 46:
            self._next()
            if not 48 <= self._next() <= 57:
                raise BadJson
            while 48 <= self._peek() <= 57:
                self._next()
        if self._peek() in (101, 69):
            self._next()
            if self._peek() in (43, 45):
                self._next()
            if not 48 <= self._next() <= 57:
                raise BadJson
            while 48 <= self._peek() <= 57:
                self._next()

    def read_bool(self) -> bool:
        """Scan and return a JSON boolean literal."""
        byte = self.ws()
        if byte in (116, 102):
            self._expect(b"true" if byte == 116 else b"false")
            return byte == 116
        raise BadJson

    def scan_object(self, keys: Collection[str], on_entry: Callable[[str | object, int], None]) -> None:
        """Scan a JSON object, yielding each declared key match (or UNKNOWN_KEY) and its 1-based line."""
        if self.ws() != 123:
            raise BadJson
        self._next()
        if self.ws() == 125:
            self._next()
            return
        while True:
            key_line = self._line
            matched = self.match_string(keys)
            if self.ws() != 58:
                raise BadJson
            self._next()
            on_entry(matched, key_line)
            sep = self.ws()
            if sep == 44:
                self._next()
                self.ws()
                continue
            if sep == 125:
                self._next()
                return
            raise BadJson

    def scan_array(self, on_item: Callable[[], None]) -> None:
        """Scan a JSON array, invoking on_item for each element."""
        if self.ws() != 91:
            raise BadJson
        self._next()
        if self.ws() == 93:
            self._next()
            return
        while True:
            on_item()
            sep = self.ws()
            if sep == 44:
                self._next()
                continue
            if sep == 93:
                self._next()
                return
            raise BadJson

    def skip_value(self, depth: int) -> None:
        """Validate and discard one JSON value using parser state only."""
        if depth > MAX_JSON_DEPTH:
            raise BadJson
        byte = self.ws()
        if byte == 34:
            self.match_string(())
        elif byte == 123:
            self.scan_object((), lambda _k, _ln: self.skip_value(depth + 1))
        elif byte == 91:
            self.scan_array(lambda: self.skip_value(depth + 1))
        elif byte in (116, 102, 110):
            self._expect(b"true" if byte == 116 else (b"false" if byte == 102 else b"null"))
        elif byte == 45 or 48 <= byte <= 57:
            self._skip_number()
        else:
            raise BadJson

    def finish(self) -> None:
        """Verify only whitespace remains before EOF."""
        if self.ws() != -1:
            raise BadJson

    def end_line(self) -> None:
        """Verify only inline spaces/tabs remain before LF, CRLF, or EOF."""
        while self._peek() in _INLINE_WS:
            self._next()
        byte = self._peek()
        if byte == 13:
            self._next()
            if self._next() != 10:
                raise BadJson
            return
        if byte == 10:
            self._next()
            return
        if byte != -1:
            raise BadJson


def _open_regular(path: Path, max_bytes: int, reader: Callable[[JsonStream], _T]) -> tuple[str, _T | None]:
    if not isinstance(path, Path):
        raise TypeError("path must be a Path")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except FileNotFoundError:
        return ("missing", None)
    except OSError:
        return ("unreadable", None)
    try:
        with os.fdopen(fd, "rb", buffering=0) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
                return ("unreadable", None)
            return ("ok", reader(JsonStream(source, max_bytes=max_bytes)))
    except (OSError, BadJson):
        return ("unreadable", None)


def read_json_file(
    path: Path, parser: Callable[[JsonStream], _T], *, max_bytes: int = MAX_FILE_BYTES
) -> tuple[str, _T | None]:
    """Stream a single JSON document from path and return (status, parsed_value)."""

    def _run(stream: JsonStream) -> _T:
        value = parser(stream)
        stream.finish()
        return value

    return _open_regular(path, max_bytes, _run)


def read_jsonl_file(path: Path, on_record: Callable[[JsonStream], None], *, max_bytes: int = MAX_FILE_BYTES) -> str:
    """Stream each JSON record line from path without buffering whole lines."""

    def _run(stream: JsonStream) -> None:
        while stream.ws() != -1:
            on_record(stream)
            stream.end_line()

    status, _ = _open_regular(path, max_bytes, _run)
    return status

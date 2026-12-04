"""Unbuffered byte-by-byte JSON and JSONL stream scanner for INV-A safe readers.

Reads only selected short keys and values from regular files opened non-blocking with
``buffering=0``, discarding every byte of skipped values immediately so credentials,
prompts, command lines, and opaque payloads never enter ``json.loads`` or memory.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO, TypeVar

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 64
_MAX_NUMBER_BYTES = 64
_HEX = frozenset(b"0123456789abcdefABCDEF")
_ESC = frozenset(b'"\\/bfnrtu')
_NUM = frozenset(b"-+0123456789.eE")
_WS = frozenset(b" \t\r\n")
_INLINE_WS = frozenset(b" \t")
_T = TypeVar("_T")


class BadJson(ValueError):
    """Raised internally when a JSON or JSONL stream is malformed or exceeds bounds."""


class JsonStream:
    """Byte-by-byte JSON scanner that skips unselected values without buffering them."""

    def __init__(self, source: BinaryIO) -> None:
        self._source = source
        self._peeked: int | None = None
        self._line: int = 1

    @property
    def line(self) -> int:
        """Return the 1-based line number of the next unread byte in the stream."""
        return self._line

    def _peek(self) -> int:
        if self._peeked is None:
            chunk = self._source.read(1)
            self._peeked = chunk[0] if chunk else -1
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

    def scan_string(self, limit: int) -> str | None:
        """Scan a JSON string, returning its decoded text only when its raw length is <= limit."""
        if self._next() != 34:
            raise BadJson
        buf: bytearray | None = bytearray() if limit > 0 else None
        while True:
            byte = self._next()
            if byte < 0x20:
                raise BadJson
            if byte == 34:
                if buf is None:
                    return None
                try:
                    return str(json.loads(b'"' + bytes(buf) + b'"'))
                except (ValueError, UnicodeDecodeError) as exc:
                    raise BadJson from exc
            if byte == 92:
                esc = self._next()
                if esc not in _ESC:
                    raise BadJson
                chunk = bytearray([92, esc])
                if esc == 117:
                    for _ in range(4):
                        hx = self._next()
                        if hx not in _HEX:
                            raise BadJson
                        chunk.append(hx)
            else:
                chunk = bytearray([byte])
            if buf is not None:
                if len(buf) + len(chunk) <= limit:
                    buf.extend(chunk)
                else:
                    buf = None

    def read_bool(self) -> bool:
        """Scan and return a JSON boolean literal."""
        byte = self.ws()
        if byte in (116, 102):
            self._expect(b"true" if byte == 116 else b"false")
            return byte == 116
        raise BadJson

    def scan_object(self, key_limit: int, on_entry: Callable[[str | None, int], None]) -> None:
        """Scan a JSON object, invoking on_entry with each key (or None) and its 1-based line number."""
        if self.ws() != 123:
            raise BadJson
        self._next()
        if self.ws() == 125:
            self._next()
            return
        while True:
            key_line = self._line
            key = self.scan_string(key_limit)
            if self.ws() != 58:
                raise BadJson
            self._next()
            on_entry(key, key_line)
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
        """Validate and discard one JSON value without buffering string payloads."""
        if depth > MAX_JSON_DEPTH:
            raise BadJson
        byte = self.ws()
        if byte == 34:
            self.scan_string(0)
        elif byte == 123:
            self.scan_object(0, lambda _k, _ln: self.skip_value(depth + 1))
        elif byte == 91:
            self.scan_array(lambda: self.skip_value(depth + 1))
        elif byte in (116, 102, 110):
            self._expect(b"true" if byte == 116 else (b"false" if byte == 102 else b"null"))
        elif byte == 45 or 48 <= byte <= 57:
            buf = bytearray()
            while self._peek() in _NUM:
                if len(buf) >= _MAX_NUMBER_BYTES:
                    raise BadJson
                buf.append(self._next())
            try:
                json.loads(bytes(buf))
            except ValueError as exc:
                raise BadJson from exc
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
            return ("ok", reader(JsonStream(source)))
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

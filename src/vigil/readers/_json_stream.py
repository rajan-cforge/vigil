"""Fixed-chunk JSON and JSONL stream scanner for INV-A safe readers.

Reads regular files opened non-blocking with ``buffering=0`` in fixed-size chunks
(``CHUNK_BYTES``), enforcing ``max_bytes`` on every byte without keeping anything beyond
the chunk buffer. Object keys and selected string values are matched incrementally
against caller-declared static strings or prefixes without collecting input text;
unselected keys yield ``UNKNOWN_KEY``; skipped strings and numbers validate RFC 8259 /
RFC 3629 grammar with parser state only. Every yielded key reports its 1-based line
number.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable, Collection
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import BinaryIO, TypeVar

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TRANSCRIPT_BYTES = 128 * 1024 * 1024
CHUNK_BYTES = 8192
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
_WRAPPER_VALUE_FLAGS: dict[str, tuple[str, ...]] = {
    "sudo": ("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U"),
    "env": ("-u", "-C", "-S", "-P"),
    "exec": ("-a",),
    "command": (),
    "nice": ("-n",),
    "timeout": ("-k", "-s", "--kill-after", "--signal"),
    "nohup": (),
}
_WRAPPERS = tuple(_WRAPPER_VALUE_FLAGS)
_T = TypeVar("_T")


class BadJson(ValueError):
    """Raised internally when a JSON or JSONL stream is malformed or exceeds bounds."""


class _LimitExceeded(BadJson):
    """Raised internally when a stream exceeds its configured max_bytes cap."""


class JsonStream:
    """Chunked JSON scanner that never buffers unselected keys, strings, or numbers."""

    def __init__(self, source: BinaryIO, *, max_bytes: int = MAX_FILE_BYTES, chunk_size: int = CHUNK_BYTES) -> None:
        self._source = source
        self._max_bytes = max_bytes
        self._chunk_size = chunk_size
        self._buf = b""
        self._pos = 0
        self._bytes_read = 0
        self._last_byte = -1
        self._line = 1

    @property
    def line(self) -> int:
        """Return the 1-based line number of the next unread byte in the stream."""
        return self._line

    def _peek(self) -> int:
        if self._pos >= len(self._buf):
            want = min(self._chunk_size, self._max_bytes - self._bytes_read + 1)
            self._buf = self._source.read(want)
            self._pos = 0
            if not self._buf:
                return -1
        if self._bytes_read >= self._max_bytes:
            raise _LimitExceeded
        return self._buf[self._pos]

    def _next(self) -> int:
        byte = self._peek()
        if byte != -1:
            self._pos += 1
            self._bytes_read += 1
            if byte == 10:
                self._line += 1
        self._last_byte = byte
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

    def match_string(self, allowed: Collection[str], *, prefixes: Collection[str] = ()) -> str | object:
        """Scan a JSON string and return a matching static string or prefix, or UNKNOWN_KEY."""
        if self._next() != 34:
            raise BadJson
        candidates = tuple(allowed)
        pref = tuple(prefixes)
        matched_prefix: str | None = None
        pos = 0
        while (ch := self._next_string_char()) is not None:
            if candidates:
                candidates = tuple(c for c in candidates if pos < len(c) and c[pos] == ch)
            if pref:
                pref = tuple(p for p in pref if p[pos] == ch)
                hit = next((p for p in pref if len(p) == pos + 1), None)
                if hit is not None:
                    matched_prefix = hit
                    pref = ()
            pos += 1
        exact = next((c for c in candidates if len(c) == pos), None)
        if exact is not None:
            return exact
        return matched_prefix if matched_prefix is not None else UNKNOWN_KEY

    def capture_string(self, limit: int) -> str | None:
        """Scan a JSON string and return its text when it is at most limit characters; a longer one is drained and
        None returned, so no more than limit characters are ever kept."""
        if self._next() != 34:
            raise BadJson
        kept: list[str] = []
        too_long = False
        while (ch := self._next_string_char()) is not None:
            if len(kept) < limit:
                kept.append(ch)
            else:
                too_long = True
        return None if too_long else "".join(kept)

    def scan_named_object(self, limit: int, on_entry: Callable[[str | None, int], None]) -> None:
        """Scan a JSON object whose keys are names to keep: each key's text if at most limit characters, else None."""
        if self.ws() != 123:
            raise BadJson
        self._next()
        if self.ws() == 125:
            self._next()
            return
        while True:
            key_line = self._line
            name = self.capture_string(limit)
            if self.ws() != 58:
                raise BadJson
            self._next()
            on_entry(name, key_line)
            sep = self.ws()
            if sep == 44:
                self._next()
                self.ws()
                continue
            if sep == 125:
                self._next()
                return
            raise BadJson

    def hash_string(self) -> bytes:
        """Stream a JSON string into SHA-256 without retaining text and return a 16-byte digest."""
        if self._next() != 34:
            raise BadJson
        digest = hashlib.sha256()
        while (ch := self._next_string_char()) is not None:
            digest.update(ch.encode("utf-8"))
        return digest.digest()[:16]

    def _drain_string(self) -> None:
        while self._next_string_char() is not None:
            pass

    def _read_digits(self, count: int) -> tuple[int | None, bool]:
        val = 0
        for _ in range(count):
            ch = self._next_string_char()
            if ch is None:
                return (None, True)
            if not ("0" <= ch <= "9"):
                return (None, False)
            val = val * 10 + (ord(ch) - 48)
        return (val, False)

    def read_iso_timestamp(self) -> str | None:
        """Scan a JSON string as an RFC 3339 timestamp and return UTC YYYY-MM-DDTHH:MM:SSZ or None."""
        if self._next() != 34:
            raise BadJson
        parts: list[int] = []
        for width, sep in ((4, "-"), (2, "-"), (2, "T t"), (2, ":"), (2, ":"), (2, "")):
            num, closed = self._read_digits(width)
            if num is None:
                if not closed:
                    self._drain_string()
                return None
            parts.append(num)
            if sep:
                ch = self._next_string_char()
                if ch is None or ch not in sep:
                    if ch is not None:
                        self._drain_string()
                    return None
        ch = self._next_string_char()
        if ch == ".":
            ch = self._next_string_char()
            if ch is None or not ("0" <= ch <= "9"):
                if ch is not None:
                    self._drain_string()
                return None
            while (ch := self._next_string_char()) is not None and "0" <= ch <= "9":
                pass
        if ch in ("Z", "z"):
            tz_min = 0
        elif ch in ("+", "-"):
            sign = 1 if ch == "+" else -1
            tzh, closed = self._read_digits(2)
            colon = self._next_string_char() if tzh is not None else None
            tzm, closed2 = self._read_digits(2) if colon == ":" else (None, closed or colon is None)
            if tzm is None or tzh is None or tzh > 23 or tzm > 59:
                if not closed2:
                    self._drain_string()
                return None
            tz_min = sign * (tzh * 60 + tzm)
        else:
            if ch is not None:
                self._drain_string()
            return None
        if self._next_string_char() is not None:
            self._drain_string()
            return None
        try:
            dt = datetime(
                parts[0],
                parts[1],
                parts[2],
                parts[3],
                parts[4],
                parts[5],
                tzinfo=timezone(timedelta(minutes=tz_min)),
            )
        except ValueError:
            return None
        return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def read_iso_date(self) -> str | None:
        """Scan a JSON string as an RFC 3339 timestamp and return its UTC YYYY-MM-DD date or None."""
        ts = self.read_iso_timestamp()
        return ts[:10] if ts is not None else None

    def match_command_programs(self, programs: Collection[str]) -> tuple[str, ...]:
        """Match declared program basenames across every shell segment past assignments and wrappers."""
        if self._next() != 34:
            raise BadJson
        all_progs = tuple(programs)
        all_names = all_progs + _WRAPPERS
        matches: list[str] = []
        segment_done = False
        wrapper: str | None = None
        opts_done = False
        skip_next = False
        need_duration = False
        in_token = False
        token_pos = 0
        name_cands: tuple[str, ...] = all_names
        name_pos = 0
        flag_cands: tuple[str, ...] = ()
        starts_dash = False
        assign_state = 0

        def reset_token() -> None:
            nonlocal in_token, token_pos, name_cands, name_pos, flag_cands, starts_dash, assign_state
            in_token = False
            token_pos = 0
            name_cands = all_names
            name_pos = 0
            flag_cands = ("--",) + _WRAPPER_VALUE_FLAGS[wrapper] if wrapper is not None and not opts_done else ()
            starts_dash = False
            assign_state = 0

        def reset_segment() -> None:
            nonlocal segment_done, wrapper, opts_done, skip_next, need_duration
            segment_done = False
            wrapper = None
            opts_done = False
            skip_next = False
            need_duration = False
            reset_token()

        def feed(ch: str) -> None:
            nonlocal in_token, token_pos, name_cands, name_pos, flag_cands, starts_dash, assign_state
            if segment_done:
                return
            in_token = True
            if token_pos == 0:
                starts_dash = ch == "-"
                assign_state = 1 if (ch.isalpha() or ch == "_") else 3
            elif assign_state == 1:
                if ch == "=":
                    assign_state = 2
                elif not (ch.isalnum() or ch == "_"):
                    assign_state = 3
            if flag_cands:
                flag_cands = tuple(f for f in flag_cands if token_pos < len(f) and f[token_pos] == ch)
            token_pos += 1
            if ch == "/":
                name_cands = all_names
                name_pos = 0
            else:
                if name_cands:
                    name_cands = tuple(n for n in name_cands if name_pos < len(n) and n[name_pos] == ch)
                name_pos += 1

        def finish_token() -> None:
            nonlocal segment_done, wrapper, opts_done, skip_next, need_duration
            if not in_token:
                return
            if skip_next:
                skip_next = False
            elif wrapper is not None and not opts_done and starts_dash:
                exact_flag = next((f for f in flag_cands if len(f) == token_pos), None)
                if exact_flag == "--":
                    opts_done = True
                elif exact_flag is not None:
                    skip_next = True
            elif assign_state == 2:
                pass
            elif need_duration:
                need_duration = False
                wrapper = None
                opts_done = False
            else:
                exact = next((n for n in name_cands if len(n) == name_pos), None)
                if exact in _WRAPPER_VALUE_FLAGS:
                    wrapper = exact
                    opts_done = False
                    need_duration = exact == "timeout"
                else:
                    if exact is not None:
                        matches.append(exact)
                    segment_done = True
            reset_token()

        quote = ""
        escaped = False
        while (ch := self._next_string_char()) is not None:
            if escaped:
                escaped = False
                feed(ch)
            elif quote == "'":
                if ch == "'":
                    quote = ""
                else:
                    feed(ch)
            elif quote == '"':
                if ch == '"':
                    quote = ""
                elif ch == "\\":
                    escaped = True
                else:
                    feed(ch)
            elif ch == "\\":
                escaped = True
            elif ch in ("'", '"'):
                quote = ch
                if not segment_done:
                    in_token = True
            elif ch in ";|&\n(":
                finish_token()
                reset_segment()
            elif ch in " \t\r)":
                finish_token()
            else:
                feed(ch)
        finish_token()
        return tuple(matches)

    def match_path_markers(self, markers: Collection[str]) -> str | None:
        """Match any lower-case path-segment marker in a JSON path string without buffering text."""
        if self._next() != 34:
            raise BadJson
        all_markers = tuple(markers)
        active: list[tuple[str, int]] = [(m, 0) for m in all_markers]
        hit: str | None = None

        def step(ch: str) -> None:
            nonlocal active, hit
            next_active: list[tuple[str, int]] = []
            for m, idx in active:
                if idx == len(m):
                    if ch == "/":
                        hit = m
                        return
                elif m[idx] == ch:
                    next_active.append((m, idx + 1))
            if ch == "/":
                next_active.extend((m, 0) for m in all_markers)
            active = next_active

        while (ch := self._next_string_char()) is not None:
            if hit is None:
                step("/" if ch == "\\" else ch.lower())
        if hit is None:
            step("/")
        return hit

    def _skip_number(self) -> None:
        self._number()

    def read_int(self) -> int | None:
        """Scan a JSON number and return it when it is a whole number of at most 18 digits, else None."""
        return self._number()

    def _number(self) -> int | None:
        sign = -1 if self._peek() == 45 else 1
        if sign < 0:
            self._next()
        first = self._next()
        if not 48 <= first <= 57 or (first == 48 and 48 <= self._peek() <= 57):
            raise BadJson
        value, digits = first - 48, 1
        while 48 <= self._peek() <= 57:
            digit = self._next() - 48
            value, digits = (value * 10 + digit if digits < 19 else value), digits + 1  # long numbers cost no work
        whole = self._peek() not in (46, 101, 69) and digits <= 18
        self._skip_number_tail()
        return sign * value if whole else None

    def _skip_number_tail(self) -> None:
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

    @property
    def position(self) -> int:
        """Return the count of bytes read so far."""
        return self._bytes_read

    def skip_to_newline(self, record_start: int | None = None) -> None:
        """Discard remaining bytes on the current line through LF or EOF. A record that already read its line's LF
        has nothing left to discard; one that failed at record_start, before reading a byte, still has its line."""
        if self._last_byte == 10 and self._bytes_read != record_start:
            return
        while self._next() not in (10, -1):
            pass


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


def read_jsonl_file_recovering(
    path: Path,
    on_record: Callable[[JsonStream], None],
    *,
    max_bytes: int = MAX_TRANSCRIPT_BYTES,
    ignore_trailing_eof: bool = False,
) -> tuple[str, int]:
    """Stream JSONL lines from path, skipping malformed lines and returning (status, skipped_count)."""

    def _run(stream: JsonStream) -> int:
        skipped = 0
        while stream.ws() != -1:
            start = stream.position
            try:
                on_record(stream)
                stream.end_line()
            except _LimitExceeded:
                raise
            except BadJson:
                stream.skip_to_newline(start)
                if not (ignore_trailing_eof and stream._last_byte == -1):  # noqa: SLF001
                    skipped += 1
        return skipped

    status, skipped = _open_regular(path, max_bytes, _run)
    return (status, 0 if skipped is None else skipped)

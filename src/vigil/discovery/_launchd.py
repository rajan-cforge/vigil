"""Read selected LaunchAgent metadata without fetching other plist values."""

from __future__ import annotations

import plistlib
import struct
from typing import BinaryIO

_TRAILER = struct.Struct(">6xBBQQQ")
_METADATA_KEYS = {"Label", "Program"}
_PLIST_MAX_BYTES = 65_536
_STRING_MAX_BYTES = 4_096
_XML_DECLARATION = b'<?xml version="1.0" encoding="UTF-8"?>'
_XML_DOCTYPE = b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
_XML_TAGS = (
    _XML_DECLARATION,
    _XML_DOCTYPE,
    b'<plist version="1.0">',
    b"<plist>",
    b"</plist>",
    b"<dict>",
    b"</dict>",
    b"<key>",
    b"</key>",
    b"<string>",
    b"</string>",
)


class _MetadataNotRead(ValueError):
    """The plist does not support selective metadata reads in this reader."""


def _read_at(source: BinaryIO, position: int, length: int, bound: int) -> bytes:
    if not 0 <= position <= bound or not 0 <= length <= bound - position:
        raise ValueError("plist data lies outside its section")
    source.seek(position)
    data = source.read(length)
    if len(data) != length:
        raise ValueError("truncated plist data")
    return data


class _BinaryPlist:
    def __init__(self, source: BinaryIO) -> None:
        self.source = source
        self.size = source.seek(0, 2)
        if self.size > _PLIST_MAX_BYTES:
            raise ValueError("binary launchd plist exceeds the size limit")
        end = self.size - _TRAILER.size
        self.offset_width, self.ref_width, self.count, self.root, self.table = _TRAILER.unpack(
            _read_at(source, end, _TRAILER.size, self.size)
        )
        if (
            not 1 <= self.offset_width <= 8
            or not 1 <= self.ref_width <= 8
            or not self.root < self.count
            or not 8 < self.table <= end
            or self.table + self.count * self.offset_width != end
        ):
            raise ValueError("invalid plist offset table")

    def _integer(self, position: int, width: int, bound: int) -> int:
        return int.from_bytes(_read_at(self.source, position, width, bound), "big")

    def _object(self, reference: int) -> tuple[int, int, int]:
        if not 0 <= reference < self.count:
            raise ValueError("invalid plist object reference")
        offset = self._integer(self.table + reference * self.offset_width, self.offset_width, self.size)
        if offset < 8:
            raise ValueError("invalid plist object offset")
        marker = self._integer(offset, 1, self.table)
        kind, length, start = marker >> 4, marker & 0xF, offset + 1
        if length == 0xF:
            size_marker = self._integer(start, 1, self.table)
            if size_marker not in (0x10, 0x11, 0x12, 0x13):
                raise ValueError("invalid plist object length")
            width = 1 << (size_marker & 0xF)
            length = self._integer(start + 1, width, self.table)
            start += 1 + width
        return kind, length, start

    def _string(self, reference: int) -> str:
        kind, count, start = self._object(reference)
        size = count * 2 if kind == 6 else count
        if size > _STRING_MAX_BYTES:
            raise ValueError("binary launchd metadata exceeds the string limit")
        if kind == 5:
            return _read_at(self.source, start, size, self.table).decode("ascii")
        if kind == 6:
            return _read_at(self.source, start, size, self.table).decode("utf-16be")
        raise ValueError("expected a plist string")

    def metadata(self, labels: set[str] | None) -> tuple[str, str | None]:
        kind, count, start = self._object(self.root)
        if kind != 0xD or count > 4096 or count * self.ref_width * 2 > self.table - start:
            raise ValueError("expected a bounded plist dictionary")
        references = {}
        # A dictionary stores its key references first and its value references second.
        # Only Label and Program value references are followed.
        for index in range(count):
            key_ref = self._integer(start + index * self.ref_width, self.ref_width, self.table)
            key = self._string(key_ref)
            if key in _METADATA_KEYS:
                if key in references:
                    raise ValueError("repeated plist metadata field")
                references[key] = self._integer(start + (count + index) * self.ref_width, self.ref_width, self.table)
        if "Label" not in references:
            raise ValueError("missing launchd label")
        label = self._string(references["Label"])
        if not label.strip():
            raise ValueError("missing launchd label")
        program = (
            self._string(references["Program"])
            if (labels is None or label in labels) and "Program" in references
            else None
        )
        return label, program


def _non_space(source: BinaryIO) -> bytes:
    char = source.read(1)
    while char and char in b" \t\r\n":
        char = source.read(1)
    return char


def _xml_tag(source: BinaryIO, first: bytes = b"") -> bytes:
    prefix = first or _non_space(source)
    options = _XML_TAGS
    while prefix:
        options = tuple(tag for tag in options if tag.startswith(prefix))
        if not options:
            raise _MetadataNotRead("XML markup falls outside the metadata-only format")
        if prefix in options:
            return prefix
        char = source.read(1)
        if not char:
            break
        prefix += char
    raise ValueError("truncated XML launchd metadata")


def _xml_string(source: BinaryIO, closing: bytes) -> str:
    text = bytearray()
    while len(text) <= _STRING_MAX_BYTES:
        char = source.read(1)
        if not char:
            raise ValueError("truncated XML launchd metadata")
        if char == b"<":
            if _xml_tag(source, char) != closing:
                raise ValueError("invalid XML launchd metadata string")
            try:
                return plistlib.loads(b"<plist><string>" + text + b"</string></plist>", fmt=plistlib.FMT_XML)
            except Exception as exc:  # A malformed XML string may raise a parser-specific exception.
                raise ValueError("invalid XML launchd metadata string") from exc
        text.extend(char)
    raise _MetadataNotRead("XML metadata exceeds the string limit")


def _xml_metadata(source: BinaryIO, labels: set[str] | None) -> tuple[str, str | None]:
    if source.seek(0, 2) > _PLIST_MAX_BYTES:
        raise _MetadataNotRead("XML plist exceeds the metadata read limit")
    source.seek(0)
    tag = _xml_tag(source)
    if tag == _XML_DECLARATION:
        tag = _xml_tag(source)
    if tag == _XML_DOCTYPE:
        tag = _xml_tag(source)
    if tag not in (b"<plist>", b'<plist version="1.0">') or _xml_tag(source) != b"<dict>":
        raise ValueError("expected an XML launchd dictionary")
    fields = {}
    while (tag := _xml_tag(source)) == b"<key>":
        key = _xml_string(source, b"</key>")
        if key not in _METADATA_KEYS:
            # A sequential reader cannot skip an opaque value without fetching it.
            raise _MetadataNotRead("XML plist has fields outside the metadata-only format")
        if key in fields or _xml_tag(source) != b"<string>":
            raise ValueError("invalid XML launchd field")
        fields[key] = _xml_string(source, b"</string>")
    if tag != b"</dict>" or _xml_tag(source) != b"</plist>" or _non_space(source):
        raise ValueError("invalid XML launchd dictionary")
    label = fields.get("Label", "")
    if not label.strip():
        raise ValueError("missing launchd label")
    return label, fields.get("Program") if labels is None or label in labels else None


def _metadata(source: BinaryIO, labels: set[str] | None) -> tuple[str, str | None]:
    first = source.read(1)
    if first == b"b" and first + source.read(7) == b"bplist00":
        return _BinaryPlist(source).metadata(labels)
    if first and first in b"< \t\r\n":
        return _xml_metadata(source, labels)
    raise ValueError("unrecognized property list format")

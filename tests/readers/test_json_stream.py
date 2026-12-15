"""Tests for vigil.readers._json_stream (INV-A unbuffered JSON and JSONL streaming)."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

from vigil.readers import _json_stream
from vigil.readers._json_stream import (
    CHUNK_BYTES,
    MAX_FILE_BYTES,
    MAX_TRANSCRIPT_BYTES,
    UNKNOWN_KEY,
    BadJson,
    JsonStream,
    read_json_file,
    read_jsonl_file,
    read_jsonl_file_recovering,
)


@pytest.mark.happy
def test_read_json_file_matches_declared_keys_only_and_never_buffers_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "INVENTED_STREAM_MARKER_42"
    target = tmp_path / "doc.json"
    utf8_bounds = "\u0080\u07ff\u0800\uffff\U00010000\U0010ffffé€😀"
    target.write_bytes(
        (
            '{"\\u0066lag": true, "off": false, "mode": "o k", '
            '"\\u004A\\u004F\\u006a\\u006f\\u0039\\uE000": true, '
            '"\\uD800\\uDC00\\uDBFF\\uDFFF": true, '
            f'"{utf8_bounds}": true, '
            f'"secret": "{marker}", "x": "y", "utf8": "é€😀\\uD83D\\uDE00\\b\\f\\n\\r\\t\\/\\"\\\\", '
            f'"nums": [-0, 0, -1, 9, 109.09e09, 1.9e9, 3.5e-1, 12.34E+15, 1e0, 1e20, {"9" * 200}, '
            "true, false, null, [], {}], "
            '"arr": [[1]], "obj": {"k": {"v": 1}}}'
        ).encode()
    )

    real_fdopen = os.fdopen
    bufferings: list[int] = []

    def spy_fdopen(fd: int, mode: str = "r", buffering: int = -1, *args: object, **kwargs: object) -> object:
        bufferings.append(buffering)
        return real_fdopen(fd, mode, buffering, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "fdopen", spy_fdopen)

    hex_key = "JOjo9\ue000"
    surr_key = "\U00010000\U0010ffff"
    declared = ("flag", "off", "mode", hex_key, surr_key, utf8_bounds)
    allowed_modes = ("o k", "bad")
    unknown_hits = 0

    def parse(stream: JsonStream) -> dict[str, object]:
        nonlocal unknown_hits
        out: dict[str, object] = {}

        def on_entry(key: str | object, _line: int) -> None:
            nonlocal unknown_hits
            if key is UNKNOWN_KEY:
                unknown_hits += 1
                stream.skip_value(1)
                return
            assert any(key is d for d in declared)
            assert isinstance(key, str)
            if key in ("flag", "off", hex_key, surr_key, utf8_bounds):
                out[key] = stream.read_bool()
            else:
                stream.ws()
                matched = stream.match_string(allowed_modes)
                assert matched is allowed_modes[0]
                out[key] = matched

        stream.scan_object(declared, on_entry)
        return out

    monkeypatch.setattr(_json_stream, "MAX_JSON_DEPTH", 3)
    status, data = read_json_file(target, parse)
    assert status == "ok"
    assert data == {"flag": True, "off": False, "mode": "o k", hex_key: True, surr_key: True, utf8_bounds: True}
    assert unknown_hits == 6
    assert bufferings == [0]

    captured = capsys.readouterr()
    assert marker not in (str(data) + captured.out + captured.err)


@pytest.mark.happy
def test_read_json_file_missing_returns_missing(tmp_path: Path) -> None:
    status, data = read_json_file(
        tmp_path / "absent.json", lambda s: s.scan_object((), lambda _k, _ln: s.skip_value(1))
    )
    assert status == "missing"
    assert data is None


@pytest.mark.happy
def test_JsonStream_line_reports_one_based_key_and_record_lines(tmp_path: Path) -> None:
    doc = tmp_path / "multiline.json"
    doc.write_bytes(
        b"{\n"
        b'  "first": [\n'
        b"    1,\n"
        b"    2\n"
        b"  ],\r\n"
        b'  "unselected": "val",\n'
        b'  "nested": {\n'
        b'    "inner": true\n'
        b"  },\n"
        b'  "last": false\n'
        b"}\n"
    )
    key_lines: list[tuple[object, int]] = []

    def parse(stream: JsonStream) -> None:
        assert stream.line == 1

        def on_root(k: str | object, ln: int) -> None:
            key_lines.append((k, ln))
            if k == "nested":
                stream.scan_object(("inner",), lambda ik, iln: (key_lines.append((ik, iln)), stream.skip_value(2)))
            else:
                stream.skip_value(1)

        stream.scan_object(("first", "nested", "last"), on_root)

    status, _ = read_json_file(doc, parse)
    assert status == "ok"
    assert key_lines == [("first", 2), (UNKNOWN_KEY, 6), ("nested", 7), ("inner", 8), ("last", 10)]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\xff\xfe",
        b"{broken",
        b"[]",
        b"42",
        b"true",
        b'"str"',
        b"null",
        b'{"a": 1} trailing',
        b'{"a": "unterminated',
        b'{"a": "bad\x01ctrl"}',
        b'{"a": "\\q"}',
        b'{"a": "\\u12"}',
        b'{"a": "\\uZZZZ"}',
        b'{"a": "\\u003:"}',
        b'{"a": "\\u004G"}',
        b'{"a": "\\u006g"}',
        b'{"a": "\\uD800"}',
        b'{"a": "\\uDC00"}',
        b'{"a": "\\uDFFF"}',
        b'{"a": "\\uD800\\u0041"}',
        b'{"a": "\\uD800\\uE000"}',
        b'{"a": "\\uD800x"}',
        b'{"a": "\\uD800\\n"}',
        b'{"a": "\xff"}',
        b'{"a": "\x80"}',
        b'{"a": "\xc0\xaf"}',
        b'{"a": "\xc1\xbf"}',
        b'{"a": "\xc2\xc0"}',
        b'{"a": "\xc3"}',
        b'{"a": "\xc3\x28"}',
        b'{"a": "\xe0\x80\x80"}',
        b'{"a": "\xe0\x9f\x80"}',
        b'{"a": "\xe2\x82"}',
        b'{"a": "\xed\xa0\x80"}',
        b'{"a": "\xf0\x80\x80\x80"}',
        b'{"a": "\xf0\x8f\x80\x80"}',
        b'{"a": "\xf0\x9f\x98"}',
        b'{"a": "\xf4\x90\x80\x80"}',
        b'{"a": "\xf5\x80\x80\x80"}',
        b'{"a": -}',
        b'{"a": 00}',
        b'{"a": 01}',
        b'{"a": 09}',
        b'{"a": -01}',
        b'{"a": 1.}',
        b'{"a": 1.:}',
        b'{"a": 1.0:}',
        b'{"a": 10:}',
        b'{"a": 1e}',
        b'{"a": 1e:}',
        b'{"a": 1e0:}',
        b'{"a": 1e+}',
        b'{"a": 1e-}',
        b'{"a": +1}',
        b'{"a": .5}',
        b'{"a": 1..2}',
        b'{"a": 1e1e1}',
        b'{"a": :}',
        b'{"a": trux}',
        b'{"a": truee}',
        b'{"a": [1,]}',
        b'{"a": 1,}',
        b'{"a" 1}',
        b'{"a": [1 2]}',
        b'{"a": }',
        b'{"a": "' + b"a" * 80 + b"\\",
        b'{"flag": "yes"}',
        b'{"flag": 1}',
        b'{"flag": null}',
        b'{"mode": 123}',
        b'{"a": ' + b"[" * 70 + b"]" * 70 + b"}",
        b'{"a": ' + b'{"b":' * 70 + b"1" + b"}" * 70 + b"}",
        b'{"\xff": 1}',
    ],
)
def test_read_json_file_bad_inputs_return_unreadable_without_raising(tmp_path: Path, raw: bytes) -> None:
    bad = tmp_path / "bad.json"
    bad.write_bytes(raw)

    def parse(stream: JsonStream) -> None:
        def on_entry(key: str | object, _line: int) -> None:
            if key == "flag":
                stream.read_bool()
            elif key == "mode":
                stream.ws()
                stream.match_string(("ok",))
            else:
                stream.skip_value(1)

        stream.scan_object(("flag", "mode"), on_entry)

    status, data = read_json_file(bad, parse)
    assert status == "unreadable"
    assert data is None


@pytest.mark.unhappy
def test_read_json_file_enforces_byte_budget_on_growth_dir_fifo_permission_and_non_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(TypeError, match=r"^path must be a Path$"):
        read_json_file("x", lambda _s: None)  # type: ignore[arg-type]

    folder = tmp_path / "adir"
    folder.mkdir()
    assert read_json_file(folder, lambda _s: None) == ("unreadable", None)

    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)
    assert read_json_file(fifo, lambda _s: None) == ("unreadable", None)

    small = tmp_path / "small.json"
    small.write_bytes(b"{}")
    assert read_json_file(small, lambda s: s.scan_object((), lambda _k, _ln: s.skip_value(1)), max_bytes=2) == (
        "ok",
        None,
    )
    assert read_json_file(small, lambda s: s.scan_object((), lambda _k, _ln: s.skip_value(1)), max_bytes=1) == (
        "unreadable",
        None,
    )

    # File grows beyond max_bytes after open/fstat while streaming -> must fail on read budget.
    growing = tmp_path / "growing.json"
    growing.write_bytes(b'{"a": 1')
    appended = False

    def parse_growing(stream: JsonStream) -> None:
        def on_entry(_k: str | object, _ln: int) -> None:
            nonlocal appended
            if not appended:
                appended = True
                with growing.open("ab") as extra:
                    extra.write(b', "b": 2345}')
            stream.skip_value(1)

        stream.scan_object(("a",), on_entry)

    assert read_json_file(growing, parse_growing, max_bytes=12) == ("unreadable", None)

    real_open = os.open

    def fail_open(path: object, flags: int, *args: object) -> int:
        assert flags & os.O_NONBLOCK
        if path == small:
            raise PermissionError("denied")
        return real_open(path, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", fail_open)
    assert read_json_file(small, lambda _s: None) == ("unreadable", None)


@pytest.mark.happy
def test_read_jsonl_file_streams_records_and_skips_blank_lines(tmp_path: Path) -> None:
    log = tmp_path / "session.jsonl"
    log.write_bytes(b'{"k": true}\r\n  \r\n{"k": false}  \n{"k": true}')
    seen: list[tuple[int, bool]] = []

    def on_record(stream: JsonStream) -> None:
        rec_line = stream.line
        stream.scan_object(
            ("k",), lambda k, ln: seen.append((ln, stream.read_bool())) if k == "k" else stream.skip_value(1)
        )
        assert rec_line == seen[-1][0]

    assert read_jsonl_file(log, on_record) == "ok"
    assert seen == [(1, True), (3, False), (4, True)]
    assert read_jsonl_file(tmp_path / "absent.jsonl", on_record) == "missing"

    empty = tmp_path / "empty.jsonl"
    empty.write_bytes(b" \t\r\n")
    assert read_jsonl_file(empty, on_record) == "ok"


@pytest.mark.unhappy
def test_read_jsonl_file_rejects_bad_lines_non_regular_oversized_and_non_path(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match=r"^path must be a Path$"):
        read_jsonl_file("x", lambda _s: None)  # type: ignore[arg-type]

    def on_record(stream: JsonStream) -> None:
        stream.scan_object((), lambda _k, _ln: stream.skip_value(1))

    for payload in (b'{"a": 1} {"b": 2}\n', b'{"a": 1}\n{broken\n', b'{"a": 1}\r{"b": 2}\n'):
        bad = tmp_path / "bad.jsonl"
        bad.write_bytes(payload)
        assert read_jsonl_file(bad, on_record) == "unreadable"

    folder = tmp_path / "dir.jsonl"
    folder.mkdir()
    assert read_jsonl_file(folder, on_record) == "unreadable"

    over = tmp_path / "over.jsonl"
    over.write_bytes(b'{"a": 1}\n')
    assert read_jsonl_file(over, on_record, max_bytes=2) == "unreadable"

    with pytest.raises(BadJson):
        raise BadJson


@pytest.mark.happy
def test_JsonStream_line_ws_match_string_read_bool_scan_object_scan_array_skip_value_finish_end_line_BadJson() -> None:
    stream = JsonStream(io.BytesIO(b'  {"a": [true, false, "hi", 1]}\r\n'))
    assert stream.ws() == 123
    got: list[object] = []

    def on_entry(k: str | object, ln: int) -> None:
        got.append((k, ln))
        stream.scan_array(lambda: got.append(stream.read_bool()) if stream.ws() in (116, 102) else stream.skip_value(1))

    stream.scan_object(("a",), on_entry)
    stream.end_line()
    stream.finish()
    assert got == [("a", 1), True, False]
    assert stream.line == 2

    s2 = JsonStream(io.BytesIO(b'"ok"'))
    assert s2.match_string(("ok", "other")) == "ok"
    s3 = JsonStream(io.BytesIO(b'"nope"'))
    assert s3.match_string(("ok",)) is UNKNOWN_KEY
    s4 = JsonStream(io.BytesIO(b'"o"'))
    assert s4.match_string(("ok",)) is UNKNOWN_KEY
    s5 = JsonStream(io.BytesIO(b'"ok"'))
    assert s5.match_string(("o",)) is UNKNOWN_KEY
    assert isinstance(BadJson(), ValueError)


@pytest.mark.unhappy
def test_JsonStream_ws_match_string_read_bool_scan_object_scan_array_errors() -> None:
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).scan_array(lambda: None)
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).scan_object((), lambda _k, _ln: None)
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).match_string(())
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).read_bool()


@pytest.mark.unhappy
def test_JsonStream_line_skip_value_finish_end_line_BadJson_errors() -> None:
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"?")).skip_value(1)
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"x")).finish()
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"\rx")).end_line()
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"12345"), max_bytes=3).skip_value(1)
    s_empty = JsonStream(io.BytesIO(b""))
    assert s_empty.ws() == -1
    assert s_empty.line == 1


@pytest.mark.happy
def test_JsonStream_chunked_reads_and_transcript_cap() -> None:
    assert CHUNK_BYTES >= 4096
    assert MAX_TRANSCRIPT_BYTES > MAX_FILE_BYTES

    sizes: list[int] = []

    class SpyBytesIO(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            sizes.append(-1 if size is None else size)
            return super().read(size)

    payload = b'{"a": "' + b"x" * 200 + b'", "b": true}'
    stream = JsonStream(SpyBytesIO(payload), max_bytes=len(payload) + 10, chunk_size=64)
    seen: list[tuple[object, bool | None]] = []

    def on_entry(k: str | object, _ln: int) -> None:
        if k == "b":
            seen.append((k, stream.read_bool()))
        else:
            seen.append((k, None))
            stream.skip_value(1)

    stream.scan_object(("a", "b"), on_entry)
    stream.finish()
    assert seen == [("a", None), ("b", True)]
    assert sizes and all(1 <= n <= 64 for n in sizes) and max(sizes) == 64


@pytest.mark.happy
def test_read_jsonl_file_recovering_and_skip_to_newline_recover_bad_and_truncated_lines(tmp_path: Path) -> None:
    log = tmp_path / "live.jsonl"
    log.write_bytes(
        b'{"id": "ok1"}\n'
        b"{broken json line\n"
        b'{"id": "ok2"}\r\n'
        b'{"id": "unterminated\n'
        b'{"id": "ok3"}\n'
        b'{"id": "ok4"} {"extra": 1}\n'
        b'{"id": "ok5"}\r{"bad": 1}\n'
        b'{"id": "ok6"}\n'
        b'{"id": "truncated-live'
    )
    seen: list[tuple[object, int]] = []

    def on_rec(stream: JsonStream) -> None:
        def on_entry(k: str | object, ln: int) -> None:
            if k == "id":
                stream.ws()
                seen.append((stream.match_string(("ok1", "ok2", "ok3", "ok4", "ok5", "ok6")), ln))
            else:
                stream.skip_value(1)

        stream.scan_object(("id",), on_entry)

    assert read_jsonl_file_recovering(log, on_rec) == ("ok", 5)
    assert seen == [("ok1", 1), ("ok2", 3), ("ok3", 5), ("ok4", 6), ("ok5", 7), ("ok6", 8)]
    assert read_jsonl_file_recovering(tmp_path / "absent.jsonl", on_rec) == ("missing", 0)

    clean = tmp_path / "clean.jsonl"
    clean.write_bytes(b'{"id": "ok1"}\n')
    assert read_jsonl_file_recovering(clean, lambda s: s.scan_object((), lambda _k, _l: s.skip_value(1))) == ("ok", 0)

    # Unfinished live trailing line (no newline at EOF) is not counted when ignore_trailing_eof=True,
    # whereas a newline-terminated bad line still counts as skipped.
    live_open = tmp_path / "live-open.jsonl"
    live_open.write_bytes(b'{"id": "ok1"}\n{"id": "partial-no-nl')
    assert read_jsonl_file_recovering(
        live_open, lambda s: s.scan_object((), lambda _k, _l: s.skip_value(1)), ignore_trailing_eof=True
    ) == ("ok", 0)
    live_bad_nl = tmp_path / "live-bad-nl.jsonl"
    live_bad_nl.write_bytes(b'{"id": "ok1"}\n{broken\n')
    assert read_jsonl_file_recovering(
        live_bad_nl, lambda s: s.scan_object((), lambda _k, _l: s.skip_value(1)), ignore_trailing_eof=True
    ) == ("ok", 1)

    # Direct skip_to_newline when already at newline vs mid-line
    s_mid = JsonStream(io.BytesIO(b"abc\ndef"))
    assert s_mid.ws() == ord("a")
    s_mid.skip_to_newline()
    assert s_mid.ws() == ord("d")
    s_nl = JsonStream(io.BytesIO(b"\ndef"))
    s_nl.ws()
    s_nl.skip_to_newline()
    assert s_nl.ws() == ord("d")


@pytest.mark.unhappy
def test_read_jsonl_file_recovering_and_skip_to_newline_enforce_cap_and_types(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match=r"^path must be a Path$"):
        read_jsonl_file_recovering("x", lambda _s: None)  # type: ignore[arg-type]

    folder = tmp_path / "dir.jsonl"
    folder.mkdir()
    assert read_jsonl_file_recovering(folder, lambda _s: None) == ("unreadable", 0)

    over = tmp_path / "over.jsonl"
    over.write_bytes(b'{"a": 1}\n')
    assert read_jsonl_file_recovering(over, lambda _s: None, max_bytes=3) == ("unreadable", 0)

    # File grows beyond max_bytes mid-stream during recovery -> must return unreadable, never swallow cap.
    growing = tmp_path / "grow.jsonl"
    growing.write_bytes(b'{"a": 1}\n{bad')
    grew = False

    def on_rec(stream: JsonStream) -> None:
        nonlocal grew
        if not grew:
            grew = True
            with growing.open("ab") as fh:
                fh.write(b"x" * 100 + b"\n")
        stream.scan_object((), lambda _k, _l: stream.skip_value(1))

    assert read_jsonl_file_recovering(growing, on_rec, max_bytes=20) == ("unreadable", 0)

    # Growth exceeding max_bytes during a valid record's on_record also returns unreadable.
    growing2 = tmp_path / "grow2.jsonl"
    growing2.write_bytes(b'{"a": 1}\n{"b": "')
    grew2 = False

    def on_rec2(stream: JsonStream) -> None:
        nonlocal grew2
        if not grew2:
            grew2 = True
            with growing2.open("ab") as fh:
                fh.write(b"x" * 100 + b'"}\n')
        stream.scan_object((), lambda _k, _l: stream.skip_value(1))

    assert read_jsonl_file_recovering(growing2, on_rec2, max_bytes=25) == ("unreadable", 0)

    s_cap = JsonStream(io.BytesIO(b"x" * 20), max_bytes=5)
    with pytest.raises(BadJson):
        s_cap.skip_to_newline()


@pytest.mark.happy
def test_JsonStream_match_string_prefixes_hash_string_and_read_iso_date_and_read_iso_timestamp() -> None:
    prefixes = ("mcp__",)
    exact = ("Bash", "mcp__exact")
    s1 = JsonStream(io.BytesIO(b'"mcp__secret_srv__secret_tool"'))
    matched = s1.match_string(exact, prefixes=prefixes)
    assert matched is prefixes[0]
    s2 = JsonStream(io.BytesIO(b'"mcp__exact"'))
    assert s2.match_string(exact, prefixes=prefixes) is exact[1]
    s3 = JsonStream(io.BytesIO(b'"OtherTool"'))
    assert s3.match_string(exact, prefixes=prefixes) is UNKNOWN_KEY

    d1 = JsonStream(io.BytesIO(b'"toolu_01ABC"')).hash_string()
    d2 = JsonStream(io.BytesIO(b'"toolu_01\\u0041BC"')).hash_string()
    d3 = JsonStream(io.BytesIO(b'"toolu_01XYZ"')).hash_string()
    assert len(d1) == 16 and d1 == d2 and d1 != d3

    cases = [
        (b'"2026-12-03T18:10:00Z"', "2026-12-03"),
        (b'"2026-12-03T18:10:00.123456Z"', "2026-12-03"),
        (b'"2026-12-03t23:30:00-08:00"', "2026-12-04"),
        (b'"2026-12-03 01:00:00+09:00"', "2026-12-02"),
        (b'"2026-12-03T00:00:00z"', "2026-12-03"),
        (b'"2026-12-03T00:00:00.5+00:00"', "2026-12-03"),
    ]
    for raw, expected in cases:
        s = JsonStream(io.BytesIO(raw))
        assert s.read_iso_date() == expected
        s.finish()

    ts_cases = [
        (b'"2026-12-04T18:10:00Z"', "2026-12-04T18:10:00Z"),
        (b'"2026-12-04T18:10:00.123456Z"', "2026-12-04T18:10:00Z"),
        (b'"2026-12-03t23:30:00-08:00"', "2026-12-04T07:30:00Z"),
        (b'"2026-12-03 01:00:00+09:00"', "2026-12-02T16:00:00Z"),
        (b'"2026-12-03T00:00:00z"', "2026-12-03T00:00:00Z"),
        (b'"2026-12-03T00:00:00.5+00:00"', "2026-12-03T00:00:00Z"),
    ]
    for raw, expected in ts_cases:
        s = JsonStream(io.BytesIO(raw))
        assert s.read_iso_timestamp() == expected
        s.finish()


@pytest.mark.unhappy
def test_JsonStream_hash_string_and_read_iso_date_and_read_iso_timestamp_errors() -> None:
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).hash_string()
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).read_iso_date()
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).read_iso_timestamp()
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b'"mcp__\xff"')).match_string((), prefixes=("mcp__",))

    bad_dates = [
        b'""',
        b'"not-a-date"',
        b'"2026-12-03"',
        b'"2026/12/03T00:00:00Z"',
        b'"2026-12-03X00:00:00Z"',
        b'"2026-12-03T00:00:00"',
        b'"2026-12-03T00:00:00."',
        b'"2026-12-03T00:00:00.Z"',
        b'"2026-12-03T00:00:00Q"',
        b'"2026-12-03T00:00:00Zextra"',
        b'"2026-12-03T00:00:00+01"',
        b'"2026-12-03T00:00:00+25:00"',
        b'"2026-12-03T00:00:00+01:60"',
        b'"2026-12-03T00:00:00+01-00"',
        b'"2026-12-03T00:00:00+01:00x"',
        b'"2026-02-30T00:00:00Z"',
        b'"2026-13-01T00:00:00Z"',
        b'"2026-12-03T25:00:00Z"',
    ]
    for raw in bad_dates:
        s = JsonStream(io.BytesIO(raw))
        assert s.read_iso_date() is None
        s.finish()
        s2 = JsonStream(io.BytesIO(raw))
        assert s2.read_iso_timestamp() is None
        s2.finish()


@pytest.mark.happy
def test_JsonStream_match_command_programs_and_match_path_markers() -> None:
    programs = ("aws", "gh", "ssh", "security", "gcloud", "az", "op", "kubectl")
    cmd_cases = [
        (b'"aws s3 ls --secret INVENTED"', ("aws",)),
        (b'"  \\t/opt/homebrew/bin/gh pr list"', ("gh",)),
        (b'"ssh"', ("ssh",)),
        (b'"kubectl;echo done"', ("kubectl",)),
        (b'"cd /synthetic/repo && gh pr list"', ("gh",)),
        (b'"false || gcloud auth list"', ("gcloud",)),
        (b'"cat f | az account show | head"', ("az",)),
        (b'"aws s3 ls\\ngh pr list"', ("aws", "gh")),
        (b'"(op whoami) && echo $(ssh host)"', ("op", "ssh")),
        (b'"FOO=1 BAR=\\"a; gh\\" aws s3 ls"', ("aws",)),
        (b"\"FOO='a b' /usr/bin/env -i -u X AWS_PROFILE=x aws s3 ls\"", ("aws",)),
        (b'"sudo -u root -E kubectl get pods"', ("kubectl",)),
        (b'"sudo -- gh auth status"', ("gh",)),
        (b'"exec -a custom ssh host"', ("ssh",)),
        (b'"command -p security find-generic-password"', ("security",)),
        (b'"nice -n 10 nohup timeout -s KILL 30 gh pr list"', ("gh",)),
        (b'"nice -n10 timeout -- 15 aws sts get-caller-identity"', ("aws",)),
        (b'"aws s3 ls && aws sts get-caller-identity"', ("aws", "aws")),
        (b'"echo \\"a\\\\\\"b; aws\\" && echo \'bar; gh\' && echo a\\\\;ssh"', ()),
        (b'"=aws && sudo && env FOO=1"', ()),
        (b'"_FOO=1 aws && foo-bar=1 gh && sudo -u \\"\\" kubectl"', ("aws", "kubectl")),
        (b'"echo aws"', ()),
        (b'"awsome --flag"', ()),
        (b'"   "', ()),
        (b'""', ()),
    ]
    for raw, expected in cmd_cases:
        s = JsonStream(io.BytesIO(raw))
        got = s.match_command_programs(programs)
        assert got == expected
        for item in got:
            assert any(item is p for p in programs)
        s.finish()

    markers = (".ssh", ".aws", ".config/gh", ".env", "keychains")
    path_cases = [
        (b'"/synthetic/home/.aws/credentials"', ".aws"),
        (b'"~/.ssh/id_ed25519"', ".ssh"),
        (b'".env"', ".env"),
        (b'"/synthetic/home/.config/gh/hosts.yml"', ".config/gh"),
        (b'"/synthetic/home/Library/Keychains/login.keychain-db"', "keychains"),
        (b'"C:\\\\synthetic\\\\home\\\\.aws\\\\config"', ".aws"),
        (b'"/synthetic/home/my.env.example"', None),
        (b'"/synthetic/home/.env.example"', None),
        (b'"/synthetic/home/src/app.py"', None),
        (b'""', None),
    ]
    for raw, expected in path_cases:
        s = JsonStream(io.BytesIO(raw))
        got = s.match_path_markers(markers)
        assert got == expected
        if expected is not None:
            assert any(got is m for m in markers)
        s.finish()


@pytest.mark.unhappy
def test_JsonStream_match_command_programs_and_match_path_markers_errors() -> None:
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).match_command_programs(("aws",))
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b'"aws \xff"')).match_command_programs(("aws",))
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).match_path_markers((".aws",))
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b'"/.aws/\xff"')).match_path_markers((".aws",))


# --- Keys kept as names (Claude Code tool-server names, owner 2026-12-04): capped, never more than the limit kept.
@pytest.mark.happy
def test_capture_string_keeps_a_string_within_the_limit() -> None:
    stream = JsonStream(io.BytesIO(b'"notes-1"'))
    assert stream.capture_string(7) == "notes-1"


@pytest.mark.unhappy
def test_capture_string_returns_none_for_a_longer_string_and_refuses_a_non_string() -> None:
    assert JsonStream(io.BytesIO(b'"notes-12"')).capture_string(7) is None
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"7")).capture_string(7)


@pytest.mark.happy
def test_scan_named_object_gives_each_key_its_name_or_none() -> None:
    stream = JsonStream(io.BytesIO(b'{"a": 1, "too-long-name": 2}'))
    seen: list[object] = []
    stream.scan_named_object(5, lambda name, line: (seen.append((name, line)), stream.skip_value(1)))
    assert seen == [("a", 1), (None, 1)]
    empty = JsonStream(io.BytesIO(b"{}"))
    empty.scan_named_object(5, lambda name, line: seen.append(name))
    assert len(seen) == 2


@pytest.mark.unhappy
@pytest.mark.parametrize("raw", [b"[]", b'{"a" 1}', b'{"a": 1 "b": 2}'])
def test_scan_named_object_refuses_what_is_not_an_object(raw: bytes) -> None:
    stream = JsonStream(io.BytesIO(raw))
    with pytest.raises(BadJson):
        stream.scan_named_object(5, lambda name, line: stream.skip_value(1))


# --- read_int (PLAN item 3, OBS-D22): Claude Desktop's session timestamps are JSON integers.
@pytest.mark.happy
@pytest.mark.parametrize(("raw", "expected"), [(b"0", 0), (b"1796929200000", 1796929200000), (b"-12", -12)])
def test_JsonStream_read_int_returns_a_whole_number(raw: bytes, expected: int) -> None:
    assert JsonStream(io.BytesIO(raw)).read_int() == expected


@pytest.mark.unhappy
@pytest.mark.parametrize("raw", [b"1.5", b"2e3", b"7E+1", b"1" * 19])
def test_JsonStream_read_int_reads_a_fraction_an_exponent_or_too_many_digits_as_none(raw: bytes) -> None:
    """The number is consumed whole, so the stream goes on after it."""
    stream = JsonStream(io.BytesIO(b"[" + raw + b", true]"))
    got: list[object] = []
    stream.scan_array(lambda: got.append(stream.read_int() if stream.ws() != 116 else stream.read_bool()))
    assert got == [None, True]


@pytest.mark.unhappy
@pytest.mark.parametrize("raw", [b'"12"', b"-", b"01", b"1.", b"1e", b"true"])
def test_JsonStream_read_int_refuses_what_is_not_a_json_number(raw: bytes) -> None:
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(raw)).read_int()


@pytest.mark.unhappy
def test_read_jsonl_file_recovering_and_skip_to_newline_pass_a_line_that_fails_at_its_first_byte(
    tmp_path: Path,
) -> None:
    """Found by the bad-input harness: a record that failed before any of its bytes was read, on a line after
    another line, was never skipped, so the reader met it again for ever and the scan did not return."""
    log = tmp_path / "scalars.jsonl"
    log.write_bytes(b'1\n2\n{"id": "ok"}\n\x00\x01\n-3\n')
    calls: list[int] = []

    def on_rec(stream: JsonStream) -> None:
        calls.append(stream.line)
        if len(calls) > 50:
            raise RuntimeError("the reader is not moving past a bad line")
        stream.scan_object(("id",), lambda _key, _line: stream.skip_value(1))

    assert read_jsonl_file_recovering(log, on_rec) == ("ok", 4)
    assert calls == [1, 2, 3, 4, 5]
    stream = JsonStream(io.BytesIO(b"a\nb\nc\n"))
    stream.skip_to_newline()
    start = stream.position
    stream.skip_to_newline()  # A newline was the last byte read and no start is given: nothing more is skipped.
    assert stream.position == start == 2
    stream.skip_to_newline(start)  # Nothing of this record was read: its line is skipped.
    assert stream.position == 4


@pytest.mark.happy
def test_json_stream_position_counts_the_bytes_read() -> None:
    stream = JsonStream(io.BytesIO(b'  {"a": 1}\n'))
    assert stream.position == 0
    stream.ws()
    assert stream.position == 2
    stream.scan_object((), lambda _key, _line: stream.skip_value(1))
    assert stream.position == 10


@pytest.mark.unhappy
def test_json_stream_position_stops_where_a_bad_record_failed() -> None:
    stream = JsonStream(io.BytesIO(b"7\n"))
    with pytest.raises(BadJson):
        stream.scan_object((), lambda _key, _line: stream.skip_value(1))
    assert stream.position == 0  # The record failed at its first byte: nothing of it was read.

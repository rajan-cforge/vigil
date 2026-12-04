"""Tests for vigil.readers._json_stream (INV-A unbuffered JSON and JSONL streaming)."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

from vigil.readers import _json_stream
from vigil.readers._json_stream import UNKNOWN_KEY, BadJson, JsonStream, read_json_file, read_jsonl_file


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
            '"\\u0041\\u0046\\u0061\\u0066\\u0039\\uE000": true, '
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

    hex_key = "AFaf9\ue000"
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

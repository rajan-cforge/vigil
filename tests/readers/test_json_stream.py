"""Tests for vigil.readers._json_stream (INV-A unbuffered JSON and JSONL streaming)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest

from vigil.readers import _json_stream
from vigil.readers._json_stream import BadJson, JsonStream, read_json_file, read_jsonl_file


@pytest.mark.happy
def test_read_json_file_streams_selected_keys_unbuffered_and_skips_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "INVENTED_STREAM_MARKER_42"
    target = tmp_path / "doc.json"
    target.write_bytes(
        (
            '{"\\u0066lag": true, "off": false, "mode": "o k", '
            f'"secret": "{marker}", "x": "y", "nums": [-1, 0, 9, 3.5e-1, true, false, null, [], {{}}], '
            f'"maxnum": {"9" * 64}, "{"k" * 65}": "ignored", '
            f'"{"a" * 62}\\nb": "ignored2", "arr": [[1]], "obj": {{"k": {{"v": 1}}}}}}'
        ).encode()
    )

    real_loads = json.loads

    def guarded_loads(raw: object, *args: object, **kwargs: object) -> object:
        assert marker not in str(raw)
        assert "ignored" not in str(raw)
        assert raw not in (b'"y"', b'"k"', b'"v"')
        return real_loads(raw, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(json, "loads", guarded_loads)

    real_fdopen = os.fdopen
    bufferings: list[int] = []

    def spy_fdopen(fd: int, mode: str = "r", buffering: int = -1, *args: object, **kwargs: object) -> object:
        bufferings.append(buffering)
        return real_fdopen(fd, mode, buffering, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "fdopen", spy_fdopen)

    def parse(stream: JsonStream) -> dict[str, object]:
        out: dict[str, object] = {}

        def on_entry(key: str | None, _line: int) -> None:
            if key in ("flag", "off"):
                out[key] = stream.read_bool()
            elif key == "mode":
                stream.ws()
                out[key] = stream.scan_string(3)
            else:
                stream.skip_value(1)

        stream.scan_object(64, on_entry)
        return out

    monkeypatch.setattr(_json_stream, "MAX_JSON_DEPTH", 3)
    status, data = read_json_file(target, parse)
    assert status == "ok"
    assert data == {"flag": True, "off": False, "mode": "o k"}
    assert bufferings == [0]

    captured = capsys.readouterr()
    assert marker not in (json.dumps(data) + captured.out + captured.err)


@pytest.mark.happy
def test_read_json_file_missing_returns_missing(tmp_path: Path) -> None:
    status, data = read_json_file(tmp_path / "absent.json", lambda s: s.scan_object(8, lambda _k, _ln: s.skip_value(1)))
    assert status == "missing"
    assert data is None


@pytest.mark.happy
def test_JsonStream_line_reports_one_based_key_and_record_lines(tmp_path: Path) -> None:
    doc = tmp_path / "multiline.json"
    doc.write_bytes(
        b'{\n  "first": [\n    1,\n    2\n  ],\r\n  "nested": {\n    "inner": true\n  },\n  "last": false\n}\n'
    )
    key_lines: list[tuple[str | None, int]] = []

    def parse(stream: JsonStream) -> None:
        assert stream.line == 1

        def on_root(k: str | None, ln: int) -> None:
            key_lines.append((k, ln))
            if k == "nested":
                stream.scan_object(16, lambda ik, iln: (key_lines.append((ik, iln)), stream.skip_value(2)))
            else:
                stream.skip_value(1)

        stream.scan_object(16, on_root)

    status, _ = read_json_file(doc, parse)
    assert status == "ok"
    assert key_lines == [("first", 2), ("nested", 6), ("inner", 7), ("last", 9)]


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
        b'{"a": 01}',
        b'{"a": :}',
        b'{"a": ' + b"1" * 65 + b"}",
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
        def on_entry(key: str | None, _line: int) -> None:
            if key == "flag":
                stream.read_bool()
            elif key == "mode":
                stream.ws()
                stream.scan_string(8)
            else:
                stream.skip_value(1)

        stream.scan_object(16, on_entry)

    status, data = read_json_file(bad, parse)
    assert status == "unreadable"
    assert data is None


@pytest.mark.unhappy
def test_read_json_file_handles_oversized_dir_fifo_permission_and_non_path(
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
    assert read_json_file(small, lambda s: s.scan_object(0, lambda _k, _ln: s.skip_value(1)), max_bytes=2) == (
        "ok",
        None,
    )
    assert read_json_file(small, lambda s: s.scan_object(0, lambda _k, _ln: s.skip_value(1)), max_bytes=1) == (
        "unreadable",
        None,
    )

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
        stream.scan_object(8, lambda k, ln: seen.append((ln, stream.read_bool())) if k == "k" else stream.skip_value(1))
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
        stream.scan_object(8, lambda _k, _ln: stream.skip_value(1))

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

    # BadJson is a ValueError subclass usable by callers
    with pytest.raises(BadJson):
        raise BadJson


@pytest.mark.happy
def test_JsonStream_line_ws_scan_string_read_bool_scan_object_scan_array_skip_value_finish_end_line_BadJson() -> None:
    stream = JsonStream(io.BytesIO(b'  {"a": [true, false, "hi", 1]}\r\n'))
    assert stream.ws() == 123
    got: list[object] = []

    def on_entry(k: str | None, ln: int) -> None:
        got.append((k, ln))
        stream.scan_array(lambda: got.append(stream.read_bool()) if stream.ws() in (116, 102) else stream.skip_value(1))

    stream.scan_object(8, on_entry)
    stream.end_line()
    stream.finish()
    assert got == [("a", 1), True, False]
    assert stream.line == 2

    s2 = JsonStream(io.BytesIO(b'"ok"'))
    assert s2.scan_string(4) == "ok"
    assert isinstance(BadJson(), ValueError)


@pytest.mark.unhappy
def test_JsonStream_ws_scan_string_read_bool_scan_object_scan_array_errors() -> None:
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).scan_array(lambda: None)
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).scan_object(4, lambda _k, _ln: None)
    with pytest.raises(BadJson):
        JsonStream(io.BytesIO(b"123")).scan_string(4)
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
    s_empty = JsonStream(io.BytesIO(b""))
    assert s_empty.ws() == -1
    assert s_empty.line == 1

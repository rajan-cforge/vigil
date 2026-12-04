from __future__ import annotations

import os
from pathlib import Path

import pytest

from vigil.readers._toml_stream import scan_toml

_FIELDS = {
    ("sandbox_mode",): frozenset({"workspace-write", "read-only"}),
    ("mcp_servers", "*"): frozenset(),
    ("mcp_servers", "*", "enabled"): frozenset({True, False}),
    ("mcp_servers", "*", "oauth", "client_secret"): frozenset(),
    ("sandbox_workspace_write", "network_access"): frozenset({True, False}),
}


@pytest.mark.happy
def test_scan_toml_emits_only_canonical_fields_and_allowlisted_literals(tmp_path, monkeypatch):
    file = tmp_path / "fixture.toml"
    file.write_text(
        'sandbox_mode = "workspace-write"\n'
        '[mcp_servers."invented.service"]\n'
        "enabled = false\n"
        'command = "invented value"\n'
        '[mcp_servers."invented.service".oauth]\n'
        'client_secret = "invented secret"\n'
        "[[irrelevant.array]]\n"
        'data = ["多", { field = "invented" }, """\n# opaque\n"""]\n'
        "[sandbox_workspace_write]\n"
        "network_access = true # invented comment\n",
        encoding="utf-8",
    )
    fdopen = os.fdopen

    class Guarded:
        def __init__(self, source):
            self.source = source

        def __enter__(self):
            self.source.__enter__()
            return self

        def __exit__(self, *args):
            return self.source.__exit__(*args)

        def read(self, size):
            assert size == 1
            return self.source.read(size)

        def fileno(self):
            return self.source.fileno()

    def unbuffered(*args, **kwargs):
        assert kwargs["buffering"] == 0
        return Guarded(fdopen(*args, **kwargs))

    monkeypatch.setattr(os, "fdopen", unbuffered)
    status, facts = scan_toml(file, _FIELDS)
    assert status == "read"
    assert [(item.path, item.value) for item in facts] == [
        (("sandbox_mode",), "workspace-write"),
        (("mcp_servers", "*"), None),
        (("mcp_servers", "*", "enabled"), False),
        (("mcp_servers", "*", "oauth", "client_secret"), None),
        (("sandbox_workspace_write", "network_access"), True),
    ]
    assert facts[1].groups == facts[2].groups == facts[3].groups
    assert [fact.line for fact in facts] == [1, 2, 3, 6, 12]
    assert [fact.form for fact in facts] == ["string", "header", "bare", "string", "bare"]
    assert "invented" not in repr(facts)


@pytest.mark.happy
def test_scan_toml_compares_types_and_tracks_distinct_dynamic_keys(tmp_path):
    file = tmp_path / "fixture.toml"
    file.write_bytes(b'mcp_servers.first.enabled = "true"\nmcp_servers.second.enabled = true\n')
    status, facts = scan_toml(file, _FIELDS)
    assert status == "read"
    assert [fact.value for fact in facts] == [None, True]
    assert facts[0].groups != facts[1].groups


@pytest.mark.happy
def test_scan_toml_reports_missing_input(tmp_path):
    assert scan_toml(tmp_path / "absent.toml", _FIELDS) == ("missing", ())


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "contents",
    [
        b'sandbox_mode = "broken',
        b"sandbox_mode = ",
        b"[mcp_servers.bad",
        b"a = [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1",
        b'a = "one"\na = "two"\n',
        b'a = "\xff"',
        b'a = ["value", ] junk',
        b"x" * 524289,
    ],
)
def test_scan_toml_discards_results_for_bad_input(tmp_path, contents):
    file = tmp_path / "fixture.toml"
    file.write_bytes(contents)
    assert scan_toml(file, _FIELDS) == ("unreadable", ())


@pytest.mark.unhappy
def test_scan_toml_refuses_links_and_nonregular_files(tmp_path):
    target = tmp_path / "fixture"
    target.write_bytes(b"a = true")
    link = tmp_path / "link"
    link.symlink_to(target)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for path in (link, fifo, tmp_path, Path("relative.toml")):
        assert scan_toml(path, _FIELDS) == ("unreadable", ())


@pytest.mark.happy
@pytest.mark.parametrize(
    "body",
    [
        b"# comment\r\n  \r\n ignored = {} # final comment",
        b"a = []\nb = [1, 0.5, 0x4f, 2026-01-01T09:00:00Z]\nc = 0",
        b"n = -inf\np = +nan\nscore = -0.5",
        b"a = ''\n'quoted.key' = 'literal'\n[\"\"]",
        rb'a = "\b\t\n\r\f\u00FF\U0001F607"',
        b"a = '''some ' literal'''\n",
        b'a = """a\\ \r\n \n  b"""\n',
        b"[[array.example]]\na = 1\n[[array.example]]\na = 2\n",
        b"n = [\n  1 # invented\n ,\n 2 ,\n]\n",
        b"depth = " + b"[" * 32 + b"0" + b"]" * 32,
        'opaque = "\t\u0080\u07ff\u0800\uffff\U00010000\U0010ffff"'.encode("utf-8"),
        rb'opaque = "\u00ff\uE000"',
        b"radix = [0b10, 0o12, 0xff, 1_000.2_0e-2, +0.0E2]",
        b"date = 2026-12-04 # comment\nearlier = 0420-12-04\n",
        b"when = 2026-12-04 08:00:11.40+09:00\nalso = 2026-12-04t00:00:00z",
        b"time = 00:11:22.3\nlocal = 2026-12-04T00:11:22\n",
        b"bare = 12\n# fixture comment\n\nother = 1e+4\n",
        b"opaque = 09:15:22\nother = 2026-12-04 09:00:00-03:30",
    ],
)
def test_scan_toml_skips_well_formed_opaque_values(tmp_path, body):
    file = tmp_path / "fixture.toml"
    file.write_bytes(body)
    assert scan_toml(file, _FIELDS) == ("read", ())


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "body",
    [
        rb'a = "\m"',
        rb'a = "\uZZZZ"',
        rb'a = "\uD800"',
        b'a = """bad\\ x"""',
        b'a = "bad\nquote"',
        b"= 42",
        b"invalid = +",
        b"invalid = +true",
        b"[repeated]\n[repeated]",
        b"k." * 32 + b"end = true",
        b'ignored = "' + "ø".encode()[:-1] + b'"',
        b'a = "\x00"',
        b'a = "\x7f"',
        b'a = "\x80"',
        b'a = "\xc1\x80"',
        b'a = "\xf5\x80\x80\x80"',
        rb'a = "\udfff"',
        rb'a = "\uXXFF"',
        b'"' * 3 + b"opaque" + b'"' * 3 + b" = 1",
        b"a = " + b'"' * 3 + b"opaque" + b'"' * 6,
        b"[sandbox_mode]\n[sandbox_mode]",
        b"x = 1.2.3",
        b"x = 0x",
        b"x = 1_",
        b"x = 1e+",
        b"x = -0x1",
        b"x = 010",
        b"x = 1_23-12-04",
        b"x = 2026-1_2-04",
        b"x = 11:22:33.",
        b"x = 2026-12-04T11:22:33-09:0",
        b"x = 2026-12-04T11:22:33.1_1",
        b"x = 2026-12-04T11::2:33",
        b"x = -false",
        b"x = +12:00:00",
        b"limit = " + b"[" * 33 + b"0" + b"]" * 33,
    ],
)
def test_scan_toml_rejects_opaque_values_with_invalid_framing(tmp_path, body):
    file = tmp_path / "fixture.toml"
    file.write_bytes(body)
    assert scan_toml(file, _FIELDS) == ("unreadable", ())


@pytest.mark.happy
def test_scan_toml_decodes_allowlisted_multiline_values_and_opaque_groups(tmp_path):
    from hashlib import sha256

    file = tmp_path / "fixture.toml"
    file.write_bytes(
        b'mcp_servers."sandbox_mode".enabled = false\r\n'
        b'mcp_servers."sandbox_mode".oauth.client_secret = true\n'
        b'one = """a"b""c"""\n'
        b'two = """a"""""\n'
        b'three = """hello\\\r\n world\\u0021"""\n'
        b"four = true\n"
    )
    fields = {
        **_FIELDS,
        ("one",): frozenset({'a"b""c'}),
        ("two",): frozenset({'a""'}),
        ("three",): frozenset({"helloworld!"}),
        ("four",): frozenset({False}),
    }
    status, facts = scan_toml(file, fields)
    assert status == "read"
    assert [fact.line for fact in facts] == [1, 2, 3, 4, 5, 7]
    assert [fact.value for fact in facts] == [False, None, 'a"b""c', 'a""', "helloworld!", None]
    assert facts[0].groups == facts[1].groups == (sha256(b"sandbox_mode").digest(),)


@pytest.mark.happy
def test_scan_toml_allows_exact_read_budget(tmp_path, monkeypatch):
    from vigil.readers import _toml_stream

    file = tmp_path / "fixture.toml"
    contents = b"mcp_servers.demo.enabled = true"
    file.write_bytes(contents)
    monkeypatch.setattr(_toml_stream, "_MAX_BYTES", len(contents))
    status, facts = scan_toml(file, _FIELDS)
    assert status == "read"
    assert len(facts) == 1
    assert facts[0].value is True


@pytest.mark.happy
def test_scan_toml_distinguishes_array_tables_from_single_tables(tmp_path):
    path = tmp_path / "fixture"
    path.write_bytes(b"[[mcp_servers.fixture]]\nenabled = true\n[mcp_servers.other]\nenabled = false")
    status, facts = scan_toml(path, _FIELDS)
    assert status == "read"
    assert [fact.form for fact in facts] == ["array", "bare", "header", "bare"]


@pytest.mark.unhappy
def test_scan_toml_enforces_read_budget_independently_of_initial_file_size(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from vigil.readers import _toml_stream

    file = tmp_path / "fixture.toml"
    file.write_bytes(b"# opaque fixture")
    monkeypatch.setattr(_toml_stream, "_MAX_BYTES", 4)
    os_fstat = os.fstat

    def short_stat(fd):
        return SimpleNamespace(st_mode=os_fstat(fd).st_mode, st_size=0)

    monkeypatch.setattr(os, "fstat", short_stat)
    assert scan_toml(file, _FIELDS) == ("unreadable", ())


@pytest.mark.happy
def test_scan_toml_classifies_only_declared_key_parts_without_repeating_names(tmp_path):
    path = tmp_path / "fixture"
    path.write_bytes(
        b"[mcp_servers.token_fixture.env]\n"
        b'INVENTED_API_KeY = "opaque"\n'
        b'"invented-password" = "opaque"\n'
        b'KEYSTONE = "TOKEN"\n'
        b'PLAIN = "PASSWORD"\n'
        b"[mcp_servers.token_fixture.http_headers]\n"
        b'"AUTHORIZATION" = "opaque"\n'
        b'"Content-Type" = "opaque"\n'
        b'["INVENTED_TOKEN".ignored]\n'
        b'a = "opaque"\n'
    )
    env = ("mcp_servers", "*", "env", "*")
    headers = ("mcp_servers", "*", "http_headers", "*")
    status, facts = scan_toml(
        path,
        {env: frozenset(), headers: frozenset()},
        key_parts=frozenset({"key", "password", "token", "authorization"}),
    )
    assert status == "read"
    assert [part.key_has_marker for part in facts] == [True, True, False, False, True, False]
    assert [part.value for part in facts] == [None] * 6
    assert "invented" not in repr(facts).lower()


@pytest.mark.unhappy
def test_scan_toml_never_returns_marked_keys_from_a_malformed_file(tmp_path):
    path = tmp_path / "fixture"
    path.write_bytes(b'INVENTED_TOKEN = "opaque"\nunfinished = [')
    assert scan_toml(path, {("*",): frozenset()}, key_parts=frozenset({"token"})) == ("unreadable", ())

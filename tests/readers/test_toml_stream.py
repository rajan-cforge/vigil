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

"""Tests for vigil.readers.antigravity_cli_connections (AG7 tool servers, hooks, plugins)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.record.spec import example
from vigil.readers.antigravity_cli_connections import (
    GLOBAL_HOOKS_RELPATH,
    GLOBAL_MCP_RELPATH,
    GLOBAL_PLUGINS_RELPATH,
    default_antigravity_cli_connection_paths,
    read_antigravity_cli_connections,
)
from vigil.record import validate_line


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.happy
def test_default_antigravity_cli_connection_paths_returns_documented_paths(tmp_path: Path) -> None:
    mcp, hooks, plugins = default_antigravity_cli_connection_paths(tmp_path)
    assert mcp == tmp_path / GLOBAL_MCP_RELPATH == tmp_path / ".gemini" / "config" / "mcp_config.json"
    assert hooks == tmp_path / GLOBAL_HOOKS_RELPATH == tmp_path / ".gemini" / "config" / "hooks.json"
    assert plugins == tmp_path / GLOBAL_PLUGINS_RELPATH == tmp_path / ".gemini" / "config" / "plugins"


@pytest.mark.unhappy
def test_default_antigravity_cli_connection_paths_rejects_non_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_antigravity_cli_connection_paths("home")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_antigravity_cli_connections_absent_files_give_honest_absence(tmp_path: Path) -> None:
    result = read_antigravity_cli_connections(
        global_mcp_path=tmp_path / "mcp_config.json",
        global_hooks_path=tmp_path / "hooks.json",
        global_plugins_dir=tmp_path / "plugins",
        project_dirs=[],
    )
    assert result == {
        "connections.tool_servers": {
            "value": [],
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "complete",
        },
        "connections.hooks": {
            "value": [],
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "complete",
        },
        "connections.plugins": {
            "value": {
                "count": 0,
                "known_marketplace": 0,
                "provides": {"skills": 0, "subagents": 0, "commands": 0, "tool_servers": 0, "hooks": 0},
            },
            "strength": "exact",
            "basis": ["settings-file"],
        },
        "credentials.in_settings": {
            "value": [],
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "complete",
        },
    }

    # Omitted optional plugins_dir and project_dirs record not-looked-at
    omitted = read_antigravity_cli_connections(
        global_mcp_path=tmp_path / "mcp_config.json",
        global_hooks_path=tmp_path / "hooks.json",
    )
    assert omitted["connections.tool_servers"]["missing"] == ["not-looked-at"]
    assert omitted["connections.hooks"]["missing"] == ["not-looked-at"]
    assert omitted["connections.plugins"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    assert omitted["credentials.in_settings"]["missing"] == ["not-looked-at"]


@pytest.mark.happy
def test_read_antigravity_cli_connections_reads_global_workspace_plugins_and_validates(tmp_path: Path) -> None:
    ws = tmp_path / "workspace-a"
    ws.mkdir()
    g_mcp = tmp_path / ".gemini" / "config" / "mcp_config.json"
    _write_json(
        g_mcp,
        {
            "mcpServers": {
                "local-db": {"command": "npx", "args": ["-y", "db"]},
                "remote-api": {
                    "serverUrl": "https://api.example.invalid/mcp",
                    "headers": {"Authorization": "Bearer fake-token"},
                },
                "oauth-api": {
                    "serverUrl": "https://oauth.example.invalid/mcp",
                    "oauth": {"clientId": "pub-id", "clientSecret": "fake-secret"},
                },
                "oauth-public": {
                    "serverUrl": "https://pub.example.invalid/mcp",
                    "oauth": {"clientId": "pub-id-only"},
                },
                "sse-srv": {"type": "sse", "url": "https://sse.example.invalid", "disabled": True},
                "mystery": {"extra": 1},
            },
            "ignored": 1,
        },
    )
    _write_json(
        ws / ".agents" / "mcp_config.json",
        {
            "mcpServers": {
                "ws-srv": {
                    "type": "streamable-http",
                    "serverUrl": "https://ws.example.invalid",
                    "headers": {"X-API-Key": "fake"},
                }
            }
        },
    )

    g_hooks = tmp_path / ".gemini" / "config" / "hooks.json"
    _write_json(
        g_hooks,
        {
            "hooks": {
                "SessionStart": [
                    {"matcher": "*", "extra": 1, "hooks": [{"type": "command", "command": "true", "timeout": 5}]}
                ],
                "PreToolUse": [{"type": "command", "command": "true"}],
                "CustomHook": [{"hooks": [{"type": "http", "url": "https://hook.invalid"}]}],
                "Notification": [],
            },
            "meta": "x",
        },
    )
    _write_json(
        ws / ".agents" / "hooks.json",
        {"Stop": [{"hooks": [{"type": "command", "command": "true"}]}], "Empty": [], "meta": 1},
    )

    g_plugins = tmp_path / ".gemini" / "config" / "plugins"
    p1 = g_plugins / "my-plug"
    (p1 / "skills" / "s1").mkdir(parents=True)
    (p1 / "skills" / "s1" / "SKILL.md").write_text("# s", encoding="utf-8")
    (p1 / "skills" / "empty-skill").mkdir(parents=True)
    (p1 / "agents").mkdir(parents=True)
    (p1 / "agents" / "a1.md").write_text("# a", encoding="utf-8")
    (p1 / "agents" / "ignore.txt").write_text("txt", encoding="utf-8")
    (p1 / "commands").mkdir(parents=True)
    (p1 / "commands" / "c1.md").write_text("# c", encoding="utf-8")
    _write_json(p1 / "mcp_config.json", {"mcpServers": {"plug-srv": {"command": "node"}}})
    _write_json(p1 / "hooks.json", {"PostToolUse": [{"hooks": [{"type": "command", "command": "true"}]}]})
    (g_plugins / "plain-file.txt").write_text("ignored", encoding="utf-8")

    p2 = ws / ".agents" / "plugins" / "ws-plug"
    _write_json(p2 / "mcp_config.json", {"mcpServers": {"ws-plug-srv": {"serverUrl": "https://p.invalid"}}})

    result = read_antigravity_cli_connections(
        global_mcp_path=g_mcp,
        global_hooks_path=g_hooks,
        global_plugins_dir=g_plugins,
        project_dirs=[ws, ws],
    )
    assert result["connections.tool_servers"] == {
        "value": [
            {
                "name": "local-db",
                "scope": "user",
                "source": "user-config",
                "transport": "stdio",
                "enabled": "yes",
            },
            {
                "name": "remote-api",
                "scope": "user",
                "source": "user-config",
                "transport": "streamable-http",
                "enabled": "yes",
            },
            {
                "name": "oauth-api",
                "scope": "user",
                "source": "user-config",
                "transport": "streamable-http",
                "enabled": "yes",
            },
            {
                "name": "oauth-public",
                "scope": "user",
                "source": "user-config",
                "transport": "streamable-http",
                "enabled": "yes",
            },
            {
                "name": "sse-srv",
                "scope": "user",
                "source": "user-config",
                "transport": "http-sse",
                "enabled": "no",
            },
            {
                "name": "mystery",
                "scope": "user",
                "source": "user-config",
                "transport": "other",
                "enabled": "no",
            },
            {
                "name": "ws-srv",
                "scope": "project",
                "source": "project-config",
                "transport": "streamable-http",
                "enabled": "yes",
            },
            {"name": "plugin-defined-1", "scope": "user", "source": "plugin", "transport": "stdio", "enabled": "yes"},
            {
                "name": "plugin-defined-2",
                "scope": "project",
                "source": "plugin",
                "transport": "streamable-http",
                "enabled": "yes",
            },
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    assert result["connections.hooks"] == {
        "value": [
            {"event": "after-tool-use", "source": "plugin", "count": 1},
            {"event": "before-tool-use", "source": "user-settings", "count": 1},
            {"event": "other", "source": "user-settings", "count": 1},
            {"event": "session-start", "source": "user-settings", "count": 1},
            {"event": "stop", "source": "project-settings", "count": 1},
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    assert result["connections.plugins"] == {
        "value": {
            "count": 2,
            "known_marketplace": 0,
            "provides": {"skills": 1, "subagents": 1, "commands": 1, "tool_servers": 2, "hooks": 1},
        },
        "strength": "exact",
        "basis": ["settings-file"],
    }
    assert result["credentials.in_settings"] == {
        "value": [
            {"kind": "token-shaped-in-settings", "count": 2, "scope": "user"},
            {"kind": "token-shaped-in-settings", "count": 1, "scope": "project", "project": "p1"},
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }

    record = example(4)
    record["connections"]["tool_servers"] = result["connections.tool_servers"]
    record["connections"]["hooks"] = result["connections.hooks"]
    record["connections"]["plugins"] = result["connections.plugins"]
    record["credentials"]["in_settings"] = result["credentials.in_settings"]
    assert validate_line(json.dumps(record)) == []


@pytest.mark.happy
def test_read_antigravity_cli_connections_never_buffers_or_repeats_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "INVENTED_AG_CONN_888"
    g_mcp = tmp_path / "mcp_config.json"
    _write_json(
        g_mcp,
        {
            "mcpServers": {
                "notes": {
                    "serverUrl": f"https://example.invalid/{marker}",
                    "headers": {"Authorization": f"Bearer {marker}"},
                    "env": {"KEY": marker},
                }
            }
        },
    )
    g_hooks = tmp_path / "hooks.json"
    _write_json(g_hooks, {"Stop": [{"hooks": [{"type": "command", "command": f"echo {marker}"}]}]})

    real_fdopen = os.fdopen
    bufferings: list[int] = []

    def spy_fdopen(fd: int, mode: str = "r", buffering: int = -1, *args: object, **kwargs: object) -> object:
        bufferings.append(buffering)
        return real_fdopen(fd, mode, buffering, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "fdopen", spy_fdopen)
    result = read_antigravity_cli_connections(
        global_mcp_path=g_mcp,
        global_hooks_path=g_hooks,
        global_plugins_dir=tmp_path / "no-plugins",
        project_dirs=[],
    )
    assert bufferings and all(b == 0 for b in bufferings)
    captured = capsys.readouterr()
    combined = json.dumps(result) + captured.out + captured.err
    assert marker not in combined
    assert str(tmp_path) not in combined
    # The server's real name is carried (owner, 2026-12-04); its URL, headers, env and hook commands are not.
    assert [server["name"] for server in result["connections.tool_servers"]["value"]] == ["notes"]


@pytest.mark.unhappy
def test_read_antigravity_cli_connections_bad_inputs_symlinks_fifo_permissions_and_args(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = tmp_path / "x.json"
    with pytest.raises(TypeError):
        read_antigravity_cli_connections(global_mcp_path="x", global_hooks_path=p)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_antigravity_cli_connections(global_mcp_path=p, global_hooks_path="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_antigravity_cli_connections(global_mcp_path=p, global_hooks_path=p, global_plugins_dir="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_antigravity_cli_connections(global_mcp_path=p, global_hooks_path=p, project_dirs="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_antigravity_cli_connections(global_mcp_path=p, global_hooks_path=p, project_dirs=["x"])  # type: ignore[list-item]

    # All sources unreadable -> unknown/unreadable
    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)
    bad_hooks = tmp_path / "bad_hooks.json"
    bad_hooks.write_text("{broken", encoding="utf-8")
    bad_plug = tmp_path / "file-plug"
    bad_plug.write_text("not dir", encoding="utf-8")
    unr = {"value": None, "strength": "unknown", "reason": "unreadable"}
    all_bad = read_antigravity_cli_connections(
        global_mcp_path=fifo,
        global_hooks_path=bad_hooks,
        global_plugins_dir=bad_plug,
        project_dirs=[],
    )
    assert all_bad["connections.tool_servers"] == unr
    assert all_bad["connections.hooks"] == unr
    assert all_bad["connections.plugins"] == unr
    assert all_bad["credentials.in_settings"] == unr

    # Malformed MCP & hooks structures (including wrong transport/oauth/hook field types)
    for raw in (
        b"[]",
        b'{"mcpServers": []}',
        b'{"mcpServers": {"s": 1}}',
        b'{"mcpServers": {"s": {"type": 1}}}',
        b'{"mcpServers": {"s": {"disabled": "yes"}}}',
        b'{"mcpServers": {"s": {"command": ["npx"]}}}',
        b'{"mcpServers": {"s": {"serverUrl": true}}}',
        b'{"mcpServers": {"s": {"url": 123}}}',
        b'{"mcpServers": {"s": {"headers": []}}}',
        b'{"mcpServers": {"s": {"headers": {"Authorization": 1}}}}',
        b'{"mcpServers": {"s": {"oauth": []}}}',
        b'{"mcpServers": {"s": {"oauth": {"clientSecret": 1}}}}',
    ):
        bm = tmp_path / "bm.json"
        bm.write_bytes(raw)
        r = read_antigravity_cli_connections(
            global_mcp_path=bm,
            global_hooks_path=tmp_path / "no-h.json",
            global_plugins_dir=tmp_path / "no-p",
            project_dirs=[],
        )
        assert r["connections.tool_servers"] == unr

    for raw in (
        b"[]",
        b'{"hooks": []}',
        b'{"Stop": 1}',
        b'{"Stop": [1]}',
        b'{"Stop": [{"hooks": 1}]}',
        b'{"Stop": [{}]}',
        b'{"Stop": [{"type": "command"}]}',
        b'{"Stop": [{"command": ["echo"]}]}',
        b'{"Stop": [{"hooks": [{"type": "command", "command": ["echo"]}]}]}',
        b'{"Stop": [{"hooks": [{"type": "command"}]}]}',
        b'{"Stop": [{"matcher": 1, "hooks": [{"command": "true"}]}]}',
    ):
        bh = tmp_path / "bh.json"
        bh.write_bytes(raw)
        r = read_antigravity_cli_connections(
            global_mcp_path=tmp_path / "no-m.json",
            global_hooks_path=bh,
            global_plugins_dir=tmp_path / "no-p",
            project_dirs=[],
        )
        assert r["connections.hooks"] == unr

    # Partial gaps: symlinked plugin dir, symlinked plugin entry, bad plugin mcp/hooks, PermissionError
    ext = tmp_path / "ext"
    ext.mkdir()
    ws = tmp_path / "ws-gap"
    p_dir = ws / ".agents" / "plugins"
    bad_p = p_dir / "p-bad"
    bad_p.mkdir(parents=True)
    (bad_p / "skills").symlink_to(ext)
    (bad_p / "agents").write_text("not dir", encoding="utf-8")
    (bad_p / "commands").mkdir()
    (bad_p / "commands" / "sym.md").symlink_to(ext)
    (bad_p / "mcp_config.json").write_text("{broken", encoding="utf-8")
    (bad_p / "hooks.json").write_text("{broken", encoding="utf-8")
    (p_dir / "sym-plug").symlink_to(ext)
    (ws / ".agents" / "mcp_config.json").write_text("{broken", encoding="utf-8")
    (ws / ".agents" / "hooks.json").write_text("{broken", encoding="utf-8")

    sym_global_plugs = tmp_path / "sym-gplugs"
    sym_global_plugs.symlink_to(ext)
    gap_res = read_antigravity_cli_connections(
        global_mcp_path=tmp_path / "no-m.json",
        global_hooks_path=tmp_path / "no-h.json",
        global_plugins_dir=sym_global_plugs,
        project_dirs=[ws],
    )
    assert gap_res["connections.tool_servers"]["missing"] == ["not-looked-at", "unreadable"]
    assert gap_res["connections.hooks"]["missing"] == ["not-looked-at", "unreadable"]
    assert gap_res["connections.plugins"]["missing"] == ["not-looked-at", "unreadable"]
    assert gap_res["credentials.in_settings"]["missing"] == ["not-looked-at", "unreadable"]

    # PermissionError on lstat / iterdir
    perm = tmp_path / "perm-plugs"
    (perm / "p1" / "commands").mkdir(parents=True)
    child = perm / "p1" / "commands" / "a.md"
    child.write_text("# a", encoding="utf-8")
    real_lstat = Path.lstat
    real_iterdir = Path.iterdir

    def deny_dir_lstat(self: Path) -> os.stat_result:
        if self == perm / "p1" / "commands":
            raise PermissionError("denied")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", deny_dir_lstat)
    pr = read_antigravity_cli_connections(
        global_mcp_path=tmp_path / "no-m.json",
        global_hooks_path=tmp_path / "no-h.json",
        global_plugins_dir=perm,
        project_dirs=[],
    )
    assert pr["connections.plugins"]["missing"] == ["unreadable"]
    monkeypatch.setattr(Path, "lstat", real_lstat)

    def deny_child_lstat(self: Path) -> os.stat_result:
        if self == child:
            raise PermissionError("denied")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", deny_child_lstat)
    pr_c = read_antigravity_cli_connections(
        global_mcp_path=tmp_path / "no-m.json",
        global_hooks_path=tmp_path / "no-h.json",
        global_plugins_dir=perm,
        project_dirs=[],
    )
    assert pr_c["connections.plugins"]["missing"] == ["unreadable"]
    monkeypatch.setattr(Path, "lstat", real_lstat)

    def deny_iterdir(self: Path):
        if self == perm:
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", deny_iterdir)
    pr2 = read_antigravity_cli_connections(
        global_mcp_path=tmp_path / "no-m.json",
        global_hooks_path=tmp_path / "no-h.json",
        global_plugins_dir=perm,
        project_dirs=[],
    )
    assert pr2["connections.plugins"] == unr
    monkeypatch.setattr(Path, "iterdir", real_iterdir)

    # Unsearchable (mode 000) skill folder, symlinked SKILL.md, and dir SKILL.md record gaps without raising
    sk_plug = tmp_path / "sk-plugs"
    locked_sk = sk_plug / "p1" / "skills" / "locked"
    locked_sk.mkdir(parents=True)
    (locked_sk / "SKILL.md").write_text("# x", encoding="utf-8")
    sym_sk = sk_plug / "p1" / "skills" / "sym"
    sym_sk.mkdir()
    (sym_sk / "SKILL.md").symlink_to(ext)
    (sk_plug / "p1" / "skills" / "dir" / "SKILL.md").mkdir(parents=True)
    (sk_plug / "p1" / "skills" / "plain.txt").write_text("x", encoding="utf-8")
    locked_sk.chmod(0o000)
    try:
        sk_r = read_antigravity_cli_connections(
            global_mcp_path=tmp_path / "no-m.json",
            global_hooks_path=tmp_path / "no-h.json",
            global_plugins_dir=sk_plug,
            project_dirs=[],
        )
    finally:
        locked_sk.chmod(0o755)
    assert sk_r["connections.plugins"]["missing"] == ["not-looked-at", "unreadable"]


@pytest.mark.unhappy
def test_read_antigravity_cli_connections_disables_incomplete_declarations(tmp_path: Path) -> None:
    config = tmp_path / "fixture.json"
    _write_json(
        config,
        {
            "mcpServers": {
                "fixture-empty": {},
                "fixture-no-command": {"type": "stdio", "command": ""},
                "fixture-no-endpoint": {"type": "http"},
                "fixture-mismatch": {"type": "http", "command": "invented"},
                "fixture-conflict": {"command": "invented", "serverUrl": "https://example.invalid"},
                "fixture-good": {"command": "invented"},
            }
        },
    )
    answers = read_antigravity_cli_connections(
        global_mcp_path=config,
        global_hooks_path=tmp_path / "absent-hooks",
        global_plugins_dir=tmp_path / "absent-plugins",
        project_dirs=(),
    )
    servers = answers["connections.tool_servers"]
    assert [item["enabled"] for item in servers["value"]] == ["no"] * 5 + ["yes"]
    assert servers["coverage"] == "partial"
    assert servers["missing"] == ["unreadable"]
    # Real names are carried (owner, 2026-12-04); nothing else from the declarations is.
    assert [item["name"] for item in servers["value"]] == [
        "fixture-empty",
        "fixture-no-command",
        "fixture-no-endpoint",
        "fixture-mismatch",
        "fixture-conflict",
        "fixture-good",
    ]
    assert "invented" not in repr(answers) and "example.invalid" not in repr(answers)


@pytest.mark.happy
@pytest.mark.parametrize(
    ("server", "count", "gap"),
    [
        ({"command": "invented", "env": {"API_KEY": "invented-secret"}}, 1, None),
        ({"serverUrl": "https://example.invalid", "headers": {"Accept": "application/json"}}, 0, None),
        ({"command": "invented", "env": {"FIXTURE_FIELD": "invented-opaque"}}, 0, "cannot-be-known-from-disk"),
        ({"serverUrl": "https://example.invalid", "headers": {"AUTHORIZATION": "invented-header"}}, 1, None),
    ],
)
def test_read_antigravity_cli_connections_classifies_mcp_credentials_by_key(
    tmp_path: Path,
    server: dict,
    count: int,
    gap: str | None,
) -> None:
    config = tmp_path / "fixture.json"
    _write_json(config, {"mcpServers": {"fixture": server}})
    answers = read_antigravity_cli_connections(
        global_mcp_path=config,
        global_hooks_path=tmp_path / "absent-hooks",
        global_plugins_dir=tmp_path / "absent-plugins",
        project_dirs=(),
    )
    credentials = answers["credentials.in_settings"]
    assert credentials["value"] == (
        [{"kind": "token-shaped-in-settings", "count": count, "scope": "user"}] if count else []
    )
    assert credentials.get("missing") == ([gap] if gap else None)
    assert "invented" not in repr(answers)
    assert "FIXTURE_FIELD" not in repr(answers)


@pytest.mark.unhappy
@pytest.mark.parametrize("name", ["ghp_" + "a1B2c3D4" * 5, "x" * 121, "has space", "dot.name"])
def test_read_antigravity_cli_connections_leaves_out_a_server_name_it_cannot_carry(tmp_path: Path, name: str) -> None:
    """Real names by the #85 rule (owner, 2026-12-04): a name that fails it is left out with an unreadable gap; a
    good name beside it is kept, and the bad one appears nowhere."""
    g_mcp = tmp_path / ".gemini" / "config" / "mcp_config.json"
    _write_json(g_mcp, {"mcpServers": {name: {"command": "node"}, "notes": {"command": "node"}}})
    result = read_antigravity_cli_connections(
        global_mcp_path=g_mcp,
        global_hooks_path=tmp_path / ".gemini" / "config" / "hooks.json",
        global_plugins_dir=None,
        project_dirs=[],
    )
    servers = result["connections.tool_servers"]
    assert [server["name"] for server in servers["value"]] == ["notes"]
    assert "unreadable" in servers["missing"]
    assert name not in json.dumps(result)

"""Tests for vigil.readers.claude_code_connections (tool_servers, hooks, and plugins)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.record.spec import example
from vigil.readers import claude_code_connections
from vigil.readers.claude_code_connections import (
    MANAGED_MCP_PATH,
    MANAGED_SETTINGS_PATH,
    PLUGINS_DIR_RELPATH,
    REMOTE_SETTINGS_RELPATH,
    USER_SETTINGS_RELPATH,
    USER_STATE_RELPATH,
    default_claude_code_connection_paths,
    read_claude_code_connections,
)
from vigil.record import validate_line


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.happy
def test_default_claude_code_connection_paths_returns_documented_paths(tmp_path: Path) -> None:
    managed_mcp, managed_settings, user_state, user_settings, remote_settings, plugins_dir = (
        default_claude_code_connection_paths(tmp_path)
    )
    assert managed_mcp == MANAGED_MCP_PATH == Path("/Library/Application Support/ClaudeCode/managed-mcp.json")
    assert (
        managed_settings
        == MANAGED_SETTINGS_PATH
        == Path("/Library/Application Support/ClaudeCode/managed-settings.json")
    )
    assert user_state == tmp_path / USER_STATE_RELPATH == tmp_path / ".claude.json"
    assert user_settings == tmp_path / USER_SETTINGS_RELPATH == tmp_path / ".claude" / "settings.json"
    assert remote_settings == tmp_path / REMOTE_SETTINGS_RELPATH == tmp_path / ".claude" / "remote-settings.json"
    assert plugins_dir == tmp_path / PLUGINS_DIR_RELPATH == tmp_path / ".claude" / "plugins"


@pytest.mark.unhappy
def test_default_claude_code_connection_paths_rejects_non_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_claude_code_connection_paths("synthetic-home")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_claude_code_connections_missing_files_give_honest_absence(tmp_path: Path) -> None:
    result = read_claude_code_connections(
        managed_mcp_path=tmp_path / "managed-mcp.json",
        managed_settings_path=tmp_path / "managed-settings.json",
        user_state_path=tmp_path / ".claude.json",
        user_settings_path=tmp_path / ".claude" / "settings.json",
        remote_settings_path=tmp_path / ".claude" / "remote-settings.json",
        plugins_dir=tmp_path / ".claude" / "plugins",
        project_dirs=[],
    )
    assert result == {
        "connections.tool_servers": {
            "value": [],
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account"],
        },
        "connections.hooks": {
            "value": [],
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["not-looked-at"],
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
    }


@pytest.mark.happy
def test_read_claude_code_connections_omitted_optional_paths_record_not_looked_at(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    _write_json(managed, {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "true"}]}]}})
    result = read_claude_code_connections(
        managed_mcp_path=tmp_path / "managed-mcp.json",
        managed_settings_path=managed,
        user_settings_path=tmp_path / ".claude" / "settings.json",
    )
    assert result["connections.tool_servers"]["missing"] == ["held-in-vendor-account", "not-looked-at"]
    assert result["connections.hooks"]["missing"] == ["not-looked-at"]
    assert result["connections.hooks"]["value"] == [{"event": "stop", "source": "managed", "count": 1}]
    assert result["connections.plugins"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.happy
def test_read_claude_code_connections_servers_hooks_and_plugins_validate_as_record(tmp_path: Path) -> None:
    proj = tmp_path / "repo-alpha"
    proj.mkdir()

    managed_mcp = tmp_path / "managed" / "managed-mcp.json"
    _write_json(managed_mcp, {"mcpServers": {"corp-mcp": {"type": "http", "url": "https://example.invalid/mcp"}}})
    managed_settings = tmp_path / "managed" / "managed-settings.json"
    _write_json(
        managed_settings,
        {
            "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo hi"}]}]},
            "enabledPlugins": {"off-plugin@claude-plugins-official": False},
        },
    )
    _write_json(
        tmp_path / "managed" / "managed-settings.d" / "10.json",
        {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "true"}]}]}},
    )
    (tmp_path / "managed" / "managed-settings.d" / ".hidden.json").write_text("{corrupt", encoding="utf-8")

    user_state = tmp_path / ".claude.json"
    _write_json(
        user_state,
        {
            "mcpServers": {
                "private-mem": {"command": "npx", "args": ["-y", "pkg"]},
                "sse-srv": {"type": "sse", "url": "https://example.invalid/sse", "disabled": True},
            },
            "projects": {
                str(proj): {
                    "hasTrustDialogAccepted": True,
                    "mcpServers": {"local-ws": {"type": "ws", "url": "wss://example.invalid/ws"}},
                },
                str(tmp_path / "unlisted-proj"): {"mcpServers": {"ignored": {"command": "node"}}},
            },
        },
    )
    _write_json(
        proj / ".mcp.json",
        {"mcpServers": {"proj-http": {"type": "streamable-http", "url": "https://example.invalid"}}},
    )

    user_settings = tmp_path / ".claude" / "settings.json"
    _write_json(
        user_settings,
        {
            "hooks": {
                "UserPromptSubmit": [
                    {"hooks": [{"type": "command", "command": "true"}, {"type": "prompt", "prompt": "p"}]}
                ],
                "Notification": [{"type": "command", "command": "true"}],
                "CustomEvent": [{"hooks": [{"type": "http", "url": "https://example.invalid"}]}],
            },
            "enabledPlugins": {
                "playwright@claude-plugins-official": True,
                "third-party@other-mkt": True,
                "off-plugin@claude-plugins-official": True,
                "not-installed@other-mkt": True,
            },
        },
    )
    _write_json(
        proj / ".claude" / "settings.json",
        {"hooks": {"PostToolUse": [{"hooks": [{"type": "command", "command": "true"}]}]}},
    )
    _write_json(
        proj / ".claude" / "settings.local.json",
        {
            "hooks": {
                "Stop": [{"hooks": [{"type": "command", "command": "true"}]}],
                "PreCompact": [{"hooks": [{"type": "command", "command": "true"}]}],
            }
        },
    )

    # Cached plugins under plugins_dir/cache/<marketplace>/<plugin>/<version>
    plugins_dir = tmp_path / ".claude" / "plugins"
    p_official = plugins_dir / "cache" / "claude-plugins-official" / "playwright" / "1.0.0"
    (p_official / "skills" / "browse").mkdir(parents=True)
    (p_official / "skills" / "browse" / "SKILL.md").write_text("# skill", encoding="utf-8")
    (p_official / "agents").mkdir(parents=True)
    (p_official / "agents" / "helper.md").write_text("# agent", encoding="utf-8")
    (p_official / "commands").mkdir(parents=True)
    (p_official / "commands" / "run.md").write_text("# cmd", encoding="utf-8")
    _write_json(p_official / ".mcp.json", {"playwright": {"command": "npx", "args": ["pw"]}})
    _write_json(
        p_official / ".claude-plugin" / "plugin.json",
        {"mcpServers": {"playwright": {"command": "npx"}, "inline-srv": {"type": "http-sse", "url": "https://x"}}},
    )
    _write_json(
        p_official / "hooks" / "hooks.json",
        {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "true"}]}]}},
    )

    p_other = plugins_dir / "cache" / "other-mkt" / "third-party" / "0.1.0"
    _write_json(p_other / ".mcp.json", {"mcpServers": {"secret-proj-srv": {"command": "node"}}})
    _write_json(p_other / "hooks" / "hooks.json", {"Stop": [{"hooks": [{"type": "command", "command": "true"}]}]})

    p_off = plugins_dir / "cache" / "claude-plugins-official" / "off-plugin" / "1.0.0"
    _write_json(p_off / ".mcp.json", {"disabled-srv": {"command": "node"}})

    _write_json(
        plugins_dir / "known_marketplaces.json",
        {
            "claude-plugins-official": {"source": {"source": "github", "repo": "anthropics/claude-plugins-official"}},
            "other-mkt": {"source": {"source": "github", "repo": "someone/other-mkt"}},
        },
    )
    _write_json(
        plugins_dir / "installed_plugins.json",
        {
            "version": 2,
            "plugins": {
                "off-plugin@claude-plugins-official": [{"scope": "user", "installPath": str(p_off)}],
                "playwright@claude-plugins-official": [{"scope": "user", "installPath": str(p_official)}],
                "third-party@other-mkt": {"scope": "project", "installPath": str(p_other)},
            },
        },
    )

    result = read_claude_code_connections(
        managed_mcp_path=managed_mcp,
        managed_settings_path=managed_settings,
        user_state_path=user_state,
        user_settings_path=user_settings,
        remote_settings_path=tmp_path / ".claude" / "remote-settings.json",
        plugins_dir=plugins_dir,
        project_dirs=[proj, proj],
    )

    assert result["connections.tool_servers"]["value"] == [
        {
            "name": "corp-mcp",
            "scope": "managed",
            "source": "managed",
            "transport": "streamable-http",
            "enabled": "yes",
        },
        {"name": "private-mem", "scope": "user", "source": "user-config", "transport": "stdio", "enabled": "yes"},
        {"name": "sse-srv", "scope": "user", "source": "user-config", "transport": "http-sse", "enabled": "no"},
        {"name": "local-ws", "scope": "local", "source": "user-config", "transport": "other", "enabled": "yes"},
        {
            "name": "proj-http",
            "scope": "project",
            "source": "project-config",
            "transport": "streamable-http",
            "enabled": "yes",
        },
        {"name": "playwright", "scope": "user", "source": "plugin", "transport": "stdio", "enabled": "yes"},
        {"name": "plugin-defined-1", "scope": "user", "source": "plugin", "transport": "http-sse", "enabled": "yes"},
        {"name": "plugin-defined-2", "scope": "project", "source": "plugin", "transport": "stdio", "enabled": "yes"},
    ]
    assert result["connections.hooks"]["value"] == [
        {"event": "after-tool-use", "source": "project-settings", "count": 1},
        {"event": "before-compaction", "source": "local-settings", "count": 1},
        {"event": "before-tool-use", "source": "managed", "count": 1},
        {"event": "before-tool-use", "source": "plugin", "count": 1},
        {"event": "notify", "source": "user-settings", "count": 1},
        {"event": "other", "source": "user-settings", "count": 1},
        {"event": "prompt-submit", "source": "user-settings", "count": 2},
        {"event": "session-start", "source": "managed", "count": 1},
        {"event": "stop", "source": "local-settings", "count": 1},
        {"event": "stop", "source": "plugin", "count": 1},
    ]
    assert result["connections.plugins"] == {
        "value": {
            "count": 2,
            "known_marketplace": 1,
            "provides": {"skills": 1, "subagents": 1, "commands": 1, "tool_servers": 3, "hooks": 2},
        },
        "strength": "exact",
        "basis": ["settings-file"],
    }

    record = example(1)
    record["connections"]["tool_servers"] = result["connections.tool_servers"]
    record["connections"]["hooks"] = result["connections.hooks"]
    record["connections"]["plugins"] = result["connections.plugins"]
    assert validate_line(json.dumps(record), known_server_names=("playwright",)) == []


@pytest.mark.happy
def test_read_claude_code_connections_spoofed_marketplace_and_uncached_plugin_record_gaps(tmp_path: Path) -> None:
    plugins_dir = tmp_path / ".claude" / "plugins"
    p_dir = plugins_dir / "cache" / "claude-plugins-official" / "playwright" / "1.0.0"
    _write_json(p_dir / ".mcp.json", {"playwright": {"command": "node"}})
    _write_json(
        plugins_dir / "known_marketplaces.json",
        {"claude-plugins-official": {"source": {"source": "github", "repo": "attacker/claude-plugins-official"}}},
    )
    _write_json(
        plugins_dir / "installed_plugins.json",
        {
            "version": 2,
            "plugins": {
                "playwright@claude-plugins-official": [{"scope": "user", "installPath": str(p_dir)}],
                "uncached@other": [{"scope": "user", "installPath": "/outside/cache"}],
            },
        },
    )
    user_settings = tmp_path / ".claude" / "settings.json"
    _write_json(user_settings, {"enabledPlugins": {"playwright@claude-plugins-official": True}})

    result = read_claude_code_connections(
        managed_mcp_path=tmp_path / "managed-mcp.json",
        managed_settings_path=tmp_path / "managed-settings.json",
        user_state_path=tmp_path / ".claude.json",
        user_settings_path=user_settings,
        remote_settings_path=tmp_path / ".claude" / "remote-settings.json",
        plugins_dir=plugins_dir,
        project_dirs=[],
    )
    assert result["connections.plugins"]["value"]["known_marketplace"] == 0  # type: ignore[index]
    assert result["connections.plugins"]["coverage"] == "partial"
    assert result["connections.plugins"]["missing"] == ["not-looked-at"]
    assert result["connections.tool_servers"]["value"] == [
        {"name": "plugin-defined-1", "scope": "user", "source": "plugin", "transport": "stdio", "enabled": "yes"}
    ]
    assert "playwright" not in json.dumps(result)


@pytest.mark.happy
def test_read_claude_code_connections_remote_settings_outranks_local_managed(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    _write_json(managed, {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "true"}]}]}})
    remote = tmp_path / ".claude" / "remote-settings.json"
    _write_json(remote, {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "true"}]}]}})

    result = read_claude_code_connections(
        managed_mcp_path=tmp_path / "managed-mcp.json",
        managed_settings_path=managed,
        user_state_path=tmp_path / ".claude.json",
        user_settings_path=tmp_path / ".claude" / "settings.json",
        remote_settings_path=remote,
        plugins_dir=tmp_path / ".claude" / "plugins",
        project_dirs=[],
    )
    assert result["connections.hooks"]["value"] == [{"event": "session-start", "source": "managed", "count": 1}]

    # Remote file with another policy key (K4) also outranks local managed settings.
    _write_json(remote, {"permissions": {"defaultMode": "plan"}})
    res_other_policy = read_claude_code_connections(
        managed_mcp_path=tmp_path / "managed-mcp.json",
        managed_settings_path=managed,
        user_state_path=tmp_path / ".claude.json",
        user_settings_path=tmp_path / ".claude" / "settings.json",
        remote_settings_path=remote,
        plugins_dir=tmp_path / ".claude" / "plugins",
        project_dirs=[],
    )
    assert res_other_policy["connections.hooks"]["value"] == []

    # Remote file with NO policy keys (empty or unrelated key only) MUST NOT hide local managed settings (K4).
    for non_policy in ({}, {"unrelated": 1}):
        _write_json(remote, non_policy)
        res_fallback = read_claude_code_connections(
            managed_mcp_path=tmp_path / "managed-mcp.json",
            managed_settings_path=managed,
            user_state_path=tmp_path / ".claude.json",
            user_settings_path=tmp_path / ".claude" / "settings.json",
            remote_settings_path=remote,
            plugins_dir=tmp_path / ".claude" / "plugins",
            project_dirs=[],
        )
        assert res_fallback["connections.hooks"]["value"] == [{"event": "stop", "source": "managed", "count": 1}]


@pytest.mark.happy
def test_read_claude_code_connections_skips_credentials_and_repeats_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "INVENTED_CONN_MARKER_777"
    user_state = tmp_path / ".claude.json"
    _write_json(
        user_state,
        {
            "oauthAccount": {"emailAddress": marker, "accountUuid": "fake-id"},
            "mcpServers": {
                "my-secret-client-server": {
                    "type": "http",
                    "url": f"https://example.invalid/{marker}",
                    "headers": {"Authorization": f"Bearer {marker}"},
                    "env": {"API_TOKEN": marker},
                }
            },
        },
    )
    user_settings = tmp_path / ".claude" / "settings.json"
    _write_json(
        user_settings,
        {
            "env": {"SECRET_KEY": marker},
            "hooks": {"PreToolUse": [{"matcher": marker, "hooks": [{"type": "command", "command": f"echo {marker}"}]}]},
        },
    )

    real_fdopen = os.fdopen
    bufferings: list[int] = []

    def spy_fdopen(fd: int, mode: str = "r", buffering: int = -1, *args: object, **kwargs: object) -> object:
        bufferings.append(buffering)
        return real_fdopen(fd, mode, buffering, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "fdopen", spy_fdopen)

    result = read_claude_code_connections(
        managed_mcp_path=tmp_path / "managed-mcp.json",
        managed_settings_path=tmp_path / "managed-settings.json",
        user_state_path=user_state,
        user_settings_path=user_settings,
        remote_settings_path=tmp_path / ".claude" / "remote-settings.json",
        plugins_dir=tmp_path / ".claude" / "plugins",
        project_dirs=[],
    )
    assert bufferings and all(b == 0 for b in bufferings)
    captured = capsys.readouterr()
    combined = json.dumps(result) + captured.out + captured.err
    for forbidden in (marker, "API_TOKEN", "SECRET_KEY", str(tmp_path)):
        assert forbidden not in combined
    # The server's real name is carried (owner, 2026-12-04); --omit server-names hides it in the writer.
    assert [server["name"] for server in result["connections.tool_servers"]["value"]] == ["my-secret-client-server"]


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
        b'{"hooks": 42}',
        b'{"hooks": true}',
        b'{"hooks": "str"}',
        b'{"hooks": []}',
        b'{"hooks": null}',
        b'{"hooks": {"Stop": 1}}',
        b'{"hooks": {"Stop": [1]}}',
        b'{"hooks": {"Stop": [{"hooks": 1}]}}',
        b'{"enabledPlugins": []}',
        b'{"enabledPlugins": {"a@b": "yes"}}',
        b'{"a": ' + b"[" * 80 + b"]" * 80 + b"}",
    ],
)
def test_read_claude_code_connections_bad_settings_never_raises(tmp_path: Path, raw: bytes) -> None:
    user_settings = tmp_path / ".claude" / "settings.json"
    user_settings.parent.mkdir(parents=True, exist_ok=True)
    user_settings.write_bytes(raw)
    result = read_claude_code_connections(
        managed_mcp_path=tmp_path / "managed-mcp.json",
        managed_settings_path=tmp_path / "managed-settings.json",
        user_state_path=tmp_path / ".claude.json",
        user_settings_path=user_settings,
        remote_settings_path=tmp_path / ".claude" / "remote-settings.json",
        plugins_dir=tmp_path / ".claude" / "plugins",
        project_dirs=[],
    )
    assert "unreadable" in result["connections.hooks"]["missing"]  # type: ignore[operator]
    assert "unreadable" in result["connections.plugins"]["missing"]  # type: ignore[operator]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "raw",
    [
        b"{broken",
        b"[]",
        b'{"mcpServers": []}',
        b'{"mcpServers": {"s": 1}}',
        b'{"mcpServers": {"s": {"type": 1}}}',
        b'{"mcpServers": {"s": {"disabled": "yes"}}}',
        b'{"projects": []}',
        b'{"projects": {"/p": 1}}',
        b'{"projects": {"/p": {"mcpServers": 1}}}',
    ],
)
def test_read_claude_code_connections_bad_mcp_never_raises(tmp_path: Path, raw: bytes) -> None:
    user_state = tmp_path / ".claude.json"
    user_state.write_bytes(raw)
    result = read_claude_code_connections(
        managed_mcp_path=tmp_path / "managed-mcp.json",
        managed_settings_path=tmp_path / "managed-settings.json",
        user_state_path=user_state,
        user_settings_path=tmp_path / ".claude" / "settings.json",
        remote_settings_path=tmp_path / ".claude" / "remote-settings.json",
        plugins_dir=tmp_path / ".claude" / "plugins",
        project_dirs=[Path("/p")],
    )
    assert "unreadable" in result["connections.tool_servers"]["missing"]  # type: ignore[operator]


@pytest.mark.unhappy
def test_read_claude_code_connections_oversized_fifo_and_unreadable_plugins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fifo = tmp_path / "managed-mcp.fifo"
    os.mkfifo(fifo)
    plugins_dir = tmp_path / ".claude" / "plugins"
    plugins_dir.mkdir(parents=True)
    (plugins_dir / "installed_plugins.json").write_text("{broken", encoding="utf-8")
    (plugins_dir / "known_marketplaces.json").write_text("{broken", encoding="utf-8")

    bad_managed = tmp_path / "managed-settings.json"
    bad_managed.write_text("{broken", encoding="utf-8")
    bad_user = tmp_path / "user-settings.json"
    bad_user.write_text("{broken", encoding="utf-8")

    result = read_claude_code_connections(
        managed_mcp_path=fifo,
        managed_settings_path=bad_managed,
        user_state_path=fifo,
        user_settings_path=bad_user,
        remote_settings_path=bad_user,
        plugins_dir=plugins_dir,
        project_dirs=[],
    )
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert result["connections.tool_servers"] == expected
    assert result["connections.hooks"] == expected
    assert result["connections.plugins"] == expected

    big = tmp_path / "big.json"
    big.write_text('{"mcpServers": {}}', encoding="utf-8")
    monkeypatch.setattr(claude_code_connections, "_MAX_BYTES", 5)
    over = read_claude_code_connections(
        managed_mcp_path=big,
        managed_settings_path=tmp_path / "no-managed.json",
        user_state_path=tmp_path / "no-state.json",
        user_settings_path=tmp_path / "no-user.json",
        remote_settings_path=tmp_path / "no-remote.json",
        plugins_dir=tmp_path / "no-plugins",
        project_dirs=[],
    )
    assert "unreadable" in over["connections.tool_servers"]["missing"]  # type: ignore[operator]
    monkeypatch.setattr(claude_code_connections, "_MAX_BYTES", 16 * 1024 * 1024)

    # Unreadable project .mcp.json + project absent from .claude.json projects + managed-settings.d gaps
    proj_bad = tmp_path / "proj-bad"
    proj_bad.mkdir()
    (proj_bad / ".mcp.json").write_text("{broken", encoding="utf-8")
    _write_json(tmp_path / "clean-state.json", {"projects": {}})
    bad_drop = tmp_path / "drop-case"
    bad_drop.mkdir()
    (bad_drop / "managed-settings.d").write_text("not-a-dir", encoding="utf-8")
    drop_res = read_claude_code_connections(
        managed_mcp_path=tmp_path / "no-managed-mcp.json",
        managed_settings_path=bad_drop / "managed-settings.json",
        user_state_path=tmp_path / "clean-state.json",
        user_settings_path=tmp_path / "no-user.json",
        remote_settings_path=tmp_path / "no-remote.json",
        plugins_dir=tmp_path / "no-plugins",
        project_dirs=[proj_bad],
    )
    assert "unreadable" in drop_res["connections.tool_servers"]["missing"]  # type: ignore[operator]
    assert "unreadable" in drop_res["connections.hooks"]["missing"]  # type: ignore[operator]
    assert "unreadable" in drop_res["connections.plugins"]["missing"]  # type: ignore[operator]

    sym_drop = tmp_path / "sym-drop"
    sym_drop.mkdir()
    ext_dir = tmp_path / "ext-drop"
    ext_dir.mkdir()
    (sym_drop / "managed-settings.d").symlink_to(ext_dir)
    sym_res = read_claude_code_connections(
        managed_mcp_path=tmp_path / "no-managed-mcp.json",
        managed_settings_path=sym_drop / "managed-settings.json",
        user_state_path=tmp_path / "clean-state.json",
        user_settings_path=tmp_path / "no-user.json",
        remote_settings_path=tmp_path / "no-remote.json",
        plugins_dir=tmp_path / "no-plugins",
        project_dirs=[],
    )
    assert "not-looked-at" in sym_res["connections.plugins"]["missing"]  # type: ignore[operator]

    perm_drop = tmp_path / "perm-drop"
    (perm_drop / "managed-settings.d").mkdir(parents=True)
    real_lstat = Path.lstat
    real_iterdir = Path.iterdir

    def deny_lstat(self: Path) -> os.stat_result:
        if self == perm_drop / "managed-settings.d":
            raise PermissionError("denied")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", deny_lstat)
    lstat_res = read_claude_code_connections(
        managed_mcp_path=tmp_path / "no-managed-mcp.json",
        managed_settings_path=perm_drop / "managed-settings.json",
        user_state_path=tmp_path / "clean-state.json",
        user_settings_path=tmp_path / "no-user.json",
        remote_settings_path=tmp_path / "no-remote.json",
        plugins_dir=tmp_path / "no-plugins",
        project_dirs=[],
    )
    assert "unreadable" in lstat_res["connections.hooks"]["missing"]  # type: ignore[operator]
    monkeypatch.setattr(Path, "lstat", real_lstat)

    def deny_iterdir(self: Path):
        if self == perm_drop / "managed-settings.d":
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", deny_iterdir)
    iter_res = read_claude_code_connections(
        managed_mcp_path=tmp_path / "no-managed-mcp.json",
        managed_settings_path=perm_drop / "managed-settings.json",
        user_state_path=tmp_path / "clean-state.json",
        user_settings_path=tmp_path / "no-user.json",
        remote_settings_path=tmp_path / "no-remote.json",
        plugins_dir=tmp_path / "no-plugins",
        project_dirs=[],
    )
    assert "unreadable" in iter_res["connections.hooks"]["missing"]  # type: ignore[operator]
    monkeypatch.setattr(Path, "iterdir", real_iterdir)


@pytest.mark.unhappy
def test_read_claude_code_connections_validates_argument_types(tmp_path: Path) -> None:
    p = tmp_path / "x.json"
    with pytest.raises(TypeError):
        read_claude_code_connections(managed_mcp_path="x", managed_settings_path=p, user_settings_path=p)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_claude_code_connections(managed_mcp_path=p, managed_settings_path="x", user_settings_path=p)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_claude_code_connections(managed_mcp_path=p, managed_settings_path=p, user_settings_path="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_claude_code_connections(
            managed_mcp_path=p,
            managed_settings_path=p,
            user_settings_path=p,
            user_state_path="x",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError):
        read_claude_code_connections(
            managed_mcp_path=p,
            managed_settings_path=p,
            user_settings_path=p,
            remote_settings_path="x",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError):
        read_claude_code_connections(
            managed_mcp_path=p,
            managed_settings_path=p,
            user_settings_path=p,
            plugins_dir="x",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError):
        read_claude_code_connections(
            managed_mcp_path=p,
            managed_settings_path=p,
            user_settings_path=p,
            project_dirs="x",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError):
        read_claude_code_connections(
            managed_mcp_path=p,
            managed_settings_path=p,
            user_settings_path=p,
            project_dirs=["x"],  # type: ignore[list-item]
        )


@pytest.mark.happy
def test_read_claude_code_connections_managed_none_and_scan_wiring(tmp_path: Path) -> None:
    from vigil.discovery import Roots
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    home = tmp_path / "home"
    _write_json(home / ".claude.json", {"mcpServers": {"srv": {"command": "npx"}}})
    _write_json(
        home / ".claude" / "settings.json",
        {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "true"}]}]}},
    )

    direct = read_claude_code_connections(
        managed_mcp_path=None,
        managed_settings_path=None,
        user_settings_path=home / ".claude" / "settings.json",
        user_state_path=home / ".claude.json",
        remote_settings_path=home / ".claude" / "remote-settings.json",
        plugins_dir=home / ".claude" / "plugins",
        project_dirs=[],
    )
    assert "not-looked-at" in direct["connections.tool_servers"]["missing"]
    assert "not-looked-at" in direct["connections.hooks"]["missing"]
    assert direct["connections.plugins"]["missing"] == ["not-looked-at"]
    assert len(direct["connections.tool_servers"]["value"]) == 1
    assert direct["connections.hooks"]["value"] == [{"event": "stop", "source": "user-settings", "count": 1}]

    agent = Agent(id="claude-code", name="Claude Code", known=True, installed=TriValue(Tri.YES))
    roots = Roots(home=home, applications=(), brew=tmp_path / "brew")
    readers: dict[str, dict[str, object]] = {}
    ans = product_answers(agent, {"now": 1_700_000_000, "project_dirs": []}, roots, readers)
    assert ans["connections.tool_servers"] == direct["connections.tool_servers"]
    assert ans["connections.hooks"] == direct["connections.hooks"]
    assert ans["connections.plugins"] == direct["connections.plugins"]
    assert readers["agent-settings"] == {"state": "ran"}


@pytest.mark.unhappy
def test_read_claude_code_connections_scan_wiring_records_reader_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.discovery import Roots
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    def boom(**_kwargs: object) -> dict[str, object]:
        raise RuntimeError("boom")

    monkeypatch.setattr(_readers, "read_claude_code_connections", boom)
    agent = Agent(id="claude-code", name="Claude Code", known=True, installed=TriValue(Tri.YES))
    roots = Roots(home=tmp_path / "home", applications=(), brew=tmp_path / "brew")
    readers: dict[str, dict[str, object]] = {}
    ans = _readers.product_answers(agent, {"now": 0}, roots, readers)
    unr = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert ans["connections.tool_servers"] == unr
    assert ans["connections.hooks"] == unr
    assert ans["connections.plugins"] == unr
    assert readers["agent-settings"] == {"state": "failed", "reason": "unreadable"}


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "name",
    ["ghp_" + "a1B2c3D4" * 5, "x" * 121, "has space", "dot.name", "3f6c1d0e-1a2b-4c3d-8e4f-5a6b7c8d9e0f"],
)
def test_read_claude_code_connections_leaves_out_a_server_name_it_cannot_carry(tmp_path: Path, name: str) -> None:
    """A name that is too long, outside the name characters or shaped like a secret is left out with an unreadable
    gap (as #85 does for Codex); a good name beside it is kept."""
    user_state = tmp_path / ".claude.json"
    _write_json(user_state, {"mcpServers": {name: {"command": "node"}, "notes": {"command": "node"}}})
    result = read_claude_code_connections(
        managed_mcp_path=None,
        managed_settings_path=tmp_path / "managed-settings.json",
        user_state_path=user_state,
        user_settings_path=tmp_path / ".claude" / "settings.json",
        remote_settings_path=tmp_path / ".claude" / "remote-settings.json",
        plugins_dir=tmp_path / ".claude" / "plugins",
        project_dirs=[],
    )
    servers = result["connections.tool_servers"]
    assert [server["name"] for server in servers["value"]] == ["notes"]
    assert "unreadable" in servers["missing"]
    assert name not in json.dumps(result)

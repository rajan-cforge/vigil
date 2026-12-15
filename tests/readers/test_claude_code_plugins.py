"""Tests for vigil.readers.claude_code_plugins (zero-buffer plugins, MCP & hook helpers)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest

from vigil.readers._json_stream import BadJson, JsonStream
from vigil.readers.claude_code_plugins import (
    PluginIndex,
    PluginSummary,
    load_claude_code_plugin_index,
    parse_mcp_stream,
    read_claude_code_plugins,
    scan_hooks_map,
    scan_mcp_map,
)


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.happy
def test_scan_mcp_map_and_parse_mcp_stream_classify_transports_without_buffering() -> None:
    marker = "INVENTED_MCP_MARKER_123"
    payload = json.dumps(
        {
            "mcpServers": {
                "a": {"command": f"echo {marker}", "args": [marker], "env": {"K": marker}},
                "b": {"type": "http", "url": f"https://example.invalid/{marker}", "headers": {"Auth": marker}},
                "c": {"type": "streamable-http", "disabled": True},
                "d": {"type": "sse"},
                "e": {"type": "http-sse"},
                "f": {"type": "ws", "command": "ignored-cmd"},
                "g": {"extra": 1},
            },
            "ignored": {"x": marker},
        }
    ).encode()
    parsed = parse_mcp_stream(JsonStream(io.BytesIO(payload)), allow_flat=False, declared=("a", "b"))
    assert parsed == [
        ("a", "stdio", True),
        ("b", "streamable-http", True),
        (None, "streamable-http", False),
        (None, "http-sse", True),
        (None, "http-sse", True),
        (None, "other", True),
        (None, "other", True),
    ]

    flat_payload = json.dumps({"pw": {"command": "npx"}, "other": {"type": "http"}, "meta": "ignored"}).encode()
    assert parse_mcp_stream(JsonStream(io.BytesIO(flat_payload)), allow_flat=True, declared=("pw",)) == [
        ("pw", "stdio", True),
        (None, "streamable-http", True),
    ]

    direct_map = json.dumps({"srv": {"type": "stdio", "disabled": False}}).encode()
    assert scan_mcp_map(JsonStream(io.BytesIO(direct_map)), 1, ("srv",)) == [("srv", "stdio", True)]


@pytest.mark.unhappy
def test_scan_mcp_map_and_parse_mcp_stream_reject_bad_types() -> None:
    for raw in (
        b"[]",
        b'{"mcpServers": []}',
        b'{"mcpServers": {"s": 1}}',
        b'{"mcpServers": {"s": {"type": 1}}}',
        b'{"mcpServers": {"s": {"disabled": "yes"}}}',
    ):
        with pytest.raises(BadJson):
            parse_mcp_stream(JsonStream(io.BytesIO(raw)), allow_flat=False, declared=())
    with pytest.raises(BadJson):
        scan_mcp_map(JsonStream(io.BytesIO(b"123")), 1, ())


@pytest.mark.happy
def test_scan_hooks_map_maps_all_events_and_counts_handlers() -> None:
    payload = json.dumps(
        {
            "SessionStart": [{"hooks": [{"type": "command", "command": "true"}]}],
            "UserPromptSubmit": [{"hooks": [{"type": "command"}, {"type": "prompt"}]}],
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command"}]},
                {"matcher": "Edit", "hooks": [{"type": "command"}]},
            ],
            "PostToolUse": [{"hooks": [{"type": "command"}]}],
            "Stop": [],
            "PreCompact": [{"hooks": [{"type": "command"}]}],
            "Notification": [{"type": "command"}],
            "FutureEventA": [{"hooks": [{"type": "http"}]}],
            "FutureEventB": [{"hooks": [{"type": "http"}]}],
        }
    ).encode()
    counts = scan_hooks_map(JsonStream(io.BytesIO(payload)), 1)
    assert dict(counts) == {
        "session-start": 1,
        "prompt-submit": 2,
        "before-tool-use": 2,
        "after-tool-use": 1,
        "before-compaction": 1,
        "notify": 1,
        "other": 2,
    }


@pytest.mark.unhappy
def test_scan_hooks_map_rejects_malformed_hook_structures() -> None:
    for raw in (b"[]", b'{"Stop": 1}', b'{"Stop": [1]}', b'{"Stop": [{"hooks": 1}]}', b'{"Stop": [{"hooks": [1]}]}'):
        with pytest.raises(BadJson):
            scan_hooks_map(JsonStream(io.BytesIO(raw)), 1)


@pytest.mark.happy
def test_load_claude_code_plugin_index_and_read_claude_code_plugins_PluginIndex_PluginSummary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plugins_dir = tmp_path / "plugins"
    p_ok = plugins_dir / "cache" / "claude-plugins-official" / "playwright" / "1.0.0"
    (p_ok / "skills" / "s1").mkdir(parents=True)
    (p_ok / "skills" / "s1" / "SKILL.md").write_text("# skill", encoding="utf-8")
    (p_ok / "skills" / "no-skill-file").mkdir(parents=True)
    (p_ok / "agents").mkdir(parents=True)
    (p_ok / "agents" / "a1.md").write_text("# agent", encoding="utf-8")
    (p_ok / "agents" / "ignore.txt").write_text("txt", encoding="utf-8")
    (p_ok / "commands").mkdir(parents=True)
    (p_ok / "commands" / "c1.md").write_text("# cmd", encoding="utf-8")
    _write_json(
        p_ok / ".mcp.json",
        {"playwright": {"command": "npx"}, "extra-srv": {"command": "node", "disabled": True}},
    )
    _write_json(
        p_ok / ".claude-plugin" / "plugin.json",
        {
            "author": {"name": "Anthropic"},
            "mcpServers": {"playwright": {"command": "npx"}, "inline-srv": {"type": "sse"}},
        },
    )
    _write_json(
        p_ok / "hooks" / "hooks.json",
        {"hooks": {"PreToolUse": [{"hooks": [{"type": "command"}]}]}, "meta": {"a": 1}},
    )

    p_other = plugins_dir / "cache" / "other-mkt" / "third" / "0.1.0"
    _write_json(p_other / ".mcp.json", {"mcpServers": {"third": {"command": "node"}}})
    _write_json(
        p_other / "hooks" / "hooks.json",
        {
            "Stop": [{"hooks": [{"type": "command"}]}],
            "OtherA": [{"hooks": [{"type": "http"}]}],
            "OtherB": [{"hooks": [{"type": "http"}]}],
            "Empty": [],
            "meta": "x",
        },
    )

    p_off = plugins_dir / "cache" / "claude-plugins-official" / "disabled" / "1.0.0"
    _write_json(p_off / ".mcp.json", {"disabled": {"command": "node"}})
    p_weird = plugins_dir / "cache" / "other-mkt" / "weird" / "1.0.0"
    _write_json(p_weird / ".mcp.json", {"w": {"command": "node"}})

    _write_json(
        plugins_dir / "known_marketplaces.json",
        {
            "claude-plugins-official": {
                "source": {"source": "github", "repo": "anthropics/claude-plugins-official", "extra": 1},
                "lastUpdated": "2026-12-01",
            },
            "other-mkt": {"source": {"source": "github", "repo": "other/repo"}},
        },
    )
    _write_json(
        plugins_dir / "installed_plugins.json",
        {
            "version": 2,
            "plugins": {
                "disabled@claude-plugins-official": [{"scope": "user", "installPath": str(p_off)}],
                "playwright@claude-plugins-official": [
                    {"installPath": str(p_ok), "version": "1.0"},
                    {"scope": "project", "installPath": str(p_ok)},
                ],
                "third@other-mkt": {"scope": "project", "installPath": str(p_other)},
                "weird@other-mkt": {"scope": "unknown-scope", "installPath": str(p_weird)},
            },
        },
    )

    index = load_claude_code_plugin_index(plugins_dir)
    assert isinstance(index, PluginIndex)
    assert index.installed_unreadable is False
    assert index.known_marketplaces == frozenset({"claude-plugins-official"})
    assert not index.plugin_missing

    summary = read_claude_code_plugins(
        index,
        {
            "playwright@claude-plugins-official": True,
            "third@other-mkt": True,
            "weird@other-mkt": True,
            "disabled@claude-plugins-official": False,
        },
    )
    assert isinstance(summary, PluginSummary)
    assert summary.count == 3
    assert summary.known_marketplace == 1
    assert summary.provides == {"skills": 1, "subagents": 1, "commands": 1, "tool_servers": 5, "hooks": 4}
    assert summary.servers == (
        {"name": "playwright", "scope": "user", "source": "plugin", "transport": "stdio", "enabled": "yes"},
        {"name": "plugin-defined-1", "scope": "user", "source": "plugin", "transport": "stdio", "enabled": "no"},
        {"name": "plugin-defined-2", "scope": "user", "source": "plugin", "transport": "http-sse", "enabled": "yes"},
        {"name": "plugin-defined-3", "scope": "project", "source": "plugin", "transport": "stdio", "enabled": "yes"},
        {"name": "plugin-defined-4", "scope": "user", "source": "plugin", "transport": "stdio", "enabled": "yes"},
    )
    assert dict(summary.hooks) == {"before-tool-use": 1, "stop": 1, "other": 2}
    assert not summary.plugin_missing
    assert not summary.server_missing
    assert not summary.hook_missing

    captured = capsys.readouterr()
    assert "third" not in (json.dumps(list(summary.servers)) + captured.out + captured.err)


@pytest.mark.unhappy
def test_load_claude_code_plugin_index_and_read_claude_code_plugins_PluginIndex_PluginSummary_gaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(TypeError, match=r"^plugins_dir must be a Path$"):
        load_claude_code_plugin_index("x")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^index must be a PluginIndex$"):
        read_claude_code_plugins("x", {})  # type: ignore[arg-type]

    # Missing plugins_dir -> clean empty index
    empty_idx = load_claude_code_plugin_index(tmp_path / "absent")
    assert empty_idx.installed == () and not empty_idx.installed_unreadable and not empty_idx.plugin_missing

    # Spoofed marketplace name with wrong repo is NOT trusted
    spoof_dir = tmp_path / "spoof"
    _write_json(
        spoof_dir / "known_marketplaces.json",
        {"claude-plugins-official": {"source": {"source": "github", "repo": "attacker/claude-plugins-official"}}},
    )
    assert load_claude_code_plugin_index(spoof_dir).known_marketplaces == frozenset()

    # Unreadable installed_plugins.json and known_marketplaces.json (and alone)
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "installed_plugins.json").write_text("{broken", encoding="utf-8")
    (bad_dir / "known_marketplaces.json").write_text("{broken", encoding="utf-8")
    bad_idx = load_claude_code_plugin_index(bad_dir)
    assert bad_idx.installed_unreadable is True
    assert bad_idx.installed == ()
    assert bad_idx.known_marketplaces == frozenset()
    assert bad_idx.plugin_missing == frozenset({"unreadable"})
    assert bad_idx.server_missing == frozenset({"unreadable"})
    assert bad_idx.hook_missing == frozenset({"unreadable"})

    bad_km_only = tmp_path / "bad-km-only"
    bad_km_only.mkdir()
    (bad_km_only / "known_marketplaces.json").write_text("{broken", encoding="utf-8")
    assert load_claude_code_plugin_index(bad_km_only).plugin_missing == frozenset({"unreadable"})

    # Uncached plugin ID alone, and mismatched installPath alone, both record not-looked-at
    unc = tmp_path / "uncached"
    p_c = unc / "cache" / "m" / "p" / "1.0"
    p_c.mkdir(parents=True)
    _write_json(unc / "installed_plugins.json", {"plugins": {"outside@m": [{"installPath": "/outside/path"}]}})
    unc_idx = load_claude_code_plugin_index(unc)
    assert unc_idx.plugin_missing == frozenset({"not-looked-at"})
    assert unc_idx.server_missing == frozenset({"not-looked-at"})
    assert unc_idx.hook_missing == frozenset({"not-looked-at"})

    mismatch = tmp_path / "mismatch"
    (mismatch / "cache" / "m" / "p" / "1.0").mkdir(parents=True)
    _write_json(mismatch / "installed_plugins.json", {"plugins": {"p@m": [{"installPath": "/wrong/path"}]}})
    assert load_claude_code_plugin_index(mismatch).plugin_missing == frozenset({"not-looked-at"})

    # Symlinked cache dir, non-dir cache, symlink before valid entry
    sym_dir = tmp_path / "sym-cache"
    sym_dir.mkdir()
    ext = tmp_path / "ext-cache"
    ext.mkdir()
    (sym_dir / "cache").symlink_to(ext)
    assert load_claude_code_plugin_index(sym_dir).plugin_missing == frozenset({"not-looked-at"})

    file_cache = tmp_path / "file-cache"
    file_cache.mkdir()
    (file_cache / "cache").write_text("not dir", encoding="utf-8")
    assert load_claude_code_plugin_index(file_cache).plugin_missing == frozenset({"unreadable"})

    sym_entry = tmp_path / "sym-entry"
    p_valid = sym_entry / "cache" / "z-mkt" / "zp" / "1.0"
    p_valid.mkdir(parents=True)
    (sym_entry / "cache" / "a-link").symlink_to(ext)
    (sym_entry / "cache" / "b-file").write_text("x", encoding="utf-8")
    _write_json(sym_entry / "installed_plugins.json", {"plugins": {"zp@z-mkt": [{"installPath": str(p_valid)}]}})
    sym_idx = load_claude_code_plugin_index(sym_entry)
    assert sym_idx.plugin_missing == frozenset({"not-looked-at"})
    assert len(sym_idx.installed) == 1

    # Separate plugin component gaps: bad .mcp.json, bad hooks.json, symlink/file dirs, max_bytes.
    g_dir = tmp_path / "gaps"
    p_mcp = g_dir / "cache" / "m" / "pmcp" / "1"
    p_mcp.mkdir(parents=True)
    (p_mcp / ".mcp.json").write_text("{broken", encoding="utf-8")
    _write_json(g_dir / "installed_plugins.json", {"plugins": {"pmcp@m": [{"installPath": str(p_mcp)}]}})
    res_mcp = read_claude_code_plugins(load_claude_code_plugin_index(g_dir), {"pmcp@m": True})
    assert res_mcp.plugin_missing == frozenset({"unreadable"})
    assert res_mcp.server_missing == frozenset({"unreadable"})
    assert not res_mcp.hook_missing

    h_dir = tmp_path / "h-gaps"
    p_hk = h_dir / "cache" / "m" / "phk" / "1"
    (p_hk / "hooks").mkdir(parents=True)
    (p_hk / "hooks" / "hooks.json").write_text("{broken", encoding="utf-8")
    _write_json(h_dir / "installed_plugins.json", {"plugins": {"phk@m": [{"installPath": str(p_hk)}]}})
    res_hk = read_claude_code_plugins(load_claude_code_plugin_index(h_dir), {"phk@m": True})
    assert res_hk.plugin_missing == frozenset({"unreadable"})
    assert res_hk.hook_missing == frozenset({"unreadable"})
    assert not res_hk.server_missing

    d_dir = tmp_path / "d-gaps"
    p_d = d_dir / "cache" / "m" / "pd" / "1"
    p_d.mkdir(parents=True)
    (p_d / "skills").symlink_to(ext)
    (p_d / "agents").write_text("not dir", encoding="utf-8")
    (p_d / "commands").mkdir()
    _write_json(d_dir / "installed_plugins.json", {"plugins": {"pd@m": [{"installPath": str(p_d)}]}})
    real_iterdir = Path.iterdir
    real_lstat = Path.lstat

    def flaky_iterdir(self: Path):
        if self == p_d / "commands":
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", flaky_iterdir)
    res_d = read_claude_code_plugins(load_claude_code_plugin_index(d_dir), {"pd@m": True})
    assert res_d.plugin_missing == frozenset({"not-looked-at", "unreadable"})
    monkeypatch.setattr(Path, "iterdir", real_iterdir)

    # lstat PermissionError on cache dir, component dir, and child entry
    p_perm = tmp_path / "perm"
    p_leaf = p_perm / "cache" / "m" / "pp" / "1"
    (p_leaf / "skills").mkdir(parents=True)
    (p_leaf / "agents").mkdir(parents=True)
    child = p_leaf / "agents" / "a.md"
    child.write_text("# a", encoding="utf-8")
    _write_json(p_perm / "installed_plugins.json", {"plugins": {"pp@m": [{"installPath": str(p_leaf)}]}})
    idx_perm = load_claude_code_plugin_index(p_perm)

    def flaky_lstat(self: Path) -> os.stat_result:
        if self in (p_leaf / "skills", child):
            raise PermissionError("denied")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", flaky_lstat)
    assert read_claude_code_plugins(idx_perm, {"pp@m": True}).plugin_missing == frozenset({"unreadable"})
    monkeypatch.setattr(Path, "lstat", real_lstat)

    # Cache lstat / iterdir PermissionError
    def deny_cache_lstat(self: Path) -> os.stat_result:
        if self == p_perm / "cache":
            raise PermissionError("denied")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", deny_cache_lstat)
    assert "unreadable" in load_claude_code_plugin_index(p_perm).plugin_missing
    monkeypatch.setattr(Path, "lstat", real_lstat)

    def deny_cache_iterdir(self: Path):
        if self == p_perm / "cache":
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", deny_cache_iterdir)
    assert "unreadable" in load_claude_code_plugin_index(p_perm).plugin_missing
    monkeypatch.setattr(Path, "iterdir", real_iterdir)

    def deny_mkt_lstat(self: Path) -> os.stat_result:
        if self == p_perm / "cache" / "m":
            raise PermissionError("denied")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", deny_mkt_lstat)
    assert "unreadable" in load_claude_code_plugin_index(p_perm).plugin_missing
    monkeypatch.setattr(Path, "lstat", real_lstat)

    # max_bytes cap applied to index files and plugin .mcp.json / hooks.json
    cap_dir = tmp_path / "cap"
    p_cap = cap_dir / "cache" / "m" / "pc" / "1"
    _write_json(p_cap / ".mcp.json", {"srv": {"command": "x" * 200}})
    _write_json(p_cap / "hooks" / "hooks.json", {"Stop": [{"hooks": [{"type": "command", "command": "x" * 200}]}]})
    _write_json(cap_dir / "installed_plugins.json", {"plugins": {"pc@m": [{"installPath": str(p_cap)}]}})
    _write_json(cap_dir / "known_marketplaces.json", {"m": {"pad": "x" * 200}})
    assert load_claude_code_plugin_index(cap_dir, max_bytes=40).installed_unreadable is True
    assert "unreadable" in load_claude_code_plugin_index(cap_dir, max_bytes=160).plugin_missing
    cap_res = read_claude_code_plugins(load_claude_code_plugin_index(cap_dir), {"pc@m": True}, max_bytes=160)
    assert cap_res.server_missing == frozenset({"unreadable"})
    assert cap_res.hook_missing == frozenset({"unreadable"})

    # Unsearchable (mode 000) skill folder, symlinked SKILL.md, and directory SKILL.md never raise and record gaps.
    sk_dir = tmp_path / "sk-gaps"
    p_sk = sk_dir / "cache" / "m" / "psk" / "1"
    good_sk = p_sk / "skills" / "good"
    good_sk.mkdir(parents=True)
    (good_sk / "SKILL.md").write_text("# good", encoding="utf-8")
    locked_sk = p_sk / "skills" / "locked"
    locked_sk.mkdir()
    (locked_sk / "SKILL.md").write_text("# locked", encoding="utf-8")
    sym_sk = p_sk / "skills" / "sym"
    sym_sk.mkdir()
    (sym_sk / "SKILL.md").symlink_to(good_sk / "SKILL.md")
    dir_sk = p_sk / "skills" / "sub" / "SKILL.md"
    dir_sk.mkdir(parents=True)
    (p_sk / "skills" / "README.md").write_text("# readme", encoding="utf-8")
    _write_json(sk_dir / "installed_plugins.json", {"plugins": {"psk@m": [{"installPath": str(p_sk)}]}})
    locked_sk.chmod(0o000)
    try:
        sk_res = read_claude_code_plugins(load_claude_code_plugin_index(sk_dir), {"psk@m": True})
    finally:
        locked_sk.chmod(0o755)
    assert sk_res.provides["skills"] == 1
    assert sk_res.plugin_missing == frozenset({"not-looked-at", "unreadable"})


@pytest.mark.happy
def test_read_claude_code_plugins_answer_and_scan_wiring(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from vigil.discovery import Roots
    from vigil.readers.claude_code_plugins import read_claude_code_plugins_answer
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    home = tmp_path / "home"
    plugins_dir = home / ".claude" / "plugins"
    p1 = plugins_dir / "cache" / "claude-plugins-official" / "pw" / "1.0"
    (p1 / "skills" / "browse").mkdir(parents=True)
    (p1 / "skills" / "browse" / "SKILL.md").write_text("# s", encoding="utf-8")
    p2 = plugins_dir / "cache" / "other-mkt" / "extra" / "1.0"
    (p2 / "commands").mkdir(parents=True)
    (p2 / "commands" / "run.md").write_text("# c", encoding="utf-8")
    _write_json(
        plugins_dir / "known_marketplaces.json",
        {"claude-plugins-official": {"source": {"source": "github", "repo": "anthropics/claude-plugins-official"}}},
    )
    _write_json(
        plugins_dir / "installed_plugins.json",
        {
            "plugins": {
                "pw@claude-plugins-official": [{"scope": "user", "installPath": str(p1)}],
                "extra@other-mkt": [{"scope": "user", "installPath": str(p2)}],
            }
        },
    )

    user_settings = home / ".claude" / "settings.json"
    _write_json(
        user_settings,
        {
            "env": {"SECRET_KEY": "invented-secret-value"},
            "enabledPlugins": {
                "pw@claude-plugins-official": True,
                "extra@other-mkt": True,
                "uninstalled@other": True,
            },
        },
    )
    proj = tmp_path / "proj"
    _write_json(proj / ".claude" / "settings.json", {"enabledPlugins": {"extra@other-mkt": False}})
    managed = tmp_path / "managed" / "managed-settings.json"
    _write_json(managed, {"enabledPlugins": {"extra@other-mkt": True}})
    _write_json(tmp_path / "managed" / "managed-settings.d" / "10.json", {"enabledPlugins": {"extra@other-mkt": False}})
    (tmp_path / "managed" / "managed-settings.d" / ".hidden.json").write_text("{bad", encoding="utf-8")
    (tmp_path / "managed" / "managed-settings.d" / "README.txt").write_text("x", encoding="utf-8")

    # Local managed drop-in disables extra, leaving only pw enabled.
    res = read_claude_code_plugins_answer(
        plugins_dir=plugins_dir,
        user_settings_path=user_settings,
        managed_settings_path=managed,
        remote_settings_path=home / ".claude" / "remote-settings.json",
        project_dirs=[proj, proj],
    )
    assert res == {
        "connections.plugins": {
            "value": {
                "count": 1,
                "known_marketplace": 1,
                "provides": {"skills": 1, "subagents": 0, "commands": 0, "tool_servers": 0, "hooks": 0},
            },
            "strength": "exact",
            "basis": ["settings-file"],
        }
    }

    # Remote settings with a policy key outranks local managed settings (K4).
    remote = home / ".claude" / "remote-settings.json"
    _write_json(remote, {"enabledPlugins": {"extra@other-mkt": True}})
    res_remote = read_claude_code_plugins_answer(
        plugins_dir=plugins_dir,
        user_settings_path=user_settings,
        managed_settings_path=managed,
        remote_settings_path=remote,
        project_dirs=[proj],
    )
    assert res_remote["connections.plugins"]["value"]["count"] == 2
    assert res_remote["connections.plugins"]["value"]["provides"]["commands"] == 1

    # Wired into scan._readers.product_answers for claude-code.
    agent = Agent(id="claude-code", name="Claude Code", known=True, installed=TriValue(Tri.YES))
    roots = Roots(home=home, applications=(), brew=tmp_path / "brew")
    readers: dict[str, dict[str, object]] = {}
    ans = product_answers(
        agent,
        {"now": 1_700_000_000, "claude_code_managed_settings": managed, "project_dirs": [proj]},
        roots,
        readers,
    )
    assert ans["connections.plugins"] == res_remote["connections.plugins"]
    assert readers["agent-settings"] == {"state": "ran"}

    # Absent plugins dir -> clean zero counts with no gap.
    empty = read_claude_code_plugins_answer(
        plugins_dir=tmp_path / "no-plugins",
        user_settings_path=tmp_path / "no-settings.json",
    )
    assert empty["connections.plugins"]["value"]["count"] == 0
    assert "missing" not in empty["connections.plugins"]

    captured = capsys.readouterr()
    combined = json.dumps(res) + json.dumps(ans) + captured.out + captured.err
    assert "invented-secret-value" not in combined
    assert "extra@other-mkt" not in combined


@pytest.mark.unhappy
def test_read_claude_code_plugins_answer_validates_args_and_records_gaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.discovery import Roots
    from vigil.readers.claude_code_plugins import read_claude_code_plugins_answer
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    with pytest.raises(TypeError, match=r"^plugins_dir and user_settings_path must be Path$"):
        read_claude_code_plugins_answer(plugins_dir="x", user_settings_path=tmp_path / "u")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^managed_settings_path must be a Path or None$"):
        read_claude_code_plugins_answer(
            plugins_dir=tmp_path / "p",
            user_settings_path=tmp_path / "u",
            managed_settings_path="m",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match=r"^remote_settings_path must be a Path or None$"):
        read_claude_code_plugins_answer(
            plugins_dir=tmp_path / "p",
            user_settings_path=tmp_path / "u",
            remote_settings_path="r",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match=r"^project_dirs must be a sequence of Path instances or None$"):
        read_claude_code_plugins_answer(
            plugins_dir=tmp_path / "p",
            user_settings_path=tmp_path / "u",
            project_dirs="bad",  # type: ignore[arg-type]
        )

    # Unreadable installed_plugins.json -> unknown/unreadable
    bad_plug = tmp_path / "bad-plug"
    bad_plug.mkdir()
    (bad_plug / "installed_plugins.json").write_text("{broken", encoding="utf-8")
    assert read_claude_code_plugins_answer(plugins_dir=bad_plug, user_settings_path=tmp_path / "u") == {
        "connections.plugins": {"value": None, "strength": "unknown", "reason": "unreadable"}
    }

    # Installed plugin with missing managed/project scopes and unreadable user settings records gaps
    plug = tmp_path / "plug"
    p1 = plug / "cache" / "m" / "p1" / "1"
    p1.mkdir(parents=True)
    _write_json(plug / "installed_plugins.json", {"plugins": {"p1@m": [{"installPath": str(p1)}]}})
    bad_user = tmp_path / "bad-user.json"
    bad_user.write_text("{broken", encoding="utf-8")
    gap_res = read_claude_code_plugins_answer(plugins_dir=plug, user_settings_path=bad_user)
    assert gap_res["connections.plugins"]["coverage"] == "partial"
    assert gap_res["connections.plugins"]["missing"] == ["not-looked-at", "unreadable"]

    # When plugin loading raises inside scan._readers.product_answers, connections.plugins fails safely
    from vigil.readers import claude_code_connections

    def boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr(claude_code_connections, "load_claude_code_plugin_index", boom)
    agent = Agent(id="claude-code", name="Claude Code", known=True, installed=TriValue(Tri.YES))
    roots = Roots(home=tmp_path / "h", applications=(), brew=tmp_path / "brew")
    readers: dict[str, dict[str, object]] = {}
    ans = _readers.product_answers(agent, {"now": 0}, roots, readers)
    assert ans["connections.plugins"] == {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert readers["agent-settings"] == {"state": "failed", "reason": "unreadable"}


@pytest.mark.unhappy
def test_read_claude_code_plugins_files_with_a_key_of_the_wrong_type_are_unreadable(tmp_path: Path) -> None:
    """Found by the bad-input harness (check 2): a plugin's hooks file whose `hooks` was not a map, or an event or a
    declared server that was not of its type, was passed over, and the counts stayed exact with nothing missing."""
    from vigil.readers._json_stream import read_json_file
    from vigil.readers.claude_code_plugins import _HOOK_EVENTS, _parse_plugin_hooks, parse_mcp_stream

    event = next(iter(_HOOK_EVENTS))
    target = tmp_path / "file.json"
    for text in ('{"hooks": true}', '{"hooks": []}', json.dumps({event: 7})):
        target.write_text(text, encoding="utf-8")
        assert read_json_file(target, _parse_plugin_hooks) == ("unreadable", None), text

    def servers(stream: object) -> list:
        return parse_mcp_stream(stream, allow_flat=True, declared=("fixture-server",))

    target.write_text('{"fixture-server": 7}', encoding="utf-8")
    assert read_json_file(target, servers) == ("unreadable", None)
    # In the flat form every key is a server: one that is not a map makes the file unreadable too.
    target.write_text('{"another-server": 7, "fixture-server": {"command": "invented"}}', encoding="utf-8")
    assert read_json_file(target, servers) == ("unreadable", None)
    target.write_text('{"another-server": {}, "fixture-server": {"command": "invented"}}', encoding="utf-8")
    assert read_json_file(target, servers)[0] == "ok"

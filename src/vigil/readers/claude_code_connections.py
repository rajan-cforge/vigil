"""Zero-buffer Claude Code connections reader (`tool_servers`, `hooks`, `plugins`).

Documented locations and keys (docs/claims.md K19-K23, D4, 2026-12-03 rulings):
- `/Library/Application Support/ClaudeCode/managed-mcp.json` (`mcpServers`);
- `/Library/Application Support/ClaudeCode/managed-settings.json`, `managed-settings.d/*.json`,
  and `~/.claude/remote-settings.json` (`hooks`, `enabledPlugins`; per K4 remote outranks local
  managed only when it delivers at least one policy key);
- `~/.claude.json` (top-level `mcpServers` and `projects.<path>.mcpServers`, streamed without
  reading `oauthAccount` or other keys);
- `~/.claude/settings.json`, `<project>/.claude/settings.json`, `<project>/.claude/settings.local.json`,
  and `<project>/.mcp.json` (project `enabledPlugins` maps across `project_dirs` are merged, so a
  plugin enabled in any project counts as enabled for the agent);
- `~/.claude/plugins/` (delegated to `vigil.readers.claude_code_plugins`).
"""

from __future__ import annotations

import stat
from collections import Counter
from collections.abc import Collection, Sequence
from pathlib import Path

from vigil.readers._json_stream import MAX_FILE_BYTES, JsonStream, read_json_file
from vigil.readers.claude_code_plugins import (
    load_claude_code_plugin_index,
    parse_mcp_stream,
    read_claude_code_plugins,
    scan_hooks_map,
    scan_mcp_map,
)

MANAGED_MCP_PATH = Path("/Library/Application Support/ClaudeCode/managed-mcp.json")
MANAGED_SETTINGS_PATH = Path("/Library/Application Support/ClaudeCode/managed-settings.json")
USER_STATE_RELPATH = Path(".claude.json")
USER_SETTINGS_RELPATH = Path(".claude/settings.json")
REMOTE_SETTINGS_RELPATH = Path(".claude/remote-settings.json")
PLUGINS_DIR_RELPATH = Path(".claude/plugins")
_MAX_BYTES = MAX_FILE_BYTES
_Server = tuple[str | None, str, bool]
_POLICY_KEYS = (
    "hooks",
    "enabledPlugins",
    "permissions",
    "sandbox",
    "env",
    "allowManagedHooksOnly",
    "allowManagedPermissionRulesOnly",
    "allowManagedMcpServersOnly",
    "disableAllHooks",
    "disableAutoMode",
    "skipDangerousModePermissionPrompt",
    "strictKnownMarketplaces",
    "blockedMarketplaces",
    "allowedMcpServers",
    "deniedMcpServers",
    "companyAnnouncements",
    "forceLoginMethod",
    "forceLoginOrgUUID",
)


def default_claude_code_connection_paths(home: Path) -> tuple[Path, Path, Path, Path, Path, Path]:
    """Return the documented Claude Code connection paths for `home`."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return (
        MANAGED_MCP_PATH,
        MANAGED_SETTINGS_PATH,
        home / USER_STATE_RELPATH,
        home / USER_SETTINGS_RELPATH,
        home / REMOTE_SETTINGS_RELPATH,
        home / PLUGINS_DIR_RELPATH,
    )


def _require_path(value: object, name: str, *, allow_none: bool = False) -> Path | None:
    if allow_none and value is None:
        return None
    if not isinstance(value, Path):
        raise TypeError(f"{name} must be a Path")
    return value


def _dedup_projects(project_dirs: Sequence[Path] | None) -> tuple[Path, ...] | None:
    if project_dirs is None:
        return None
    if isinstance(project_dirs, (str, bytes)) or not isinstance(project_dirs, Sequence):
        raise TypeError("project_dirs must be a sequence of Path")
    seen: list[Path] = []
    for item in project_dirs:
        if not isinstance(item, Path):
            raise TypeError("project_dirs entries must be Path")
        if item not in seen:
            seen.append(item)
    return tuple(seen)


def _parse_settings(stream: JsonStream, plugin_ids: Collection[str]) -> tuple[Counter[str], dict[str, bool], bool]:
    hooks: Counter[str] = Counter()
    enabled: dict[str, bool] = {}
    has_policy = False

    def on_ep(k: str | object, _ln: int) -> None:
        val = stream.read_bool()
        if isinstance(k, str):
            enabled[k] = val

    def on_root(k: str | object, _ln: int) -> None:
        nonlocal has_policy
        if isinstance(k, str):
            has_policy = True
        if k == "hooks":
            hooks.update(scan_hooks_map(stream, 1))
        elif k == "enabledPlugins":
            stream.scan_object(plugin_ids, on_ep)
        else:
            stream.skip_value(1)

    stream.scan_object(_POLICY_KEYS, on_root)
    return hooks, enabled, has_policy


def _parse_user_state(
    stream: JsonStream, project_keys: tuple[str, ...]
) -> tuple[list[_Server], dict[str, list[_Server]]]:
    user_servers: list[_Server] = []
    proj_servers: dict[str, list[_Server]] = {}

    def on_project(pk: str | object, _pln: int) -> None:
        if not isinstance(pk, str):
            stream.skip_value(2)
            return
        bucket = proj_servers.setdefault(pk, [])

        def on_proj_key(k: str | object, _ln: int) -> None:
            if k == "mcpServers":
                bucket.extend(scan_mcp_map(stream, 3, (), named=True))
            else:
                stream.skip_value(3)

        stream.scan_object(("mcpServers",), on_proj_key)

    def on_root(k: str | object, _ln: int) -> None:
        if k == "mcpServers":
            user_servers.extend(scan_mcp_map(stream, 1, (), named=True))
        elif k == "projects":
            stream.scan_object(project_keys, on_project)
        else:
            stream.skip_value(1)

    stream.scan_object(("mcpServers", "projects"), on_root)
    return user_servers, proj_servers


def _dropin_paths(managed_settings_path: Path) -> tuple[list[Path], set[str]]:
    drop_dir = managed_settings_path.parent / "managed-settings.d"
    try:
        st = drop_dir.lstat()
    except FileNotFoundError:
        return [], set()
    except OSError:
        return [], {"unreadable"}
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return [], {"not-looked-at" if stat.S_ISLNK(st.st_mode) else "unreadable"}
    try:
        entries = sorted(drop_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return [], {"unreadable"}
    return [p for p in entries if not p.name.startswith(".") and p.name.endswith(".json")], set()


def _append_user_servers(
    out: list[dict[str, object]],
    items: Sequence[_Server],
    *,
    scope: str,
    source: str,
    missing: set[str],
) -> None:
    """Each configured server under its real name (owner, 2026-12-04); one whose name cannot be carried is left out
    with an unreadable gap, as #85 does for Codex. The writer applies --omit server-names."""
    for name, transport, enabled in items:
        if name is None:
            missing.add("unreadable")
            continue
        out.append(
            {
                "name": name,
                "scope": scope,
                "source": source,
                "transport": transport,
                "enabled": "yes" if enabled else "no",
            }
        )


def _build_list_answer(items: list[dict[str, object]], missing: set[str], checked_ok: bool) -> dict[str, object]:
    if not checked_ok and "unreadable" in missing:
        return {"value": None, "strength": "unknown", "reason": "unreadable"}
    return {
        "value": items,
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": sorted(missing),
    }


def read_claude_code_connections(
    *,
    managed_mcp_path: Path | None = None,
    managed_settings_path: Path | None = None,
    user_settings_path: Path,
    user_state_path: Path | None = None,
    remote_settings_path: Path | None = None,
    plugins_dir: Path | None = None,
    project_dirs: Sequence[Path] | None = None,
) -> dict[str, dict[str, object]]:
    """Read Claude Code tool servers, hooks, and plugins without buffering secret values."""
    _require_path(managed_mcp_path, "managed_mcp_path", allow_none=True)
    _require_path(managed_settings_path, "managed_settings_path", allow_none=True)
    _require_path(user_settings_path, "user_settings_path")
    _require_path(user_state_path, "user_state_path", allow_none=True)
    _require_path(remote_settings_path, "remote_settings_path", allow_none=True)
    _require_path(plugins_dir, "plugins_dir", allow_none=True)
    projects = _dedup_projects(project_dirs)
    max_bytes = _MAX_BYTES

    server_missing: set[str] = {"held-in-vendor-account"}
    hook_missing: set[str] = {"not-looked-at"}
    plugin_missing: set[str] = set()
    servers: list[dict[str, object]] = []
    hook_counts: Counter[tuple[str, str]] = Counter()
    server_ok = hook_ok = False

    plugin_index = load_claude_code_plugin_index(plugins_dir, max_bytes=max_bytes) if plugins_dir is not None else None
    plugin_ids = tuple(pid for pid, _, _ in plugin_index.installed) if plugin_index is not None else ()
    if plugin_index is None:
        server_missing.add("not-looked-at")
    else:
        server_missing.update(plugin_index.server_missing)
        hook_missing.update(plugin_index.hook_missing)
        plugin_missing.update(plugin_index.plugin_missing)

    # 1. Managed MCP
    if managed_mcp_path is None:
        server_missing.add("not-looked-at")
    else:
        mm_st, mm_items = read_json_file(
            managed_mcp_path,
            lambda s: parse_mcp_stream(s, allow_flat=False, declared=(), named=True),
            max_bytes=max_bytes,
        )
        if mm_st == "unreadable":
            server_missing.add("unreadable")
        else:
            server_ok = True
            if mm_items:
                _append_user_servers(servers, mm_items, scope="managed", source="managed", missing=server_missing)

    # 2. User state (~/.claude.json): user MCP + local project MCP
    proj_keys = tuple(str(p) for p in projects) if projects is not None else ()
    if user_state_path is None:
        server_missing.add("not-looked-at")
    else:
        us_st, us_val = read_json_file(user_state_path, lambda s: _parse_user_state(s, proj_keys), max_bytes=max_bytes)
        if us_st == "unreadable":
            server_missing.add("unreadable")
        else:
            server_ok = True
            if us_val is not None:
                _append_user_servers(servers, us_val[0], scope="user", source="user-config", missing=server_missing)
                for pk in proj_keys:
                    if pk in us_val[1]:
                        _append_user_servers(
                            servers, us_val[1][pk], scope="local", source="user-config", missing=server_missing
                        )

    # 3. Project .mcp.json
    if projects is None:
        server_missing.add("not-looked-at")
    else:
        for proj in projects:
            pm_st, pm_items = read_json_file(
                proj / ".mcp.json",
                lambda s: parse_mcp_stream(s, allow_flat=False, declared=(), named=True),
                max_bytes=max_bytes,
            )
            if pm_st == "unreadable":
                server_missing.add("unreadable")
            else:
                server_ok = True
                if pm_items:
                    _append_user_servers(
                        servers, pm_items, scope="project", source="project-config", missing=server_missing
                    )

    # 4. Settings files (hooks + enabledPlugins in precedence order: user -> project -> local -> managed)
    enabled_plugins: dict[str, bool] = {}

    def apply_settings(path: Path, source: str) -> bool:
        nonlocal hook_ok
        st, val = read_json_file(path, lambda s: _parse_settings(s, plugin_ids), max_bytes=max_bytes)
        if st == "unreadable":
            hook_missing.add("unreadable")
            plugin_missing.add("unreadable")
            return False
        hook_ok = True
        if val is not None:
            for ev, cnt in val[0].items():
                hook_counts[(ev, source)] += cnt
            enabled_plugins.update(val[1])
            return val[2]
        return False

    apply_settings(user_settings_path, "user-settings")
    if projects is not None:
        for proj in projects:
            apply_settings(proj / ".claude" / "settings.json", "project-settings")
            apply_settings(proj / ".claude" / "settings.local.json", "local-settings")

    remote_used = apply_settings(remote_settings_path, "managed") if remote_settings_path is not None else False
    if not remote_used:
        if managed_settings_path is None:
            hook_missing.add("not-looked-at")
            plugin_missing.add("not-looked-at")
        else:
            apply_settings(managed_settings_path, "managed")
            dropins, drop_gaps = _dropin_paths(managed_settings_path)
            hook_missing.update(drop_gaps)
            plugin_missing.update(drop_gaps)
            for dp in dropins:
                apply_settings(dp, "managed")

    # 5. Enabled plugins
    if plugin_index is None:
        plugins_ans: dict[str, object] = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    elif plugin_index.installed_unreadable:
        plugins_ans = {"value": None, "strength": "unknown", "reason": "unreadable"}
    else:
        summary = read_claude_code_plugins(plugin_index, enabled_plugins, max_bytes=max_bytes)
        servers.extend(summary.servers)
        for ev, cnt in summary.hooks.items():
            hook_counts[(ev, "plugin")] += cnt
        server_missing.update(summary.server_missing)
        hook_missing.update(summary.hook_missing)
        plugin_missing.update(summary.plugin_missing)
        plugins_ans = {
            "value": {
                "count": summary.count,
                "known_marketplace": summary.known_marketplace,
                "provides": summary.provides,
            },
            "strength": "exact",
            "basis": ["settings-file"],
        }
        if plugin_missing:
            plugins_ans["coverage"] = "partial"
            plugins_ans["missing"] = sorted(plugin_missing)

    hooks_list = [{"event": ev, "source": src, "count": cnt} for (ev, src), cnt in sorted(hook_counts.items())]
    return {
        "connections.tool_servers": _build_list_answer(servers, server_missing, server_ok),
        "connections.hooks": _build_list_answer(hooks_list, hook_missing, hook_ok),
        "connections.plugins": plugins_ans,
    }

"""Read Antigravity CLI tool servers, hooks and plugins without retaining settings values (claim AG7)."""

from __future__ import annotations

import os
import stat
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from vigil.readers._json_stream import MAX_FILE_BYTES, UNKNOWN_KEY, BadJson, JsonStream, read_json_file
from vigil.readers._toml_stream import _SERVER_NAME_LIMIT
from vigil.readers.claude_code_plugins import server_name

GLOBAL_MCP_RELPATH = Path(".gemini/config/mcp_config.json")
GLOBAL_HOOKS_RELPATH = Path(".gemini/config/hooks.json")
GLOBAL_PLUGINS_RELPATH = Path(".gemini/config/plugins")

_TRANSPORTS = {
    "stdio": "stdio",
    "http": "streamable-http",
    "streamable-http": "streamable-http",
    "sse": "http-sse",
    "http-sse": "http-sse",
}
_HOOK_EVENTS = {
    "SessionStart": "session-start",
    "UserPromptSubmit": "prompt-submit",
    "PreToolUse": "before-tool-use",
    "PostToolUse": "after-tool-use",
    "Stop": "stop",
    "PreCompact": "before-compaction",
    "Notification": "notify",
}
_OAUTH_SECRET_KEYS = (
    "clientSecret client_secret CLIENT_SECRET accessToken access_token refreshToken refresh_token token secret"
).split()
_PUBLIC_KEYS = ("Accept", "accept", "Content-Type", "content-type")
_CREDENTIAL_KEYS = (
    *_PUBLIC_KEYS,
    "API_KEY",
    "TOKEN",
    "ACCESS_TOKEN",
    "Authorization",
    "authorization",
    "AUTHORIZATION",
    "Proxy-Authorization",
    "X-API-Key",
    "x-api-key",
)
_ServerRec = tuple[str, bool, bool, bool, bool]


def default_antigravity_cli_connection_paths(home: Path) -> tuple[Path, Path, Path]:
    """Return the documented global MCP, hooks, and plugins paths for Antigravity CLI."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return (home / GLOBAL_MCP_RELPATH, home / GLOBAL_HOOKS_RELPATH, home / GLOBAL_PLUGINS_RELPATH)


def _scan_nonempty_str(stream: JsonStream) -> bool:
    stream.ws()
    return stream.match_string(("",)) is UNKNOWN_KEY


def _scan_mcp_server(stream: JsonStream) -> _ServerRec:
    tr: str | None = None
    has_cmd = has_url = disabled = has_cred = opaque_cred = False

    def on_credential(k: str | object, _ln: int) -> None:
        nonlocal has_cred, opaque_cred
        present = _scan_nonempty_str(stream)
        has_cred |= present and isinstance(k, str) and k not in _PUBLIC_KEYS
        opaque_cred |= present and k is UNKNOWN_KEY

    def on_oauth(ok: str | object, ln: int) -> None:
        if isinstance(ok, str):
            on_credential(ok, ln)
        else:
            stream.skip_value(4)

    def on_field(k: str | object, _ln: int) -> None:
        nonlocal tr, has_cmd, has_url, disabled
        if k == "type":
            stream.ws()
            raw = stream.match_string(_TRANSPORTS)
            tr = _TRANSPORTS[raw] if isinstance(raw, str) else "other"
        elif k == "disabled":
            disabled = stream.read_bool()
        elif k == "command":
            has_cmd = _scan_nonempty_str(stream)
        elif k in ("serverUrl", "url"):
            has_url = _scan_nonempty_str(stream)
        elif k in ("headers", "env"):
            stream.scan_object(_CREDENTIAL_KEYS, on_credential)
        elif k == "oauth":
            stream.scan_object(_OAUTH_SECRET_KEYS, on_oauth)
        else:
            stream.skip_value(3)

    keys = ("type", "disabled", "command", "serverUrl", "url", "headers", "env", "oauth")
    stream.scan_object(keys, on_field)
    resolved = tr if tr is not None else ("stdio" if has_cmd else ("streamable-http" if has_url else "other"))
    complete = has_cmd != has_url and (resolved == "stdio") == has_cmd and resolved != "other"
    return resolved, complete and not disabled, has_cred, opaque_cred, complete


def _parse_mcp_file(stream: JsonStream) -> list[tuple[str | None, _ServerRec]]:
    """Each server in mcpServers with its own key as name, checked by the #85 rule (server_name); None if it fails."""
    out: list[tuple[str | None, _ServerRec]] = []

    def on_root(k: str | object, _ln: int) -> None:
        if k == "mcpServers":
            stream.scan_named_object(
                _SERVER_NAME_LIMIT, lambda name, _ln2: out.append((server_name(name), _scan_mcp_server(stream)))
            )
        else:
            stream.skip_value(1)

    stream.scan_object(("mcpServers",), on_root)
    return out


def _scan_hook_obj(stream: JsonStream, depth: int, *, allow_nested: bool) -> int:
    saw_nested = has_action = False
    nested_total = 0

    def on_nested() -> None:
        nonlocal nested_total
        nested_total += _scan_hook_obj(stream, depth + 1, allow_nested=False)

    def on_hk(k: str | object, _ln: int) -> None:
        nonlocal saw_nested, has_action
        if allow_nested and k == "hooks":
            saw_nested = True
            stream.scan_array(on_nested)
        elif k in ("command", "url"):
            has_action = _scan_nonempty_str(stream) or has_action
        elif k in ("type", "matcher"):
            stream.ws()
            stream.match_string(())
        else:
            stream.skip_value(depth + 1)

    keys = ("hooks", "command", "url", "type", "matcher") if allow_nested else ("command", "url", "type", "matcher")
    stream.scan_object(keys, on_hk)
    if saw_nested:
        return nested_total
    if not has_action:
        raise BadJson
    return 1


def _scan_hook_list(stream: JsonStream, depth: int) -> int:
    total = 0

    def on_group() -> None:
        nonlocal total
        total += _scan_hook_obj(stream, depth + 1, allow_nested=True)

    stream.scan_array(on_group)
    return total


def _scan_hooks_map(stream: JsonStream, depth: int) -> Counter[str]:
    counts: Counter[str] = Counter()

    def on_ev(k: str | object, _ln: int) -> None:
        n = _scan_hook_list(stream, depth + 1)
        if n > 0:
            counts[_HOOK_EVENTS[k] if isinstance(k, str) else "other"] += n

    stream.scan_object(_HOOK_EVENTS, on_ev)
    return counts


def _parse_hooks_file(stream: JsonStream) -> Counter[str]:
    counts: Counter[str] = Counter()

    def on_root(k: str | object, _ln: int) -> None:
        if k == "hooks":
            counts.update(_scan_hooks_map(stream, 1))
        elif isinstance(k, str) or stream.ws() == 91:
            n = _scan_hook_list(stream, 1)
            if n > 0:
                counts[_HOOK_EVENTS[k] if isinstance(k, str) else "other"] += n
        else:
            stream.skip_value(1)

    stream.scan_object(("hooks", *_HOOK_EVENTS), on_root)
    return counts


def _safe_iter_dir(folder: Path, missing: set[str]) -> tuple[list[tuple[Path, os.stat_result]] | None, bool]:
    try:
        st = folder.lstat()
    except FileNotFoundError:
        return (None, True)
    except OSError:
        missing.add("unreadable")
        return (None, False)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        missing.add("not-looked-at" if stat.S_ISLNK(st.st_mode) else "unreadable")
        return (None, False)
    try:
        entries = sorted(folder.iterdir(), key=lambda p: p.name)
    except OSError:
        missing.add("unreadable")
        return (None, False)
    out: list[tuple[Path, os.stat_result]] = []
    for entry in entries:
        try:
            est = entry.lstat()
        except OSError:
            missing.add("unreadable")
            continue
        out.append((entry, est))
    return (out, False)


def _count_component(plugin_dir: Path, sub: str, *, is_skill: bool, missing: set[str]) -> int:
    entries, _ = _safe_iter_dir(plugin_dir / sub, missing)
    if entries is None:
        return 0
    total = 0
    for entry, st in entries:
        if stat.S_ISLNK(st.st_mode):
            missing.add("not-looked-at")
        elif is_skill and stat.S_ISDIR(st.st_mode):
            try:
                sst = (entry / "SKILL.md").lstat()
            except FileNotFoundError:
                continue
            except OSError:
                missing.add("unreadable")
                continue
            if stat.S_ISLNK(sst.st_mode):
                missing.add("not-looked-at")
            elif stat.S_ISREG(sst.st_mode):
                total += 1
        elif not is_skill and stat.S_ISREG(st.st_mode) and entry.name.endswith(".md"):
            total += 1
    return total


def _dedup_projects(project_dirs: Sequence[Path] | None) -> tuple[Path, ...] | None:
    if project_dirs is None:
        return None
    if isinstance(project_dirs, (str, bytes)) or not isinstance(project_dirs, Sequence):
        raise TypeError("project_dirs must be a sequence of Path")
    if any(not isinstance(item, Path) for item in project_dirs):
        raise TypeError("project_dirs entries must be Path")
    return tuple(dict.fromkeys(project_dirs))


def _list_answer(items: list[dict[str, object]], missing: set[str], ok: bool) -> dict[str, object]:
    if not ok and missing:
        reason = "unreadable" if "unreadable" in missing else "not-looked-at"
        return {"value": None, "strength": "unknown", "reason": reason}
    ans: dict[str, object] = {
        "value": items,
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial" if missing else "complete",
    }
    if missing:
        ans["missing"] = sorted(missing)
    return ans


def read_antigravity_cli_connections(
    *,
    global_mcp_path: Path,
    global_hooks_path: Path,
    global_plugins_dir: Path | None = None,
    project_dirs: Sequence[Path] | None = None,
    max_bytes: int = MAX_FILE_BYTES,
) -> dict[str, dict[str, object]]:
    """Read Antigravity CLI tool servers, hooks, plugins, and MCP header credential counts."""
    if not isinstance(global_mcp_path, Path) or not isinstance(global_hooks_path, Path):
        raise TypeError("global_mcp_path and global_hooks_path must be Path")
    if global_plugins_dir is not None and not isinstance(global_plugins_dir, Path):
        raise TypeError("global_plugins_dir must be a Path or None")
    projects = _dedup_projects(project_dirs)

    servers: list[dict[str, object]] = []
    hook_counts: Counter[tuple[str, str]] = Counter()
    in_settings: list[dict[str, object]] = []
    provides = {"skills": 0, "subagents": 0, "commands": 0, "tool_servers": 0, "hooks": 0}
    plugin_count = 0
    plug_num = 0
    s_miss, h_miss, p_miss, c_miss = (set[str]() for _ in range(4))
    s_ok = h_ok = p_ok = c_ok = False

    def ingest_mcp(path: Path, *, scope: str, source: str, project: str | None, is_plugin: bool) -> None:
        nonlocal plug_num, s_ok, c_ok
        st, items = read_json_file(path, _parse_mcp_file, max_bytes=max_bytes)
        if st == "unreadable":
            s_miss.add("unreadable")
            c_miss.add("unreadable")
            if is_plugin:
                p_miss.add("unreadable")
            return
        s_ok = c_ok = True
        hdr_cnt = 0
        for name, (tr, enabled, has_hdr, opaque_cred, complete) in items or ():
            if not complete:
                s_miss.add("unreadable")
            if opaque_cred:
                c_miss.add("cannot-be-known-from-disk")
            if is_plugin:
                plug_num += 1
                provides["tool_servers"] += 1
                name = f"plugin-defined-{plug_num}"  # plugin servers follow the known-marketplace rule, unchanged
            elif name is None:
                s_miss.add("unreadable")  # a name the record cannot carry: left out, as #85 does for Codex
                hdr_cnt += int(has_hdr)
                continue
            en = "yes" if enabled else "no"
            servers.append({"name": name, "scope": scope, "source": source, "transport": tr, "enabled": en})
            hdr_cnt += int(has_hdr)
        if hdr_cnt:
            entry: dict[str, object] = {"kind": "token-shaped-in-settings", "count": hdr_cnt, "scope": scope}
            if project is not None:
                entry["project"] = project
            in_settings.append(entry)

    def ingest_hooks(path: Path, *, source: str, is_plugin: bool) -> None:
        nonlocal h_ok
        st, cnts = read_json_file(path, _parse_hooks_file, max_bytes=max_bytes)
        if st == "unreadable":
            h_miss.add("unreadable")
            if is_plugin:
                p_miss.add("unreadable")
            return
        h_ok = True
        if cnts:
            for ev, cnt in cnts.items():
                hook_counts[(ev, source)] += cnt
                if is_plugin:
                    provides["hooks"] += cnt

    def add_all(gaps: set[str]) -> None:
        for bucket in (p_miss, s_miss, h_miss, c_miss):
            bucket.update(gaps)

    def ingest_plugins_dir(pdir: Path, *, scope: str, project: str | None) -> None:
        nonlocal plugin_count, p_ok
        local_miss: set[str] = set()
        entries, absent = _safe_iter_dir(pdir, local_miss)
        if local_miss:
            add_all(local_miss)
        if absent or entries is None:
            p_ok = p_ok or absent
            return
        p_ok = True
        for entry, est in entries:
            if stat.S_ISLNK(est.st_mode):
                add_all({"not-looked-at"})
                continue
            if not stat.S_ISDIR(est.st_mode):
                continue
            plugin_count += 1
            provides["skills"] += _count_component(entry, "skills", is_skill=True, missing=p_miss)
            provides["subagents"] += _count_component(entry, "agents", is_skill=False, missing=p_miss)
            provides["commands"] += _count_component(entry, "commands", is_skill=False, missing=p_miss)
            ingest_mcp(entry / "mcp_config.json", scope=scope, source="plugin", project=project, is_plugin=True)
            ingest_hooks(entry / "hooks.json", source="plugin", is_plugin=True)

    ingest_mcp(global_mcp_path, scope="user", source="user-config", project=None, is_plugin=False)
    ingest_hooks(global_hooks_path, source="user-settings", is_plugin=False)
    if projects is None:
        add_all({"not-looked-at"})
    else:
        for idx, ws in enumerate(projects, start=1):
            mcp_p = ws / ".agents" / "mcp_config.json"
            ingest_mcp(mcp_p, scope="project", source="project-config", project=f"p{idx}", is_plugin=False)
            ingest_hooks(ws / ".agents" / "hooks.json", source="project-settings", is_plugin=False)

    if global_plugins_dir is None:
        add_all({"not-looked-at"})
    else:
        ingest_plugins_dir(global_plugins_dir, scope="user", project=None)
    if projects is not None:
        for idx, ws in enumerate(projects, start=1):
            ingest_plugins_dir(ws / ".agents" / "plugins", scope="project", project=f"p{idx}")

    hooks_list = [{"event": ev, "source": src, "count": cnt} for (ev, src), cnt in sorted(hook_counts.items())]
    if not p_ok and p_miss:
        p_reason = "unreadable" if "unreadable" in p_miss else "not-looked-at"
        plugins_ans: dict[str, object] = {"value": None, "strength": "unknown", "reason": p_reason}
    else:
        plugins_ans = {
            "value": {"count": plugin_count, "known_marketplace": 0, "provides": provides},
            "strength": "exact",
            "basis": ["settings-file"],
        }
        if p_miss:
            plugins_ans["coverage"] = "partial"
            plugins_ans["missing"] = sorted(p_miss)

    return {
        "connections.tool_servers": _list_answer(servers, s_miss, s_ok),
        "connections.hooks": _list_answer(hooks_list, h_miss, h_ok),
        "connections.plugins": plugins_ans,
        "credentials.in_settings": _list_answer(in_settings, c_miss, c_ok),
    }

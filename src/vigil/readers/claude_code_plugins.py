"""Zero-buffer Claude Code plugin reader and shared MCP/hook streaming helpers.

Locations & keys (docs/claims.md K19-K23, 2026-12-03 rulings): `~/.claude/plugins/installed_plugins.json`
matched against `cache/<marketplace>/<plugin>/<version>`; `known_marketplaces.json` matched by BOTH name
and recorded source (`claude-plugins-official`, `github`, `anthropics/claude-plugins-official`); enabled
plugin `skills/<name>/SKILL.md`, `agents/*.md`, `commands/*.md`, `hooks/hooks.json`, `.mcp.json`, and
`.claude-plugin/plugin.json` `mcpServers` (only a server named after its plugin keeps its real name from
a known marketplace; all others use a placeholder).
"""

from __future__ import annotations

import stat
from collections import Counter
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from vigil.readers._json_stream import MAX_FILE_BYTES, UNKNOWN_KEY, BadJson, JsonStream, read_json_file
from vigil.readers._toml_stream import _SECRET_LIKE, _SERVER_NAME, _SERVER_NAME_LIMIT

_HOOK_EVENTS = {
    "SessionStart": "session-start",
    "UserPromptSubmit": "prompt-submit",
    "PreToolUse": "before-tool-use",
    "PostToolUse": "after-tool-use",
    "Stop": "stop",
    "PreCompact": "before-compaction",
    "Notification": "notify",
}
_TRANSPORTS = {
    "stdio": "stdio",
    "http": "streamable-http",
    "streamable-http": "streamable-http",
    "sse": "http-sse",
    "http-sse": "http-sse",
}
_SCOPES = ("managed", "user", "user-local", "project", "local")
_KNOWN_MKTS = {"claude-plugins-official": ("github", "anthropics/claude-plugins-official")}
_Server = tuple[str | None, str, bool]


@dataclass(frozen=True)
class PluginIndex:
    """Installed plugin entries and verified marketplace trust from Claude Code's plugins folder."""

    installed: tuple[tuple[str, str, Path], ...]
    known_marketplaces: frozenset[str]
    plugin_missing: frozenset[str]
    server_missing: frozenset[str]
    hook_missing: frozenset[str]
    installed_unreadable: bool


@dataclass(frozen=True)
class PluginSummary:
    """Aggregated counts, tool servers, hooks, and gaps for enabled Claude Code plugins."""

    count: int
    known_marketplace: int
    provides: dict[str, int]
    servers: tuple[dict[str, object], ...]
    hooks: Counter[str]
    plugin_missing: frozenset[str]
    server_missing: frozenset[str]
    hook_missing: frozenset[str]


def _scan_server(stream: JsonStream, depth: int) -> tuple[str, bool]:
    tr: str | None = None
    has_cmd = disabled = False

    def on_f(k: str | object, _ln: int) -> None:
        nonlocal tr, has_cmd, disabled
        if k == "type":
            stream.ws()
            raw = stream.match_string(_TRANSPORTS.keys())
            tr = _TRANSPORTS[raw] if isinstance(raw, str) else "other"
        elif k == "disabled":
            disabled = stream.read_bool()
        else:
            has_cmd = has_cmd or k == "command"
            stream.skip_value(depth + 1)

    stream.scan_object(("type", "disabled", "command"), on_f)
    return (tr if tr is not None else ("stdio" if has_cmd else "other"), not disabled)


def server_name(name: str | None) -> str | None:
    """A configured tool-server name the record can carry (owner, 2026-12-04), by the rule #85 set for Codex: name
    characters only, at most 120, and not shaped like a secret. Anything else is None."""
    if name is None or not _SERVER_NAME.fullmatch(name) or _SECRET_LIKE.search(name):
        return None
    return name


def scan_mcp_map(stream: JsonStream, depth: int, declared: Collection[str], *, named: bool = False) -> list[_Server]:
    """Stream an `mcpServers` map into (name_or_none, transport, enabled) tuples: with named, each server's own key
    checked by server_name; otherwise only a declared name."""
    out: list[_Server] = []
    if named:
        stream.scan_named_object(
            _SERVER_NAME_LIMIT, lambda name, _ln: out.append((server_name(name), *_scan_server(stream, depth + 1)))
        )
        return out
    stream.scan_object(
        declared,
        lambda name, _ln: out.append((name if isinstance(name, str) else None, *_scan_server(stream, depth + 1))),
    )
    return out


def parse_mcp_stream(
    stream: JsonStream, *, allow_flat: bool, declared: Collection[str], named: bool = False
) -> list[_Server]:
    """Stream an MCP JSON document, supporting top-level `mcpServers` and optional flat plugin format."""
    out: list[_Server] = []
    root_keys = ("mcpServers", *declared) if allow_flat else ("mcpServers",)

    def on_root(k: str | object, _ln: int) -> None:
        if k == "mcpServers":
            out.extend(scan_mcp_map(stream, 1, declared, named=named))
        elif allow_flat and stream.ws() == 123:
            out.append((k if isinstance(k, str) else None, *_scan_server(stream, 1)))
        elif isinstance(k, str):
            raise BadJson  # A declared server that is not a map.
        else:
            stream.skip_value(1)

    stream.scan_object(root_keys, on_root)
    return out


def _scan_hook_list(stream: JsonStream, depth: int) -> int:
    total = 0

    def on_group() -> None:
        nonlocal total
        saw, inner = False, 0

        def on_h() -> None:
            nonlocal inner
            stream.scan_object((), lambda _hk, _hln: stream.skip_value(depth + 3))
            inner += 1

        def on_f(k: str | object, _ln: int) -> None:
            nonlocal saw
            if k == "hooks":
                saw = True
                stream.scan_array(on_h)
            else:
                stream.skip_value(depth + 2)

        stream.scan_object(("hooks",), on_f)
        total += inner if saw else 1

    stream.scan_array(on_group)
    return total


def scan_hooks_map(stream: JsonStream, depth: int) -> Counter[str]:
    """Stream a Claude Code `hooks` object into Vigil hook-event handler counts."""
    counts: Counter[str] = Counter()

    def on_ev(name: str | object, _ln: int) -> None:
        n = _scan_hook_list(stream, depth + 1)
        if n > 0:
            counts[_HOOK_EVENTS[name] if isinstance(name, str) else "other"] += n

    stream.scan_object(_HOOK_EVENTS.keys(), on_ev)
    return counts


def _parse_mkts(stream: JsonStream) -> set[str]:
    known: set[str] = set()

    def on_mkt(name: str | object, _ln: int) -> None:
        if not isinstance(name, str):
            stream.skip_value(1)
            return
        exp_kind, exp_repo = _KNOWN_MKTS[name]
        kind = repo = UNKNOWN_KEY

        def on_src(sk: str | object, _sln: int) -> None:
            nonlocal kind, repo
            if sk == "source":
                stream.ws()
                kind = stream.match_string((exp_kind,))
            elif sk == "repo":
                stream.ws()
                repo = stream.match_string((exp_repo,))
            else:
                stream.skip_value(3)

        stream.scan_object(
            ("source",),
            lambda mk, _ml: stream.scan_object(("source", "repo"), on_src) if mk == "source" else stream.skip_value(2),
        )
        if kind == exp_kind and repo == exp_repo:
            known.add(name)

    stream.scan_object(_KNOWN_MKTS.keys(), on_mkt)
    return known


def _iter_safe_dir(folder: Path, gaps: set[str]) -> list[tuple[Path, int]]:
    try:
        st = folder.lstat()
    except FileNotFoundError:
        return []
    except OSError:
        gaps.add("unreadable")
        return []
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        gaps.add("not-looked-at" if stat.S_ISLNK(st.st_mode) else "unreadable")
        return []
    try:
        entries = sorted(folder.iterdir())
    except OSError:
        gaps.add("unreadable")
        return []
    out: list[tuple[Path, int]] = []
    for entry in entries:
        try:
            est = entry.lstat()
        except OSError:
            gaps.add("unreadable")
            continue
        if stat.S_ISLNK(est.st_mode):
            gaps.add("not-looked-at")
        else:
            out.append((entry, est.st_mode))
    return out


def _discover_cache(plugins_dir: Path) -> tuple[dict[str, dict[str, Path]], set[str]]:
    by_id: dict[str, dict[str, Path]] = {}
    gaps: set[str] = set()

    def subdirs(folder: Path) -> list[Path]:
        return [e for e, m in _iter_safe_dir(folder, gaps) if stat.S_ISDIR(m)]

    for mkt_dir in subdirs(plugins_dir / "cache"):
        for plug_dir in subdirs(mkt_dir):
            pid = f"{plug_dir.name}@{mkt_dir.name}"
            for ver_dir in subdirs(plug_dir):
                by_id.setdefault(pid, {})[str(ver_dir)] = ver_dir
    return by_id, gaps


def _parse_installed(
    stream: JsonStream, cached: dict[str, dict[str, Path]]
) -> tuple[list[tuple[str, str, Path]], bool]:
    out: list[tuple[str, str, Path]] = []
    uncached = False

    def read_one(paths: dict[str, Path]) -> tuple[str, Path | None]:
        scope, matched = "user", None

        def on_f(k: str | object, _ln: int) -> None:
            nonlocal scope, matched
            if k == "scope":
                stream.ws()
                val = stream.match_string(_SCOPES)
                scope = val if isinstance(val, str) else "user"
            elif k == "installPath":
                stream.ws()
                val = stream.match_string(paths.keys())
                if isinstance(val, str):
                    matched = paths[val]
            else:
                stream.skip_value(3)

        stream.scan_object(("scope", "installPath"), on_f)
        return scope, matched

    def on_plugin(pid: str | object, _ln: int) -> None:
        nonlocal uncached
        if not isinstance(pid, str):
            uncached = True
            stream.skip_value(2)
            return
        paths = cached[pid]
        first: tuple[str, Path | None] | None = None

        def on_item() -> None:
            nonlocal first
            item = read_one(paths)
            first = item if first is None else first

        if stream.ws() == 91:
            stream.scan_array(on_item)
        else:
            first = read_one(paths)
        if first is not None and first[1] is not None:
            out.append((pid, first[0], first[1]))
        else:
            uncached = True

    stream.scan_object(
        ("plugins",),
        lambda k, _l: stream.scan_object(cached.keys(), on_plugin) if k == "plugins" else stream.skip_value(1),
    )
    return out, uncached


def _parse_plugin_hooks(stream: JsonStream) -> Counter[str]:
    counts: Counter[str] = Counter()

    def on_root(k: str | object, _ln: int) -> None:
        if k == "hooks":
            if stream.ws() != 123:
                raise BadJson  # Not a map of events: the file's hooks cannot be counted.
            counts.update(scan_hooks_map(stream, 1))
        elif stream.ws() == 91:
            n = _scan_hook_list(stream, 1)
            if n > 0:
                counts[_HOOK_EVENTS[k] if isinstance(k, str) else "other"] += n
        elif isinstance(k, str):
            raise BadJson  # A hook event that is not a list.
        else:
            stream.skip_value(1)

    stream.scan_object(("hooks", *_HOOK_EVENTS.keys()), on_root)
    return counts


def _count_dir(folder: Path, gaps: set[str], *, skills: bool) -> int:
    total = 0
    for entry, mode in _iter_safe_dir(folder, gaps):
        if not skills:
            total += int(stat.S_ISREG(mode) and entry.name.endswith(".md"))
        elif stat.S_ISDIR(mode):
            try:
                sst = (entry / "SKILL.md").lstat()
            except FileNotFoundError:
                continue
            except OSError:
                gaps.add("unreadable")
                continue
            if stat.S_ISLNK(sst.st_mode):
                gaps.add("not-looked-at")
            elif stat.S_ISREG(sst.st_mode):
                total += 1
    return total


def load_claude_code_plugin_index(plugins_dir: Path, *, max_bytes: int = MAX_FILE_BYTES) -> PluginIndex:
    """Read Claude Code's installed plugins and verified known marketplaces without buffering input text."""
    if not isinstance(plugins_dir, Path):
        raise TypeError("plugins_dir must be a Path")
    cached, gaps = _discover_cache(plugins_dir)
    p_m, s_m, h_m = set(gaps), set(), set()
    ip_st, ip_res = read_json_file(
        plugins_dir / "installed_plugins.json", lambda s: _parse_installed(s, cached), max_bytes=max_bytes
    )
    km_st, km = read_json_file(plugins_dir / "known_marketplaces.json", _parse_mkts, max_bytes=max_bytes)
    if km_st == "unreadable":
        p_m.add("unreadable")
        s_m.add("unreadable")
    if ip_st == "unreadable":
        for m in (p_m, s_m, h_m):
            m.add("unreadable")
        return PluginIndex((), frozenset(km or ()), frozenset(p_m), frozenset(s_m), frozenset(h_m), True)
    installed = tuple(ip_res[0]) if ip_res is not None else ()
    extra = {"not-looked-at"} if ip_res is not None and ip_res[1] else set()
    return PluginIndex(
        installed, frozenset(km or ()), frozenset(p_m | extra), frozenset(s_m | extra), frozenset(h_m | extra), False
    )


def read_claude_code_plugins(
    index: PluginIndex, enabled_plugins: Mapping[str, bool], *, max_bytes: int = MAX_FILE_BYTES
) -> PluginSummary:
    """Count enabled plugins' components, tool servers, and hooks from a loaded PluginIndex."""
    if not isinstance(index, PluginIndex):
        raise TypeError("index must be a PluginIndex")
    p_m, s_m, h_m = set(index.plugin_missing), set(index.server_missing), set(index.hook_missing)
    count = known_count = repl_n = 0
    provides = {"skills": 0, "subagents": 0, "commands": 0, "tool_servers": 0, "hooks": 0}
    servers: list[dict[str, object]] = []
    hooks: Counter[str] = Counter()
    for pid, scope, inst in index.installed:
        if enabled_plugins.get(pid) is not True:
            continue
        count += 1
        plug_name, mkt = pid.rsplit("@", 1)
        is_known = mkt in index.known_marketplaces
        known_count += int(is_known)
        for sub, key in (("skills", "skills"), ("agents", "subagents"), ("commands", "commands")):
            provides[key] += _count_dir(inst / sub, p_m, skills=(key == "skills"))
        declared, seen_known = ((plug_name,) if is_known else ()), set()
        for mpath, flat in ((inst / ".mcp.json", True), (inst / ".claude-plugin" / "plugin.json", False)):
            ms, mlist = read_json_file(
                mpath, lambda s, f=flat, d=declared: parse_mcp_stream(s, allow_flat=f, declared=d), max_bytes=max_bytes
            )
            if ms == "unreadable":
                s_m.add("unreadable")
                p_m.add("unreadable")
            else:
                for sname, tr, en in mlist or ():
                    if sname is not None and sname in seen_known:
                        continue
                    if sname is not None:
                        seen_known.add(sname)
                    name = sname or f"plugin-defined-{(repl_n := repl_n + 1)}"
                    ev = "yes" if en else "no"
                    servers.append({"name": name, "scope": scope, "source": "plugin", "transport": tr, "enabled": ev})
                    provides["tool_servers"] += 1
        hs, hcnt = read_json_file(inst / "hooks" / "hooks.json", _parse_plugin_hooks, max_bytes=max_bytes)
        if hs == "unreadable":
            h_m.add("unreadable")
            p_m.add("unreadable")
        elif hcnt:
            hooks.update(hcnt)
            provides["hooks"] += sum(hcnt.values())
    return PluginSummary(
        count, known_count, provides, tuple(servers), hooks, frozenset(p_m), frozenset(s_m), frozenset(h_m)
    )


_POLICY_KEYS = (
    "permissions",
    "hooks",
    "enabledPlugins",
    "allowedMcpServers",
    "deniedMcpServers",
    "sandbox",
    "allowManagedPermissionRulesOnly",
    "allowManagedHooksOnly",
    "allowManagedMcpServersOnly",
    "disableBypassPermissionsMode",
)


def _scan_enabled_settings(stream: JsonStream, ids: Collection[str]) -> tuple[dict[str, bool], bool]:
    enabled: dict[str, bool] = {}
    has_policy = False

    def on_enabled(pid: str | object, _ln: int) -> None:
        if isinstance(pid, str):
            enabled[pid] = stream.read_bool()
        else:
            stream.skip_value(2)

    def on_root(k: str | object, _ln: int) -> None:
        nonlocal has_policy
        if isinstance(k, str):
            has_policy = True
        if k == "enabledPlugins":
            stream.scan_object(ids, on_enabled)
        else:
            stream.skip_value(1)

    stream.scan_object(_POLICY_KEYS, on_root)
    return enabled, has_policy


def read_claude_code_plugins_answer(
    *,
    plugins_dir: Path,
    user_settings_path: Path,
    managed_settings_path: Path | None = None,
    remote_settings_path: Path | None = None,
    project_dirs: Sequence[Path] | None = None,
    max_bytes: int = MAX_FILE_BYTES,
) -> dict[str, dict[str, object]]:
    """Read Claude Code's plugins into a `connections.plugins` record answer without buffering secrets."""
    if not isinstance(plugins_dir, Path) or not isinstance(user_settings_path, Path):
        raise TypeError("plugins_dir and user_settings_path must be Path")
    if managed_settings_path is not None and not isinstance(managed_settings_path, Path):
        raise TypeError("managed_settings_path must be a Path or None")
    if remote_settings_path is not None and not isinstance(remote_settings_path, Path):
        raise TypeError("remote_settings_path must be a Path or None")
    if project_dirs is not None and (
        isinstance(project_dirs, (str, bytes))
        or not isinstance(project_dirs, Sequence)
        or any(not isinstance(item, Path) for item in project_dirs)
    ):
        raise TypeError("project_dirs must be a sequence of Path instances or None")

    index = load_claude_code_plugin_index(plugins_dir, max_bytes=max_bytes)
    if index.installed_unreadable:
        return {"connections.plugins": {"value": None, "strength": "unknown", "reason": "unreadable"}}

    gaps: set[str] = set()
    enabled: dict[str, bool] = {}
    if index.installed:
        ids = tuple(pid for pid, _, _ in index.installed)

        def read_into(path: Path) -> tuple[dict[str, bool], bool]:
            st, res = read_json_file(path, lambda s: _scan_enabled_settings(s, ids), max_bytes=max_bytes)
            if st == "unreadable":
                gaps.add("unreadable")
                return {}, False
            return res if res is not None else ({}, False)

        enabled.update(read_into(user_settings_path)[0])
        if project_dirs is None:
            gaps.add("not-looked-at")
        else:
            for proj in dict.fromkeys(project_dirs):
                for rel in (".claude/settings.json", ".claude/settings.local.json"):
                    enabled.update(read_into(proj / rel)[0])

        remote_en, remote_policy = read_into(remote_settings_path) if remote_settings_path is not None else ({}, False)
        if remote_policy:
            enabled.update(remote_en)
        elif managed_settings_path is None:
            gaps.add("not-looked-at")
        else:
            enabled.update(read_into(managed_settings_path)[0])
            dropin_dir = managed_settings_path.parent / "managed-settings.d"
            for entry, mode in _iter_safe_dir(dropin_dir, gaps):
                if stat.S_ISREG(mode) and entry.name.endswith(".json") and not entry.name.startswith("."):
                    enabled.update(read_into(entry)[0])

    summary = read_claude_code_plugins(index, enabled, max_bytes=max_bytes)
    gaps |= set(summary.plugin_missing)
    answer: dict[str, object] = {
        "value": {
            "count": summary.count,
            "known_marketplace": summary.known_marketplace,
            "provides": summary.provides,
        },
        "strength": "exact",
        "basis": ["settings-file"],
    }
    if gaps:
        answer["coverage"] = "partial"
        answer["missing"] = sorted(gaps)
    return {"connections.plugins": answer}

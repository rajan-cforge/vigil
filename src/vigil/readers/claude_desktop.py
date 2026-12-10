"""Read Claude Desktop's tool servers, Code-session mode, bypass gate and remote control from caller-selected paths.

Sources: claims D1 (claude_desktop_config.json holds mcpServers; servers run with the user's permissions) and D4
(remote connectors are held in the Claude account), and the observation entries OBS-D1 to D11 in
research-plan-remaining.md (observed on the owner's Mac, names only; answers that rest on them are likely).

Files are streamed; no value is kept except a tool server's own name (the #85 rule), booleans and mode words.
Environment variable values, commands, arguments, paths and account ids are skipped.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from vigil.readers._json_stream import BadJson, JsonStream, read_json_file
from vigil.readers._toml_stream import _SERVER_NAME_LIMIT
from vigil.readers.claude_code_plugins import server_name

APP_RELPATH = Path("Library/Application Support/Claude")
CONFIG_NAME = "claude_desktop_config.json"
_MODES = {
    "default": "manual",
    "manual": "manual",
    "acceptEdits": "accept-edits",
    "plan": "plan",
    "auto": "auto",
    "dontAsk": "dont-ask",
    "bypassPermissions": "bypass",
}
_WIDEST_FIRST = ("bypass", "other", "auto", "dont-ask", "accept-edits", "manual", "plan")
"""A mode the reader does not know ranks just below bypass: it could be wider than any it knows."""
_CREDENTIAL_NAME = re.compile(r"(?i)key|token|secret|passw|auth|credential")
_PREFERENCE_KEYS = ("bypassPermissionsGateByAccount", "ccRemoteControlDefaultEnabled", "remoteControlStayReachable")
_PREFERENCE_KEYS += ("coworkBrowserToolsEnabled", "coworkScheduledTasksEnabled", "ccdScheduledTasksEnabled")
_PREFERENCE_KEYS += ("remoteControlPinnedFolders", "remoteChatFolderGrants")
_SWITCHES = ("connections.browser_tools", "connections.scheduled_tasks", "connections.remote_folders")
_BROWSER_WIDEST_FIRST = ("skip-approvals", "other", "auto", "manual")
"""Claims D5 names the browser modes Manual, Auto and Skip; a word the reader does not know ranks just below Skip."""


def default_claude_desktop_dir(home: Path) -> Path:
    """Claude Desktop's application folder for home (claims D1)."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return home / APP_RELPATH


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def _answer(
    value: object,
    strength: str = "exact",
    basis: str = "settings-file",
    missing: frozenset[str] | set[str] = frozenset(),
) -> dict[str, object]:
    found: dict[str, object] = {"value": value, "strength": strength, "basis": [basis]}
    if missing:
        found.update(coverage="partial", missing=sorted(missing))
    return found


class _Config:
    def __init__(self) -> None:
        self.servers: list[tuple[str | None, bool, bool]] = []  # name, has a command, enabled
        self.secret_names = 0
        self.gates: list[bool] = []
        self.relay: list[bool] = []
        self.browser_tools: list[bool] = []
        self.scheduled: list[bool] = []
        self.pinned: int | None = None
        self.granted: int | None = None


def _bool(stream: JsonStream) -> bool:
    if stream.ws() not in (116, 102):
        raise BadJson
    return stream.read_bool()


def _server(stream: JsonStream, config: _Config, name: str | None) -> None:
    command = False
    enabled = True

    def on_field(key: str | object, _line: int) -> None:
        nonlocal command, enabled
        if key == "env":
            stream.scan_named_object(_SERVER_NAME_LIMIT, on_env)
        elif key == "disabled":
            enabled = not _bool(stream)
        else:
            command = command or key == "command"
            stream.skip_value(3)

    def on_env(env_name: str | None, _line: int) -> None:
        config.secret_names += int(env_name is None or bool(_CREDENTIAL_NAME.search(env_name)))
        stream.skip_value(4)

    stream.scan_object(("env", "disabled", "command"), on_field)
    config.servers.append((name, command, enabled))


def _parse_config(stream: JsonStream) -> _Config:
    config = _Config()

    def on_root(key: str | object, _line: int) -> None:
        if key == "mcpServers":
            stream.scan_named_object(_SERVER_NAME_LIMIT, lambda name, _ln: _server(stream, config, server_name(name)))
        elif key == "preferences":
            stream.scan_object(_PREFERENCE_KEYS, on_preference)
        else:
            stream.skip_value(1)

    def on_preference(key: str | object, _line: int) -> None:
        if key == "bypassPermissionsGateByAccount":
            stream.scan_object((), lambda _account, _ln: config.gates.append(_bool(stream)))
        elif key in ("ccRemoteControlDefaultEnabled", "remoteControlStayReachable"):
            config.relay.append(_bool(stream))
        elif key == "coworkBrowserToolsEnabled":
            config.browser_tools.append(_bool(stream))
        elif key in ("coworkScheduledTasksEnabled", "ccdScheduledTasksEnabled"):
            config.scheduled.append(_bool(stream))
        elif key == "remoteControlPinnedFolders":
            config.pinned = _count(stream, 2)  # folder names are skipped: counts only (owner, 2026-12-09)
        elif key == "remoteChatFolderGrants":
            config.granted = 0
            stream.scan_object((), lambda _org, _ln: stream.scan_object(("folders",), on_grant))
        else:
            stream.skip_value(2)

    def on_grant(key: str | object, _line: int) -> None:
        if key == "folders":
            config.granted = (config.granted or 0) + _count(stream, 4)
        else:
            stream.skip_value(4)

    stream.scan_object(("mcpServers", "preferences"), on_root)
    return config


def _count(stream: JsonStream, depth: int) -> int:
    """The number of entries in a JSON array, each skipped unread."""
    seen = [0]

    def on_item() -> None:
        seen[0] += 1
        stream.skip_value(depth + 1)

    stream.scan_array(on_item)
    return seen[0]


def _browser_word(raw: str) -> str:
    word = raw.lower()
    if "skip" in word or "bypass" in word:
        return "skip-approvals"
    if "auto" in word:
        return "auto"
    return "manual" if word in ("manual", "ask", "default") else "other"


def _parse_session(stream: JsonStream) -> dict[str, object]:
    found: dict[str, object] = {}

    def on_root(key: str | object, _line: int) -> None:
        if key == "permissionMode" and stream.ws() == 34:
            raw = stream.match_string(tuple(_MODES))
            found["mode"] = _MODES.get(raw, "other") if isinstance(raw, str) else "other"
        elif key == "chromePermissionMode" and stream.ws() == 34:
            raw = stream.capture_string(_SERVER_NAME_LIMIT)
            found["browser"] = _browser_word(raw) if raw is not None else "other"
        elif key == "egressAllowedDomains":
            found["domains"] = _count(stream, 1)  # domain names are skipped: a count only (owner, 2026-12-09)
        else:
            stream.skip_value(1)

    stream.scan_object(("permissionMode", "chromePermissionMode", "egressAllowedDomains"), on_root)
    return found


def _sessions(sessions: Sequence[Path] | None) -> dict[str, dict[str, object]]:
    """Over the Code sessions (OBS-D11): the widest permissionMode, as Codex reports its widest observed mode; the
    widest browser mode; and the most network domains one session allows (owner, 2026-12-09)."""
    fields = ("permissions.agent.starting_mode", "permissions.agent.browser_mode", "permissions.agent.network_domains")
    if sessions is None:
        return {field: _unknown("not-looked-at") for field in fields}
    seen: dict[str, list[object]] = {"mode": [], "browser": [], "domains": []}
    gaps: set[str] = set()
    for path in sessions:
        status, found = read_json_file(path, _parse_session)
        if status == "unreadable":
            gaps.add("unreadable")
        for key, value in (found or {}).items():
            seen[key].append(value)
    empty = _unknown("unreadable" if gaps else "cannot-be-known-from-disk")
    answers: dict[str, dict[str, object]] = {field: dict(empty) for field in fields}
    if seen["mode"]:
        answers[fields[0]] = _answer(min(seen["mode"], key=_WIDEST_FIRST.index), "likely", missing=gaps)
        answers[fields[0]]["determined_by"] = "settings-file"
    if seen["browser"]:
        answers[fields[1]] = _answer(min(seen["browser"], key=_BROWSER_WIDEST_FIRST.index), "likely", missing=gaps)
    if seen["domains"]:
        answers[fields[2]] = _answer(max(seen["domains"]), "likely", missing=gaps)  # type: ignore[type-var]
    return answers


def _switch(values: list[bool]) -> dict[str, object]:
    if not values:
        return _unknown("cannot-be-known-from-disk")
    return _answer("yes" if any(values) else "no", "likely", "preferences-file")


def read_claude_desktop(
    app_dir: Path | None, *, sessions: Sequence[Path] | None = None
) -> dict[str, dict[str, object]]:
    """Return Claude Desktop's answers from its application folder and the Code-session files the caller lists."""
    answers: dict[str, dict[str, object]] = {
        "connections.account_connectors": _unknown("held-in-vendor-account"),
        **_sessions(sessions),
    }
    if app_dir is None:
        status, config = "not-looked-at", None
    else:
        status, config = read_json_file(app_dir / CONFIG_NAME, _parse_config)
    if status in ("unreadable", "not-looked-at") or (status != "missing" and config is None):
        reason = status if status == "not-looked-at" else "unreadable"
        for field in ("connections.tool_servers", "credentials.in_settings", "connections.remote_relay", *_SWITCHES):
            answers[field] = _unknown(reason)
        answers["permissions.agent.bypass_available"] = _unknown(reason)
        return answers
    config = config or _Config()
    gaps = {"held-in-vendor-account"} | (
        {"unreadable"} if any(name is None for name, _c, _e in config.servers) else set()
    )
    servers = [
        {
            "name": name,
            "scope": "user",
            "source": "user-config",
            "transport": "stdio" if command else "other",
            "enabled": "yes" if enabled else "no",
        }
        for name, command, enabled in config.servers
        if name is not None
    ]
    answers["connections.tool_servers"] = _answer(servers, missing=gaps)
    credentials = [{"kind": "token-shaped-in-settings", "count": config.secret_names, "scope": "user"}]
    answers["credentials.in_settings"] = _answer(credentials if config.secret_names else [], "likely") | {
        "coverage": "complete"  # a list answer always says how much of it was read
    }
    answers["permissions.agent.bypass_available"] = _switch(config.gates)
    answers["connections.remote_relay"] = _switch(config.relay)
    answers["connections.browser_tools"] = _switch(config.browser_tools)
    answers["connections.scheduled_tasks"] = _switch(config.scheduled)
    if config.pinned is None or config.granted is None:
        answers["connections.remote_folders"] = _unknown("cannot-be-known-from-disk")
    else:
        folders = {"pinned": config.pinned, "granted": config.granted}
        answers["connections.remote_folders"] = _answer(folders, "likely", "preferences-file")
    return answers

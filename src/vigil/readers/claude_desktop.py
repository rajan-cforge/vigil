"""Read Claude Desktop's tool servers, Code-session mode, bypass gate and remote control from caller-selected paths.

Sources: claims D1 (claude_desktop_config.json holds mcpServers; servers run with the user's permissions) and D4
(remote connectors are held in the Claude account), and the observation entries OBS-D1 to D11 in
research-plan-remaining.md (observed on the owner's Mac, names only; answers that rest on them are likely).

Files are streamed; no value is kept except a tool server's own name (the #85 rule), booleans and mode words.
Environment variable values, commands, arguments, paths and account ids are skipped.
"""

from __future__ import annotations

import os
import plistlib
import re
import stat
from collections.abc import Collection, Mapping, Sequence
from datetime import datetime
from pathlib import Path

from vigil.readers._common import _unknown, iso_from_epoch_ms, window_activity
from vigil.readers._json_stream import BadJson, JsonStream, read_json_file
from vigil.readers._toml_stream import _SERVER_NAME_LIMIT
from vigil.readers.claude_code import _DEFAULT_MODE_MAP
from vigil.readers.claude_code_plugins import server_name

APP_RELPATH = Path("Library/Application Support/Claude")
CONFIG_NAME = "claude_desktop_config.json"
_MODES = _DEFAULT_MODE_MAP
"""OBS-D13: the session permissionMode words are Claude Code's own, so its reader's mapping is used."""
_BROWSER_MODES = {"follow_a_plan": "manual", "skip_all_permission_checks": "skip-approvals"}
"""OBS-D12: the only chromePermissionMode words observed; any other word is other, never a substring guess."""
_BAD = object()
"""A selected session value of the wrong type: unreadable, never a count or an absence."""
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
        self.folders_bad = False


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
            config.folders_bad |= config.pinned is None
        elif key == "remoteChatFolderGrants":
            config.granted = 0
            stream.scan_object((), lambda _org, _ln: stream.scan_object(("folders",), on_grant))
        else:
            stream.skip_value(2)

    def on_grant(key: str | object, _line: int) -> None:
        if key == "folders":
            folders = _count(stream, 4)
            config.folders_bad |= folders is None
            config.granted = (config.granted or 0) + (folders or 0)
        else:
            stream.skip_value(4)

    stream.scan_object(("mcpServers", "preferences"), on_root)
    return config


def _count(stream: JsonStream, depth: int) -> int | None:
    """The number of entries in a JSON array of text, each skipped unread; None when an entry is not text."""
    seen = [0]
    text = [True]

    def on_item() -> None:
        seen[0] += 1
        text[0] = text[0] and stream.ws() == 34
        stream.skip_value(depth + 1)

    stream.scan_array(on_item)
    return seen[0] if text[0] else None


def _word(stream: JsonStream, words: Mapping[str, str]) -> object:
    """A mode word mapped exactly; another word is other; a value that is not text is _BAD."""
    if stream.ws() != 34:
        stream.skip_value(1)
        return _BAD
    raw = stream.match_string(tuple(words))
    return words.get(raw, "other") if isinstance(raw, str) else "other"


def _parse_session(stream: JsonStream) -> dict[str, object]:
    found: dict[str, object] = {}

    def on_root(key: str | object, _line: int) -> None:
        if key == "permissionMode":
            found["mode"] = _word(stream, _MODES)
        elif key == "chromePermissionMode":
            found["browser"] = _word(stream, _BROWSER_MODES)
        elif key == "egressAllowedDomains" and stream.ws() == 91:
            counted = _count(stream, 1)  # domain names are skipped: a count only (owner, 2026-12-09)
            found["domains"] = _BAD if counted is None else counted
        elif key == "egressAllowedDomains":
            stream.skip_value(1)
            found["domains"] = _BAD
        elif key in _TIMES:
            found[key] = _time(stream)
        else:
            stream.skip_value(1)

    stream.scan_object(("permissionMode", "chromePermissionMode", "egressAllowedDomains", *_TIMES), on_root)
    return found


_TIMES = ("createdAt", "lastActivityAt")
"""OBS-D22: each session file's own times, integers; read as milliseconds since the epoch (an Electron app's clock)."""
_Read = tuple[str, dict[str, object] | None]
_NUMBER_START = frozenset(b"-0123456789")


def _time(stream: JsonStream) -> object:
    """A session time as UTC text; a value that is not a whole number of milliseconds since 2001 is _BAD."""
    if stream.ws() not in _NUMBER_START:
        stream.skip_value(1)
        return _BAD
    value = stream.read_int()
    when = iso_from_epoch_ms(value) if value is not None else None
    return _BAD if when is None else when


def _sessions(reads: list[_Read] | None, listing_gaps: Collection[str] = ()) -> dict[str, dict[str, object]]:
    """Over the session files (OBS-D11, OBS-D12): the widest permissionMode, as Codex reports its widest observed mode;
    the widest browser mode; and the most network domains one session allows (owner, 2026-12-09). What the caller
    could not list, and a value of the wrong type, are gaps on the answers they touch."""
    fields = {
        "mode": "permissions.agent.starting_mode",
        "browser": "permissions.agent.browser_mode",
        "domains": "permissions.agent.network_domains",
    }
    if reads is None:
        return {field: _unknown("not-looked-at") for field in fields.values()}
    seen: dict[str, list] = {key: [] for key in fields}
    gaps: dict[str, set[str]] = {key: set(listing_gaps) for key in fields}
    for status, found in reads:
        for key in fields if status in ("unreadable", "not-looked-at") else ():
            gaps[key].add(status)
        for key, value in (found or {}).items():
            if key not in fields:
                continue
            if value is _BAD:
                gaps[key].add("unreadable")
            else:
                seen[key].append(value)
    answers: dict[str, dict[str, object]] = {}
    for key, field in fields.items():
        missing = gaps[key]
        if not seen[key]:
            reason = "unreadable" if "unreadable" in missing else min(missing, default="cannot-be-known-from-disk")
            answers[field] = _unknown(reason)
        elif key == "mode":
            answers[field] = _answer(min(seen[key], key=_WIDEST_FIRST.index), "likely", missing=missing)
            answers[field]["determined_by"] = "settings-file"
        elif key == "browser":
            answers[field] = _answer(min(seen[key], key=_BROWSER_WIDEST_FIRST.index), "likely", missing=missing)
        else:
            answers[field] = _answer(max(seen[key]), "likely", missing=missing)
    return answers


def _activity(reads: list[_Read] | None, listing_gaps: Collection[str], observed_at: datetime) -> dict[str, object]:
    """Activity from each session's two times (OBS-D17, OBS-D22): partial, as Desktop's chats are held in the account.
    Tool uses and credentials stay with Claude Code, whose transcripts the session's cliSessionId names."""
    shared = _unknown("shared-with-another-agent")
    answers: dict[str, object] = {"activity.tool_uses": shared, "credentials.used": shared}
    fields = ("activity.active_days", "run.last_active_at", "run.ever_used")
    if reads is None:
        return answers | {field: _unknown("not-looked-at") for field in fields}
    gaps, times, used = set(listing_gaps), [], False
    for status, found in reads:
        if status in ("unreadable", "not-looked-at"):
            gaps.add(status)
        used = used or found is not None
        for key in _TIMES:
            value = (found or {}).get(key)
            if value is _BAD:
                gaps.add("unreadable")
            elif isinstance(value, str):
                times.append(value)
    if not used and gaps:
        return answers | {field: _unknown("unreadable" if "unreadable" in gaps else min(gaps)) for field in fields}
    days, last = window_activity(times, observed_at)
    missing = gaps | {"held-in-vendor-account"}
    held = _unknown("held-in-vendor-account")
    no_last = _unknown("unreadable") if "unreadable" in gaps else held
    answers["activity.active_days"] = _answer(days, "likely", "transcript", missing)
    answers["run.last_active_at"] = _answer(last, "likely", "transcript", missing) if last else no_last
    answers["run.ever_used"] = _answer("yes", "likely", "transcript") if used else held
    return answers


def _switch(values: list[bool]) -> dict[str, object]:
    if not values:
        return _unknown("cannot-be-known-from-disk")
    return _answer("yes" if any(values) else "no", "likely", "preferences-file")


def _relay_channel(values: list[bool]) -> dict[str, object]:
    """The vendor relay's switch as a remote-control channel (owner, 2026-12-10)."""
    switch = _switch(values)
    if switch["strength"] == "unknown":
        return switch
    channel = {"channel": "vendor-relay", "enabled": switch["value"]}
    return {**switch, "value": [channel], "coverage": "complete"}


def read_claude_desktop(
    app_dir: Path | None,
    *,
    sessions: Sequence[Path] | None = None,
    session_gaps: Collection[str] = (),
    observed_at: datetime | None = None,
) -> dict[str, dict[str, object]]:
    """Return Claude Desktop's answers from its application folder and the session files the caller lists, with what
    the caller's listing could not cover; with the scan's clock, its activity too. Each session file is read once."""
    reads = None if sessions is None else [read_json_file(path, _parse_session) for path in sessions]
    answers: dict[str, dict[str, object]] = {
        "connections.account_connectors": _unknown("held-in-vendor-account"),
        **_sessions(reads, session_gaps),
    }
    if observed_at is not None:
        answers.update(_activity(reads, session_gaps, observed_at))
    if app_dir is None:
        status, config = "not-looked-at", None
    else:
        status, config = read_json_file(app_dir / CONFIG_NAME, _parse_config)
    if status in ("unreadable", "not-looked-at") or (status != "missing" and config is None):
        reason = status if status == "not-looked-at" else "unreadable"
        for field in ("connections.tool_servers", "credentials.in_settings", "connections.remote_control", *_SWITCHES):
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
    answers["connections.remote_control"] = _relay_channel(config.relay)
    answers["connections.browser_tools"] = _switch(config.browser_tools)
    answers["connections.scheduled_tasks"] = _switch(config.scheduled)
    if config.folders_bad:
        answers["connections.remote_folders"] = _unknown("unreadable")
    elif config.pinned is None or config.granted is None:
        answers["connections.remote_folders"] = _unknown("cannot-be-known-from-disk")
    else:
        folders = {"pinned": config.pinned, "granted": config.granted}
        answers["connections.remote_folders"] = _answer(folders, "likely", "preferences-file")
    return answers


APP_BEHAVIOR_KEYS = frozenset(
    {
        "disableAutoUpdates",
        "releaseChannel",
        "autoUpdaterEnforcementHours",
        "autoUpdaterIdleRestartHours",
        "installedUpdateEnforcementHours",
        "installedUpdateEnforcementEnabled",
        "updateViaUpdatesHost",
        "relaunchEnforcementHours",
        "configRecheckIntervalMinutes",
        "egressProxyUrl",
        "egressProxyPacUrl",
        "disableWslSessions",
        "claudeCodeProcessWrapperEnabled",
        "builtinBrowserClientCertificateHosts",
        "remoteFileDownloads",
        "organizationAnnouncement",
        "deploymentLogo",
        "disableConfigDeprecationWarnings",
        "sshHostProgramsPreinstalled",
    }
)
"""Claims MD1: the app-behaviour group on the vendor's MDM page ("Update keys and managed precedence", read
2026-12-14). A managed source that sets only these keys leaves the device's own configuration in force."""
_MAX_PLIST_BYTES = 1024 * 1024
_MANAGED = "permissions.agent.managed_settings"


def _managed_keys(path: Path) -> tuple[frozenset[str] | None, str | None]:
    """The top-level key names of one Managed Preferences file, or the gap; None, None when it is absent."""
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return None, None
    except OSError:
        return None, "unreadable"
    if stat.S_ISLNK(mode):
        return None, "not-looked-at"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb", buffering=0) as source:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None, "unreadable"
            data = source.read(_MAX_PLIST_BYTES + 1)
    except OSError:
        return None, "unreadable"
    if len(data) > _MAX_PLIST_BYTES:
        return None, "unreadable"
    try:
        document = plistlib.loads(data)
    except Exception:  # noqa: BLE001 - bad input never raises: any parse failure of a property list is unreadable.
        return None, "unreadable"
    if not isinstance(document, dict):
        return None, "unreadable"
    return frozenset(str(key) for key in document), None


def read_claude_desktop_managed(paths: Sequence[Path] | None) -> dict[str, dict[str, object]]:
    """Claims MD1: managed when either Managed Preferences file sets a key outside the app-behaviour group. Only key
    names are compared; no key or value is kept. A bootstrap server is not read, so no is partial."""
    if paths is None:
        return {_MANAGED: _unknown("not-looked-at")}
    if not isinstance(paths, (tuple, list)) or not all(isinstance(p, Path) and p.is_absolute() for p in paths):
        raise TypeError("paths must be absolute Paths")
    gaps: set[str] = set()
    managed = False
    for path in paths:
        keys, gap = _managed_keys(path)
        if gap:
            gaps.add(gap)
        managed = managed or bool(keys and keys - APP_BEHAVIOR_KEYS)
    answer: dict[str, object] = {"value": "yes", "strength": "exact", "basis": ["preferences-file"]}
    if managed:
        return {_MANAGED: answer | ({"coverage": "partial", "missing": sorted(gaps)} if gaps else {})}
    if gaps:
        return {_MANAGED: _unknown("unreadable" if "unreadable" in gaps else min(gaps))}
    return {_MANAGED: answer | {"value": "no", "coverage": "partial", "missing": ["not-looked-at"]}}

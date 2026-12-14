"""Read Gemini CLI settings, policies and local activity under claims G1 to G18."""

from __future__ import annotations

import hashlib
import tomllib
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from vigil.readers._common import WINDOW_DAYS, _evidence_file, _load_json_object, _parse_json_object, _unknown
from vigil.readers._rule_stream import classify_shell_rule_stream
from vigil.readers.claude_code_plugins import server_name
from vigil.readers.credentials import _file_metadata, _file_protection
from vigil.readers.credentials.identifiers import _read_text
from vigil.readers.rules import compute_widest_configured

_POLICY_SCOPE = Literal["user", "managed"]
_ANSWER = dict[str, object]
_MODES = {"default": "manual", "auto_edit": "accept-edits", "plan": "plan"}
_DECISIONS = {"allow": "allow", "deny": "deny", "ask_user": "ask"}
_SOURCES = {"managed": "managed", "user": "user-config", "project": "project-config"}
_HOOK_SOURCES = {"managed": "managed", "user": "user-settings", "project": "project-settings"}
_HOOKS = {
    "SessionStart": "session-start",
    "SessionEnd": "stop",
    "BeforeAgent": "prompt-submit",
    "AfterAgent": "stop",
    "BeforeTool": "before-tool-use",
    "AfterTool": "after-tool-use",
    "PreCompress": "before-compaction",
    "Notification": "notification",
}
_TOOL_KINDS = {
    "run_shell_command": "shell",
    "read_file": "file-read",
    "read_many_files": "file-read",
    "grep_search": "file-read",
    "glob": "file-read",
    "list_directory": "file-read",
    "write_file": "file-write",
    "replace": "file-edit",
    "web_fetch": "web-fetch",
    "google_web_search": "web-search",
    "invoke_agent": "subagent",
}
_TRANSPORTS = {"command": "stdio", "url": "http-sse", "httpUrl": "streamable-http"}
_AUTH_FILES = (Path(".gemini/oauth_creds.json"), Path(".gemini/mcp-oauth-tokens.json"))
_CRED_KEYS = {"api", "auth", "authorization", "credential", "key", "password", "secret", "token"}
_LIMIT = 4096
_MISSING = object()


class _Unreadable(ValueError):
    """A selected value did not have the documented type or vocabulary."""


def _answer(value: object, gaps: set[str], basis: str = "settings-file") -> _ANSWER:
    return {"value": value, "strength": "likely", "basis": [basis], "coverage": "partial", "missing": sorted(gaps)}


def _map(value: object) -> dict:
    if not isinstance(value, dict):
        raise _Unreadable
    return value


def _list(value: object) -> list:
    if not isinstance(value, list):
        raise _Unreadable
    return value


def _words(value: object) -> tuple[str, ...]:
    words = _list(value)
    if any(not isinstance(word, str) or not word.strip() for word in words):
        raise _Unreadable
    return tuple(words)


def _get(document: dict, section: str, name: str) -> object:
    return _map(document.get(section, {})).get(name, _MISSING)


def _boolean(value: object) -> bool:
    if type(value) is not bool:
        raise _Unreadable
    return value


def _json(path: Path) -> tuple[dict | None, str | None]:
    return _load_json_object(path.parent, Path(path.name))


@dataclass(frozen=True)
class _Layer:
    scope: str
    document: dict
    gap: str | None = None
    project: str | None = None


def _read_layer(scope: str, path: Path | None, home: Path) -> _Layer:
    if path is None:
        return _Layer(scope, {}, "not-looked-at")
    project = _evidence_file(path.parent.parent, home) if scope == "project" else None
    if scope == "project" and project is None:
        return _Layer(scope, {}, "not-looked-at")
    document, gap = _json(path)
    return _Layer(scope, document or {}, gap, project)


def _selected(layers: Sequence[_Layer], section: str, key: str) -> object:
    for layer in reversed(layers):
        if layer.gap:
            raise _Unreadable(layer.gap)
        try:
            value = _get(layer.document, section, key)
        except _Unreadable:
            raise _Unreadable("unreadable") from None
        if value is not _MISSING:
            return value
    return _MISSING


def _selection(layers: Sequence[_Layer], section: str, key: str, mapping: dict[str, str] | None = None) -> _ANSWER:
    try:
        value = _selected(layers, section, key)
        if value is _MISSING:
            return _answer("manual" if mapping is not None else "yes", {"not-looked-at"}, "vendor-documentation")
        if mapping is not None:
            if not isinstance(value, str) or value not in mapping:
                return _unknown({"unreadable"})
            return _answer(mapping[value], {"not-looked-at"})
        return _answer("no" if _boolean(value) else "yes", {"not-looked-at"})
    except _Unreadable as error:
        return _unknown({error.args[0]} if error.args else {"unreadable"})


def _sandbox_value(layers: Sequence[_Layer], section: str, key: str) -> tuple[object, set[str]]:
    try:
        return _selected(layers, section, key), set()
    except _Unreadable as error:
        return _MISSING, {error.args[0]}


def _sandbox(layers: Sequence[_Layer]) -> _ANSWER:
    full, full_gaps = _sandbox_value(layers, "tools", "sandbox")
    individual, individual_gaps = _sandbox_value(layers, "security", "toolSandboxing")
    gaps = full_gaps | individual_gaps | {"not-looked-at"}
    if (full is not _MISSING and not isinstance(full, (bool, str))) or (
        individual is not _MISSING and type(individual) is not bool
    ):
        gaps.add("unreadable")
    if "unreadable" in gaps:
        return _unknown(gaps)
    if full is True or full in ("docker", "podman", "sandbox-exec", "runsc"):
        return _answer("on", gaps)
    if individual is True:
        return _answer("some-sessions", gaps)
    if full is False and individual is False:
        return _answer("off", gaps)
    return _unknown(gaps)


@dataclass
class _Rules:
    counts: Counter[str] = field(default_factory=Counter)
    groups: Counter[str] = field(default_factory=Counter)

    def add(self, decision: str, group: str = "ungrouped") -> None:
        self.counts[decision] += 1
        if decision == "allow":
            self.groups[group] += 1

    def row(self, scope: str, project: str | None = None) -> dict[str, object]:
        result: dict[str, object] = {
            "scope": scope,
            **{name: self.counts[name] for name in ("allow", "ask", "deny")},
            "groups": dict(self.groups),
            "default_mode": "not-set",
        }
        if project is not None:
            result["project"] = project
        return result


def _tool_group(name: str) -> str:
    if name == "run_shell_command":
        return "unrestricted-shell"
    if name in _TOOL_KINDS:
        return "bare-tool-name"
    return "ungrouped"


def _settings_rules(document: dict, rules: _Rules) -> None:
    tools = _map(document.get("tools", {}))
    for name in _words(tools.get("allowed", [])):
        rules.add("allow", _tool_group(name))
    for _ in _words(tools.get("exclude", [])):
        rules.add("deny")


def _policy_rule(raw: object, rules: _Rules) -> None:
    rule = _map(raw)
    decision = rule.get("decision")
    if not isinstance(decision, str) or decision not in _DECISIONS:
        raise _Unreadable
    names = rule.get("toolName", [])
    names = (names,) if isinstance(names, str) else _words(names)
    prefixes = rule.get("commandPrefix", [])
    prefixes = (prefixes,) if isinstance(prefixes, str) else _words(prefixes)
    mcp = rule.get("mcpName")
    if mcp is not None and (not isinstance(mcp, str) or not mcp):
        raise _Unreadable
    if prefixes:
        for prefix in prefixes:
            rules.add(_DECISIONS[decision], classify_shell_rule_stream(iter(prefix + " *")))
    elif mcp is not None:
        rules.add(_DECISIONS[decision], "whole-tool-server" if not names or names == ("*",) else "narrow")
    else:
        constrained = any(key in rule for key in ("commandRegex", "argsPattern", "toolAnnotations"))
        for name in names or ("",):
            rules.add(_DECISIONS[decision], "ungrouped" if constrained else _tool_group(name))


def _policy_files(paths: Sequence[tuple[Path, _POLICY_SCOPE]] | None, gaps: set[str]) -> list[dict[str, object]]:
    scopes: dict[str, _Rules] = {}
    for path, scope in (paths or ())[:_LIMIT]:
        source, _, gap = _read_text(path.parent, Path(path.name))
        if source is None:
            if gap:
                gaps.add(gap)
            continue
        try:
            rules = scopes.setdefault(scope, _Rules())
            for item in _list(tomllib.loads(source).get("rule", [])):
                _policy_rule(item, rules)
        except (ValueError, RecursionError):
            gaps.add("unreadable")
    return [rules.row(scope) for scope, rules in scopes.items() if rules.counts]


def _transport(server: dict) -> str:
    active = []
    for key, label in _TRANSPORTS.items():
        if key in server:
            _require_string(server[key])
            active.append(label)
    if len(active) != 1:
        raise _Unreadable
    return active[0]


def _require_string(value: object) -> None:
    if not isinstance(value, str) or not value.strip():
        raise _Unreadable


def _server_credentials(server: dict) -> int:
    count = 0
    for section in ("env", "headers"):
        for key, value in _map(server.get(section, {})).items():
            if set(key.lower().replace("-", "_").split("_")) & _CRED_KEYS:
                _require_string(value)
                if not value.startswith("$"):
                    count += 1
    return count


def _hook_counts(document: dict, source: str, counts: Counter[tuple[str, str]]) -> None:
    for event, matchers in _map(document.get("hooks", {})).items():
        for matcher in _list(matchers):
            for hook in _list(_map(matcher).get("hooks", [])):
                _require_string(_map(hook).get("command"))
                counts[_HOOKS.get(event, "other"), source] += 1


@dataclass
class _Inventory:
    servers: dict[str, dict[str, object]] = field(default_factory=dict)
    credentials: Counter[tuple[str, str | None]] = field(default_factory=Counter)
    hooks: Counter[tuple[str, str]] = field(default_factory=Counter)
    rules: list[dict[str, object]] = field(default_factory=list)
    trusted: dict[str, tuple[str, str | None] | None] = field(default_factory=dict)
    allow: set[str] = field(default_factory=set)
    exclude: set[str] = field(default_factory=set)
    gaps: set[str] = field(default_factory=lambda: {"not-looked-at"})
    extensions: int = 0

    def document(self, layer: _Layer, *, extension: bool = False) -> None:
        if layer.gap:
            self.gaps.add(layer.gap)
        source = "plugin" if extension else _SOURCES[layer.scope]
        try:
            document = layer.document
            if not extension:
                mcp = _map(document.get("mcp", {}))
                self.allow.update(_words(mcp.get("allowed", [])))
                self.exclude.update(_words(mcp.get("excluded", [])))
            for key, raw in _map(document.get("mcpServers", {})).items():
                name = server_name(key)
                if name is None:
                    self.gaps.add("unreadable")
                    continue
                try:
                    server = _map(raw)
                    trust = not extension and _boolean(server.get("trust", False))
                    self.servers[name] = {
                        "name": name,
                        "scope": layer.scope,
                        "source": source,
                        "transport": _transport(server),
                        "enabled": "yes",
                    }
                    self.trusted[name] = (layer.scope, layer.project) if trust else None
                    self.credentials[layer.scope, layer.project] += _server_credentials(server)
                except _Unreadable:
                    self.gaps.add("unreadable")
                    self.servers.pop(name, None)
                    self.trusted.pop(name, None)
        except _Unreadable:
            self.gaps.add("unreadable")
        if not extension:
            self.permissions(layer)

    def permissions(self, layer: _Layer) -> None:
        rules = _Rules()
        try:
            _settings_rules(layer.document, rules)
            _hook_counts(layer.document, _HOOK_SOURCES[layer.scope], self.hooks)
        except _Unreadable:
            self.gaps.add("unreadable")
        if rules.counts:
            self.rules.append(rules.row(layer.scope, layer.project))

    def load_extensions(self, paths: Sequence[Path] | None) -> None:
        for path in (paths or ())[:_LIMIT]:
            document, gap = _json(path)
            if document is None:
                self.gaps.add(gap or "not-looked-at")
                continue
            self.extensions += 1
            self.document(_Layer("user", document), extension=True)
            hooks, gap = _json(path.parent / "hooks" / "hooks.json")
            if gap:
                self.gaps.add(gap)
            try:
                _hook_counts(hooks or {}, "plugin", self.hooks)
            except _Unreadable:
                self.gaps.add("unreadable")

    def answers(self) -> dict[str, _ANSWER]:
        trusted: dict[tuple[str, str | None], list[str]] = {}
        for name, server in self.servers.items():
            disabled = name in self.exclude or (bool(self.allow) and name not in self.allow)
            if disabled:
                server["enabled"] = "no"
            if not disabled and (scope := self.trusted[name]) is not None:
                trusted.setdefault(scope, []).append(name)
        for scope, names in trusted.items():
            counts = Counter({"allow": len(names)})
            groups = Counter({"whole-tool-server": len(names)})
            row = _Rules(counts, groups).row(*scope)
            row["rule_shapes"] = [
                {"list": "allow", "tool": "tool-server", "program": name, "wide": "no", "count": 1}
                for name in sorted(names)
            ]
            self.rules.append(row)
        credentials = []
        for (scope, project), count in self.credentials.items():
            if count:
                entry = {"kind": "token-shaped-in-settings", "count": count, "scope": scope}
                if project is not None:
                    entry["project"] = project
                credentials.append(entry)
        hooks = [
            {"event": event, "source": source, "count": count} for (event, source), count in sorted(self.hooks.items())
        ]
        unknown = _unknown(self.gaps)
        return {
            "permissions.agent.rule_sets": _answer(self.rules, self.gaps) if self.rules else dict(unknown),
            "permissions.agent.widest_configured": compute_widest_configured(
                self.rules,
                strengths=("likely",),
                basis=("settings-file",),
                coverage="partial",
                missing=sorted(self.gaps),
            )
            if self.rules
            else dict(unknown),
            "connections.tool_servers": _answer(list(self.servers.values()), self.gaps)
            if self.servers
            else dict(unknown),
            "connections.hooks": _answer(hooks, self.gaps) if hooks else dict(unknown),
            "connections.plugins": _answer({"count": self.extensions}, self.gaps) if self.extensions else dict(unknown),
            "credentials.in_settings": _answer(credentials, self.gaps) if credentials else dict(unknown),
        }


def _login_files(home: Path) -> _ANSWER:
    gaps = {"not-looked-at"}
    entries = []
    for relative in _AUTH_FILES:
        path = home / relative
        metadata, gap = _file_metadata(path)
        if gap:
            gaps.add(gap)
        if metadata is not None:
            entries.append(
                {
                    "kind": "agent-login-file",
                    "count": 1,
                    "protection": _file_protection(metadata),
                    "evidence": [{"file": f"~/{relative.as_posix()}"}],
                }
            )
    return _answer(entries, gaps, "file-metadata") if entries else _unknown(gaps)


def _utc_timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise _Unreadable
    time = datetime.fromisoformat(value)
    if time.tzinfo is None:
        raise _Unreadable
    return time.astimezone(UTC)


def _messages(path: Path, gaps: set[str]) -> Iterator[object]:
    if path.suffix == ".jsonl":
        source, _, gap = _read_text(path.parent, Path(path.name))
        if gap:
            gaps.add(gap)
        for line in (source or "").splitlines():
            if not line.strip():
                continue
            try:
                yield _parse_json_object(line)
            except (ValueError, RecursionError):
                gaps.add("unreadable")
        return
    document, gap = _json(path)
    if gap:
        gaps.add(gap)
    if document is not None:
        yield from _list(document.get("messages", []))


def _activity(paths: Sequence[Path] | None, observed: datetime | None) -> dict[str, _ANSWER]:
    gaps = {"not-looked-at"}  # G17: local retention and unvisited session locations leave gaps.
    days = set()
    uses: Counter[str] = Counter()
    seen: set[bytes] = set()
    latest = None
    if observed is not None and observed.tzinfo is not None:
        end = observed.astimezone(UTC)
        first = end.date() - timedelta(days=min(WINDOW_DAYS - 1, end.date().toordinal() - 1))
        for path in (paths or ())[:_LIMIT]:
            try:
                for item in _messages(path, gaps):
                    message = _map(item)
                    if message.get("type") not in ("user", "gemini"):
                        continue
                    time = _utc_timestamp(message.get("timestamp"))
                    if time > end:
                        raise _Unreadable
                    latest = time if latest is None else max(latest, time)
                    if time.date() < first:
                        continue
                    days.add(time.date())
                    if message.get("type") == "gemini":
                        for item in _list(message.get("toolCalls", [])):
                            call = _map(item)
                            uid, name = call.get("id"), call.get("name")
                            if not isinstance(uid, str) or not isinstance(name, str):
                                raise _Unreadable
                            digest = hashlib.sha256(uid.encode()).digest()
                            if digest in seen:
                                continue
                            if len(seen) >= _LIMIT:
                                break
                            seen.add(digest)
                            kind = "tool-server-call" if name.startswith("mcp_") else _TOOL_KINDS.get(name, "other")
                            uses[kind] += 1
            except (ValueError, OverflowError):
                gaps.add("unreadable")
    return {
        "activity.active_days": _answer(len(days), gaps, "transcript") if days else _unknown(gaps),
        "activity.tool_uses": _answer(dict(uses), gaps, "transcript") if uses else _unknown(gaps),
        "run.ever_used": _answer("yes", gaps, "transcript") if latest else _unknown(gaps),
        "run.last_active_at": _answer(latest.strftime("%Y-%m-%dT%H:%M:%SZ"), gaps, "transcript")
        if latest
        else _unknown(gaps),
    }


def _managed_settings(
    system: _Layer, policy_files: Sequence[tuple[Path, _POLICY_SCOPE]] | None, admin_gaps: set[str] | None
) -> _ANSWER:
    """PLAN item 4 (G1, G2, G11): managed when the system settings file holds a key or the admin policy folder holds a
    policy. System defaults rank below the user's file, so they manage nothing. An environment variable can move both
    system paths (G2) and is never read, so no is partial. A layer not read is unknown with its reason, never no."""
    gaps = set(admin_gaps) if admin_gaps is not None else {"not-looked-at"}
    if system.gap:
        gaps.add(system.gap)
    if system.document or any(scope == "managed" for _path, scope in policy_files or ()):
        answer: _ANSWER = {"value": "yes", "strength": "exact", "basis": ["settings-file"]}
        return answer | ({"coverage": "partial", "missing": sorted(gaps)} if gaps else {})
    if gaps:
        return _unknown("unreadable" if "unreadable" in gaps else min(gaps))
    return {
        "value": "no",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }


def read_gemini_cli(
    *,
    home: Path,
    user: Path | None = None,
    system: Path | None = None,
    system_defaults: Path | None = None,
    trusted_projects: Sequence[Path] | None = None,
    policy_files: Sequence[tuple[Path, _POLICY_SCOPE]] | None = None,
    extensions: Sequence[Path] | None = None,
    sessions: Sequence[Path] | None = None,
    observed_at: datetime | None = None,
    admin_policy_gaps: set[str] | None = None,
) -> dict[str, _ANSWER]:
    """Return reduced Gemini CLI answers from caller-selected settings, policies, manifests and sessions. Admin policy
    gaps are what the caller's listing of the admin policy folder could not cover; None when it was not listed."""
    # G1/G2/G12: system settings override the project and user. Environment and flags are never read.
    user_layer = _read_layer("user", user or home / ".gemini/settings.json", home)
    managed = _read_layer("managed", system, home)
    defaults = _read_layer("managed", system_defaults, home)
    projects = [_read_layer("project", path, home) for path in (trusted_projects or ())[:_LIMIT]]
    layers = [defaults, user_layer, *projects, managed]
    inventory = _Inventory()
    inventory.load_extensions(extensions)
    for layer in layers:
        inventory.document(layer)
    inventory.rules.extend(_policy_files(policy_files, inventory.gaps))
    return {
        **inventory.answers(),
        **_activity(sessions, observed_at),
        "permissions.agent.starting_mode": _selection(layers, "general", "defaultApprovalMode", _MODES),
        "permissions.agent.sandbox": _sandbox(layers),
        "permissions.agent.bypass_available": _selection(layers, "security", "disableYoloMode"),
        "permissions.agent.managed_settings": _managed_settings(managed, policy_files, admin_policy_gaps),
        "credentials.in_reach": _login_files(home),
    }

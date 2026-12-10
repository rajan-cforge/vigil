"""Codex CLI and ChatGPT Desktop settings evidence."""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Literal

from vigil.readers._common import _add_evidence, _evidence_file, _settings_home
from vigil.readers._toml_stream import _Fact, scan_toml
from vigil.readers.claude_code_transcripts import WINDOW_DAYS, _build_credentials_used
from vigil.readers.codex._activity import _window
from vigil.readers.codex._modes import _APPROVALS, _starting_mode, _vendor_inferred_bypass
from vigil.readers.codex._rules import _read_rules
from vigil.readers.codex._sessions import _Evidence, _session_evidence
from vigil.registry import Agent

_IDS = {"codex-cli": "chatgpt-desktop", "chatgpt-desktop": "codex-cli"}
_MODES = {"read-only": "read-only", "workspace-write": "workspace-write", "danger-full-access": "full-access"}
_PROFILES = {":read-only": "read-only", ":workspace": "workspace-write", ":danger-full-access": "full-access"}
_MCP = ("mcp_servers", "*")
_WORKSPACE_SANDBOX = ("sandbox_workspace_write",)
_NETWORK_ACCESS = (*_WORKSPACE_SANDBOX, "network_access")
_FIELDS = {
    ("sandbox_mode",): frozenset(_MODES),
    ("default_permissions",): frozenset(_PROFILES),
    _WORKSPACE_SANDBOX: frozenset(),
    _NETWORK_ACCESS: frozenset({True, False}),
    ("approval_policy",): frozenset(_APPROVALS),
    ("approval_policy", "granular"): frozenset(),
    ("profile",): frozenset(),
    ("projects",): frozenset(),
    ("projects", "*"): frozenset(),
    ("projects", "*", "trust_level"): frozenset({"trusted", "untrusted"}),
    ("mcp_servers",): frozenset(),
    _MCP: frozenset(),
    (*_MCP, "command"): frozenset(),
    (*_MCP, "url"): frozenset(),
    (*_MCP, "enabled"): frozenset({True, False}),
    (*_MCP, "oauth"): frozenset(),
    (*_MCP, "oauth", "client_secret"): frozenset(),
    (*_MCP, "env"): frozenset(),
    (*_MCP, "env", "*"): frozenset(),
    (*_MCP, "http_headers"): frozenset(),
    (*_MCP, "http_headers", "*"): frozenset(),
}
_Layer = tuple[Path | None, tuple[str | None, tuple[_Fact, ...]]]
_TRANSPORTS = (("command", "stdio"), ("url", "streamable-http"))
_CREDENTIAL_PARTS = frozenset({"key", "token", "secret", "password", "pass", "auth", "authorization", "credential"})


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def _answer(
    value: object, strength: str = "exact", basis: str = "settings-file", missing: set[str] | None = None
) -> dict[str, object]:
    answer = {"value": value, "strength": strength, "basis": [basis]}
    if missing:
        answer.update(coverage="partial", missing=sorted(missing))
    elif isinstance(value, (list, dict)):
        answer["coverage"] = "complete"
    return answer


def _reason(gaps: set[str]) -> str:
    return next(reason for reason in ("unreadable", "not-looked-at", "held-in-vendor-account") if reason in gaps)


def _activity_answers(evidence: _Evidence, strength: str, listed: bool) -> dict[str, dict[str, object]]:
    activity = evidence.activity
    # X15: ephemeral sessions create no day or tool record even when all supplied paths were read.
    gaps = evidence.gaps | activity.gaps | {"not-looked-at"}

    def summarize(value: object, missing: set[str]) -> dict[str, object]:
        if value:
            return _answer(value, strength, "transcript", missing=missing)
        reason = next(code for code in ("unreadable", "shared-with-another-agent", "not-looked-at") if code in missing)
        return _unknown(reason)

    tools, counts, bounds, credential_gaps = activity.counts(strength)
    credential_gaps.update(gaps)
    empty = listed and not evidence.used and not (evidence.gaps or activity.gaps)
    days_answer = _answer(0, "likely", "transcript", missing=gaps) if empty else summarize(len(activity.dates), gaps)
    tools_answer = (
        _answer({}, "likely", "transcript", missing=gaps) if empty else summarize(dict(sorted(tools.items())), gaps)
    )
    if empty:
        credentials = _answer([], "likely", "transcript", missing=credential_gaps)
        credentials["window_days"] = WINDOW_DAYS
    elif counts:
        credentials = _build_credentials_used(counts, bounds, credential_gaps)
    else:
        credentials = summarize(None, credential_gaps)
    return {
        "activity.active_days": days_answer,
        "activity.tool_uses": tools_answer,
        "run.last_active_at": summarize(activity.latest, gaps),
        "credentials.used": credentials,
    }


def _read(path: Path | None) -> tuple[str | None, tuple[_Fact, ...]]:
    if path is None:
        return "not-looked-at", ()
    status, facts = scan_toml(path, _FIELDS, key_parts=_CREDENTIAL_PARTS, server_names=True)
    return ("unreadable" if status == "unreadable" else None), facts


def _sandbox(layers: Sequence[_Layer], home: Path | None) -> dict[str, object]:
    for key, values in (("default_permissions", _PROFILES), ("sandbox_mode", _MODES)):
        for path, (gap, facts) in reversed(layers):
            if gap or path is None:
                return _unknown(gap or "not-looked-at")
            fact = next((item for item in facts if item.path == (key,)), None)
            if fact is None:
                continue
            if fact.form != "string" or (key == "sandbox_mode" and fact.value not in values):
                return _unknown("unreadable")
            if fact.value not in values:
                return _unknown("cannot-be-known-from-disk")
            answer = _answer(values[fact.value], "likely", missing={"not-looked-at", "held-in-vendor-account"})
            _add_evidence(answer, [(path, fact.line, None)], home)
            return answer
    # FX10 uses the wider documented sandbox default when the local settings omit it.
    return _answer(
        "workspace-write", "likely", "vendor-documentation", missing={"not-looked-at", "held-in-vendor-account"}
    )


def _sandbox_network(layers: Sequence[_Layer], sandbox: dict[str, object], home: Path | None) -> dict[str, object]:
    if sandbox["value"] != "workspace-write":
        return _unknown(str(sandbox.get("reason", "cannot-be-known-from-disk")))
    gaps = {"not-looked-at", "held-in-vendor-account"}
    for path, (gap, facts) in reversed(layers):
        if gap or path is None:
            return _unknown(gap or "not-looked-at")
        for fact in facts:
            if fact.path == _WORKSPACE_SANDBOX and fact.form != "header":
                return _unknown("not-looked-at" if fact.form == "table" else "unreadable")
            if fact.path == _NETWORK_ACCESS:
                if type(fact.value) is not bool:
                    return _unknown("unreadable")
                answer = _answer("allowed" if fact.value else "blocked", "likely", missing=gaps)
                _add_evidence(answer, [(path, fact.line, None)], home)
                return answer
    # X5 documents the default for the workspace-write sandbox.
    return _answer("blocked", "likely", "vendor-documentation", missing=gaps)


def _configured_mode(layers: Sequence[_Layer], sandbox: dict[str, object], home: Path | None) -> dict[str, object]:
    for index, (path, (gap, facts)) in enumerate(reversed(layers)):
        if gap or path is None:
            return _unknown(gap or "not-looked-at")
        for fact in facts:
            if fact.path[0] != "approval_policy":
                continue
            if fact.form in ("table", "header"):
                return _unknown("not-looked-at")
            if fact.form != "string":
                return _unknown("unreadable")
            if sandbox["value"] is None:
                return _unknown(sandbox["reason"])
            mode = _starting_mode(fact.value, sandbox["value"])
            if mode is None:
                return _unknown("cannot-be-known-from-disk")
            inferred = sandbox["basis"] == ["vendor-documentation"] or _vendor_inferred_bypass(
                fact.value, sandbox["value"]
            )
            basis = "vendor-documentation" if inferred else "settings-file"
            answer = _answer(mode, "likely", basis, missing={"not-looked-at", "held-in-vendor-account"})
            answer["determined_by"] = "managed-settings" if index == 0 else "settings-file"
            answer.update((key, value) for key, value in sandbox.items() if key == "evidence")
            _add_evidence(answer, [(path, fact.line, None)], home)
            return answer
    if sandbox["value"] is None:
        return _unknown(sandbox["reason"])
    # FX10 supplies the absent approval policy; X20 maps it with the resolved sandbox.
    answer = _answer(
        _starting_mode("on-request", sandbox["value"]),  # always mapped for a known sandbox
        "likely",
        "vendor-documentation",
        missing={"not-looked-at", "held-in-vendor-account"},
    )
    answer["determined_by"] = "built-in-default-for-version"
    answer.update((key, value) for key, value in sandbox.items() if key == "evidence")
    return answer


def _observed_mode(modes: set[str], gaps: set[str], strength: str, vendor_inferred_bypass: bool) -> dict[str, object]:
    if modes:
        if vendor_inferred_bypass:
            return _answer("bypass", "likely", "vendor-documentation", missing=gaps)
        # Auto explicitly permits workspace changes; dont-ask may have a read-only sandbox.
        order = ("bypass", "auto", "dont-ask", "manual")
        return _answer(
            min(modes, key=order.index), "likely" if len(modes) > 1 else strength, "transcript", missing=gaps
        )
    for reason in ("unreadable", "shared-with-another-agent", "not-looked-at"):
        if reason in gaps:
            return _unknown(reason)
    return _unknown("cannot-be-known-from-disk")


def _trust(gap: str | None, facts: tuple[_Fact, ...]) -> tuple[set[bytes], str | None]:
    if gap:
        return set(), gap
    trust = [fact for fact in facts if fact.path == ("projects", "*", "trust_level")]
    # An inline table may contain additional projects hidden from key selection.
    for fact in facts:
        if fact.path == ("projects",) and fact.form != "header":
            return set(), "not-looked-at" if fact.form == "table" else "unreadable"
    blocked = {fact.groups for fact in facts if fact.path == ("projects", "*") and fact.form != "header"}
    trusted = {fact.groups[0] for fact in trust if fact.value == "trusted" and fact.groups not in blocked}
    return trusted, "unreadable" if blocked or any(fact.value is None for fact in trust) else None


def _select_project_configs(
    candidates: Sequence[Path], trusted: set[bytes], trust_gap: str | None, home: Path | None
) -> tuple[list[Path], set[str]]:
    selected = []
    unseen = trusted.copy()
    gaps = {trust_gap} if trust_gap else set()
    for folder in dict.fromkeys(candidates):
        if _evidence_file(folder, home) is None:
            gaps.add("not-looked-at")
            continue
        fingerprint = hashlib.sha256(str(folder).encode()).digest()
        if fingerprint not in trusted:
            continue
        config = folder / ".codex/config.toml"
        try:
            if config.parent.resolve() != config.parent:
                gaps.add("not-looked-at")
                continue
        except (OSError, RuntimeError, ValueError):
            gaps.add("unreadable")
            continue
        unseen.discard(fingerprint)
        selected.append(config)
    if unseen:
        gaps.add("not-looked-at")
    return selected, gaps


def _project_rule_paths(paths: Sequence[Path], home: Path | None) -> list[tuple[Path, str]]:
    named = []
    for path in paths:
        folder = path.parent.parent if path.parent.name == ".codex" else path.parent
        if (label := _evidence_file(folder, home)) is not None:
            named.append((path, label))
    return named


def _inventory(
    layers: Sequence[tuple[str, tuple[str | None, tuple[_Fact, ...]]]], project_missing: set[str]
) -> tuple[dict[str, object], dict[str, object]]:
    gaps = {"held-in-vendor-account", *project_missing}
    credential_gaps = set()
    credentials: Counter[tuple[str, str | None]] = Counter()
    servers: list[dict[str, str]] = []
    project_number = 0
    for scope, (gap, facts) in layers:
        if scope == "project":
            project_number += 1
        project = f"p{project_number}" if scope == "project" else None
        if gap:
            gaps.add(gap)
        invalid_root = next((fact for fact in facts if fact.path == ("mcp_servers",) and fact.form != "header"), None)
        if invalid_root:
            gaps.add("not-looked-at" if invalid_root.form == "table" else "unreadable")
            continue
        blocked = {fact.groups[0] for fact in facts if fact.path == _MCP and fact.form != "header"}
        blocked_credentials = {
            (fact.groups[0], fact.path[-1])
            for fact in facts
            if fact.path[:2] == _MCP
            and fact.path[2:] in (("env",), ("http_headers",), ("oauth",))
            and fact.form != "header"
        }
        grouped: dict[bytes, dict[tuple[str, ...], _Fact]] = {}
        for fact in facts:
            if fact.path[:2] == _MCP:
                suffix = fact.path[2:]
                if suffix in (("env", "*"), ("http_headers", "*"), ("oauth", "client_secret")):
                    if fact.groups[0] in blocked or (fact.groups[0], suffix[0]) in blocked_credentials:
                        credential_gaps.add("unreadable")
                    elif fact.form != "string":
                        credential_gaps.add("unreadable")
                    elif suffix[0] == "oauth" or fact.key_has_marker:
                        credentials[scope, project] += 1
                    else:
                        credential_gaps.add("cannot-be-known-from-disk")
                if suffix in (("env",), ("http_headers",), ("oauth",)) and fact.form != "header":
                    credential_gaps.add("not-looked-at" if fact.form == "table" else "unreadable")
                grouped.setdefault(fact.groups[0], {})[suffix] = fact

        for group in grouped.values():
            declaration = group.get(())
            if declaration and declaration.form != "header":
                gaps.add("not-looked-at" if declaration.form == "table" else "unreadable")
                continue
            typed_transports = [(group[(key,)].form, label) for key, label in _TRANSPORTS if (key,) in group]
            enabled = group.get(("enabled",))
            if len(typed_transports) != 1 or typed_transports[0][0] != "string" or (enabled and enabled.value is None):
                gaps.add("unreadable")
                continue
            name = next(iter(group.values())).server_name
            if name is None:
                gaps.add("unreadable")
                continue
            servers.append(
                {
                    "name": name,
                    "scope": scope,
                    "source": {"user": "user-config", "project": "project-config", "managed": "managed"}[scope],
                    "transport": typed_transports[0][1],
                    "enabled": "no" if enabled and enabled.value is False else "yes",
                }
            )
    counts = []
    for (scope, project), count in credentials.items():
        entry = {"kind": "token-shaped-in-settings", "count": count, "scope": scope}
        if project is not None:
            entry["project"] = project
        counts.append(entry)
    credential_gaps.update(gaps)
    return (
        _answer(servers, missing=gaps) if servers else _unknown(_reason(gaps)),
        _answer(counts, "likely", missing=credential_gaps) if counts else _unknown(_reason(credential_gaps)),
    )


def read_codex(
    agent: Agent,
    *,
    user: Path | None = None,
    system: Path | None = None,
    managed: Path | None = None,
    legacy_managed: Path | None = None,
    profile: Path | None = None,
    trusted_projects: Sequence[Path] | None = None,
    project_dirs: Sequence[Path] | None = None,
    sessions: Sequence[Path] | None = None,
    observed_at: datetime | None = None,
    session_missing: Sequence[Literal["unreadable", "not-looked-at"]] = (),
    home: Path | None = None,
) -> dict[str, dict[str, object]]:
    """Return Codex settings and session answers, filtering discovered project folders by stored trust."""
    if agent.id not in _IDS:
        return {}
    user_layer = _read(user)
    known_home = home or (_settings_home(user, Path(".codex/config.toml")) if user is not None else None)
    trusted, trust_gap = _trust(*user_layer)
    trust_answer = (
        _unknown(trust_gap)
        if trust_gap and not trusted
        else _answer(len(trusted), missing={trust_gap} if trust_gap else None)
    )
    project_paths = list(trusted_projects or ())
    discovery_gaps = {"not-looked-at"} if trusted_projects is None else set()
    if project_dirs is not None:
        project_paths, discovery_gaps = _select_project_configs(project_dirs, trusted, trust_gap, known_home)
    projects = [_read(path) for path in project_paths]
    requirements_status = scan_toml(managed, {})[0] if managed is not None else "not-looked-at"
    legacy_status, legacy_facts = (
        scan_toml(legacy_managed, _FIELDS, key_parts=_CREDENTIAL_PARTS, server_names=True)
        if legacy_managed is not None
        else ("not-looked-at", ())
    )
    legacy = (legacy_status if legacy_status in ("unreadable", "not-looked-at") else None, legacy_facts)
    system_layer, profile_layer = _read(system), _read(profile)
    managed_gaps = {"held-in-vendor-account", "not-looked-at"}
    if "unreadable" in (requirements_status, legacy_status):
        managed_gaps.add("unreadable")
    # Existence of a readable requirements file is evidence even when its keys are opaque.
    if "read" in (requirements_status, legacy_status):
        management = _answer("yes", missing=managed_gaps)
    elif "unreadable" in managed_gaps:
        management = _unknown("unreadable")
    elif managed is None or legacy_managed is None:
        management = _unknown("not-looked-at")
    else:
        management = _answer("no", missing=managed_gaps)
    servers, credentials = _inventory(
        [
            ("managed", system_layer),
            ("managed", legacy),
            ("user", user_layer),
            ("user", profile_layer),
            *(("project", project) for project in projects),
        ],
        discovery_gaps,
    )
    project_gaps = {gap for gap, _ in projects if gap} | discovery_gaps
    project_answer = (
        _unknown("unreadable" if "unreadable" in project_gaps else "not-looked-at")
        if project_gaps and not projects
        else _answer(
            {"known": len(projects), "read": len(projects) - sum(gap is not None for gap, _ in projects)},
            missing=project_gaps,
        )
    )
    window = _window(observed_at)
    evidence = _session_evidence(agent.id, sessions, window)
    evidence.activity.gaps.update(session_missing)
    strength = "exact" if agent.id == "codex-cli" else "likely"
    # No selected profile in the readable supplied config is different from an unscanned selected profile.
    main_layers = (system_layer, user_layer, *projects, legacy)
    profile_layers = ((profile, profile_layer),)
    if profile is None:
        selected = next(
            (fact for _, facts in reversed(main_layers) for fact in facts if fact.path == ("profile",)), None
        )
        if selected is None:
            profile_layers = ()
        elif selected.form != "string":
            profile_layers = ((None, ("unreadable", ())),)
    layers = (
        (system, system_layer),
        (user, user_layer),
        *profile_layers,
        *zip(project_paths, projects, strict=True),
        (legacy_managed, legacy),
    )
    sandbox = _sandbox(layers, known_home)
    sandbox_network = _sandbox_network(layers, sandbox, known_home)
    starting = _configured_mode(layers, sandbox, known_home)
    if evidence.used or (sessions is not None and starting["value"] is None and evidence.gaps):
        starting = _observed_mode(
            evidence.modes, evidence.gaps | evidence.mode_gaps, strength, evidence.vendor_inferred_bypass
        )
    elif sessions is not None and starting["value"] is not None:
        starting["missing"] = sorted(set(starting["missing"]) | evidence.gaps)
    if evidence.sandboxes:
        mode = next(iter(evidence.sandboxes)) if len(evidence.sandboxes) == 1 else "some-sessions"
        sandbox = _answer(mode, strength, "transcript", missing=evidence.gaps)
    elif sessions is not None and evidence.gaps and sandbox["value"] is not None:
        sandbox["missing"] = sorted(set(sandbox["missing"]) | evidence.gaps)
    rule_paths = _project_rule_paths(project_paths, known_home)
    if len(rule_paths) != len(project_paths):
        discovery_gaps.add("not-looked-at")
    rule_sets, widest = _read_rules(user, system, legacy_managed, profile, rule_paths, discovery_gaps)
    return {
        **_activity_answers(evidence, strength, sessions is not None and window is not None),
        "permissions.agent.sandbox": sandbox,
        "permissions.agent.sandbox_network": sandbox_network,
        "permissions.agent.rule_sets": rule_sets,
        "permissions.agent.widest_configured": widest,
        "permissions.agent.starting_mode": starting,
        "permissions.agent.managed_settings": management,
        "permissions.agent.bypass_available": (
            _answer("yes", "likely", "vendor-documentation")
            if agent.id == "codex-cli"
            else _unknown("undocumented-by-vendor")
        ),
        "permissions.agent.bypass_previously_accepted": _unknown("cannot-be-known-from-disk"),
        "permissions.agent.shared_settings_with": _answer([_IDS[agent.id]], basis="registry"),
        "permissions.agent.trusted_projects": trust_answer,
        "permissions.agent.projects": project_answer,
        "connections.tool_servers": servers,
        "credentials.in_settings": credentials,
        "run.ever_used": _answer("yes", strength, "transcript")
        if evidence.used
        else _unknown(next(iter(evidence.gaps)) if len(evidence.gaps) == 1 else "cannot-be-known-from-disk"),
    }

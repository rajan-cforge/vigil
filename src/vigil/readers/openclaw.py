"""Read OpenClaw's local permissions and remote-access settings (R17 and the December 7 observation pass)."""

from __future__ import annotations

import ipaddress
from collections import Counter
from pathlib import Path

from vigil.readers._common import _SHELL_PROGRAMS, _load_json_object
from vigil.readers._rule_stream import classify_shell_rule_stream
from vigil.readers.rules import compute_widest_configured

_CONFIG = Path(".openclaw/openclaw.json")
_APPROVALS = Path(".openclaw/exec-approvals.json")
_SANDBOX = {"off": "off", "non-main": "some-sessions", "all": "on"}
_DM = {"pairing", "allowlist", "open", "disabled"}
_GROUP = {"allowlist", "open", "disabled"}
_BIND = {"loopback": "this-machine-only", "lan": "every-interface", "tailnet": "network-address"}
_AUTH = {"none", "token", "password", "trusted-proxy"}
_STRICTNESS = {"deny": 0, "allowlist": 1, "ask": 1, "auto": 2, "full": 3}
"""OpenClaw exec policy values, strictest first (exec-approvals docs; reviewer's addendum 2026-12-10): security is deny,
allowlist or full; tools.exec.mode adds ask and auto. The stricter of two layers wins."""
_AS_MODE = {"deny": "manual", "allowlist": "manual", "ask": "manual", "auto": "auto", "full": "bypass"}
"""full runs anything (bypass), auto is auto mode; the rest leave the allowlist to decide (deny allows nothing, so the
rules can only over-report)."""
_MISSING = object()


class _BadSetting(ValueError):
    """A selected settings field has the wrong type or an invalid value."""


def _object(value: object) -> dict:
    if not isinstance(value, dict):
        raise _BadSetting
    return value


def _section(parent: dict, key: str) -> dict:
    return _object(parent.get(key, {}))


def _choice(value: object, options: set[str]) -> str:
    if not isinstance(value, str) or value not in options:
        raise _BadSetting
    return value


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def _evidence(value: object, gaps: set[str]) -> dict[str, object]:
    return {
        "value": value,
        "strength": "likely",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": sorted(gaps),
    }


def _sandbox(document: dict) -> dict[str, object]:
    try:
        sandbox = _section(_section(_section(document, "agents"), "defaults"), "sandbox")
        mode = sandbox.get("mode", _MISSING)
        if mode is _MISSING:
            return _unknown("cannot-be-known-from-disk")
        return _evidence(_SANDBOX[_choice(mode, set(_SANDBOX))], {"not-looked-at"})
    except _BadSetting:
        return _unknown("unreadable")


def _per_agent_patterns(approvals: dict):
    for raw_agent in _section(approvals, "agents").values():
        allowlist = _object(raw_agent).get("allowlist", [])
        if not isinstance(allowlist, list):
            raise _BadSetting
        yield from allowlist


def _rules(document: dict | None, gap: str | None) -> tuple[dict, dict]:
    if document is None:
        unknown = _unknown(gap or "not-looked-at")
        return unknown, dict(unknown)
    groups: Counter[str] = Counter()
    shapes: Counter[tuple[str, str]] = Counter()
    gaps = {"not-looked-at"}  # Effective tool policy and elevated exec are separate from approval patterns (R17).
    try:
        for entry in _per_agent_patterns(document):
            pattern = _object(entry).get("pattern")
            if not isinstance(pattern, str) or not pattern.strip():
                raise _BadSetting
            name = pattern.rsplit("/", 1)[-1]
            program = name if name in _SHELL_PROGRAMS else "[other]"
            wide = "yes" if pattern.endswith("*") else "no"
            group = "ungrouped" if program == "[other]" else classify_shell_rule_stream(iter(f"{program} *"))
            groups[group] += 1
            shapes[program, wide] += 1
    except _BadSetting:
        unknown = _unknown("unreadable")
        return unknown, dict(unknown)
    sets = (
        [
            {
                "scope": "user",
                "allow": sum(groups.values()),
                "ask": 0,
                "deny": 0,
                "groups": dict(groups),
                "default_mode": "not-set",
                "rule_shapes": [
                    {"list": "allow", "tool": "shell", "program": program, "wide": wide, "count": count}
                    for (program, wide), count in sorted(shapes.items())
                ],
            }
        ]
        if groups
        else []
    )
    return _evidence(sets, gaps), compute_widest_configured(
        sets, strengths=("likely",), basis=("settings-file",), coverage="partial", missing=sorted(gaps)
    )


def _configured_secret(section: dict, key: str) -> bool:
    value = section.get(key, _MISSING)
    if value is _MISSING:
        return False
    if isinstance(value, str):
        return bool(value)
    if isinstance(value, dict):  # SecretRef: the credential may be outside the settings file.
        return False
    raise _BadSetting


def _telegram(document: dict) -> dict:
    return _section(_section(document, "channels"), "telegram")


def _remote(document: dict) -> dict[str, object]:
    try:
        telegram = _telegram(document)
        enabled = telegram.get("enabled", _MISSING)
        if enabled is _MISSING:
            return _unknown("not-looked-at")
        if type(enabled) is not bool:
            raise _BadSetting
        entry: dict[str, object] = {"channel": "telegram", "enabled": "yes" if enabled else "no"}
        if "dmPolicy" in telegram:
            entry["dm_policy"] = _choice(telegram["dmPolicy"], _DM)
        if "groupPolicy" in telegram:
            _choice(telegram["groupPolicy"], _GROUP)
        if "allowFrom" in telegram:
            senders = telegram["allowFrom"]
            if not isinstance(senders, list) or any(type(sender) not in (str, int) for sender in senders):
                raise _BadSetting
            entry["allowed_senders"] = len(senders)
        if _configured_secret(telegram, "botToken"):
            entry["credential_present"] = "yes"
        return _evidence([entry], {"not-looked-at"})
    except _BadSetting:
        return _unknown("unreadable")


def _credential_counts(config: dict | None, approvals: dict | None, file_gaps: set[str]) -> dict[str, object]:
    counts: Counter[str] = Counter()
    gaps = {*file_gaps, "not-looked-at"}  # External token references, environment and other OpenClaw stores.
    if config is not None:
        try:
            auth = _section(_section(config, "gateway"), "auth")
            telegram = _telegram(config)
            accounts = _section(telegram, "accounts")
            targets = [
                (auth, "token", "token-shaped-in-settings"),
                (auth, "password", "password-like-in-settings"),
                (telegram, "botToken", "token-shaped-in-settings"),
            ]
            targets.extend((_object(item), "botToken", "token-shaped-in-settings") for item in accounts.values())
            for source, key, kind in targets:
                counts[kind] += _configured_secret(source, key)
        except _BadSetting:
            gaps.add("unreadable")
    if approvals is not None:
        try:
            counts["token-shaped-in-settings"] += _configured_secret(_section(approvals, "socket"), "token")
        except _BadSetting:
            gaps.add("unreadable")
    entries = [{"kind": kind, "count": count, "scope": "user"} for kind, count in sorted(counts.items()) if count]
    if entries:
        return _evidence(entries, gaps)
    return _unknown("unreadable" if "unreadable" in gaps else "not-looked-at")


def _gateway_scope(gateway: dict) -> str | None:
    bind = _choice(gateway.get("bind", "loopback"), {*_BIND, "custom", "auto"})
    if bind != "custom":
        return _BIND.get(bind)
    address = gateway.get("customBindHost")
    if not isinstance(address, str):
        raise _BadSetting
    ip = ipaddress.ip_address(address)
    if ip.is_unspecified:
        return "every-interface"
    return "this-machine-only" if ip.is_loopback else "network-address"


def _gateway(document: dict) -> dict[str, object]:
    try:
        gateway = _section(document, "gateway")
        port = gateway.get("port", _MISSING)
        bound = _gateway_scope(gateway)
        auth = _section(gateway, "auth")
        if "mode" in auth:
            _choice(auth["mode"], _AUTH)
        if port is _MISSING or bound is None:
            return _unknown("not-looked-at")
        if type(port) is not int or not 1 <= port <= 65535:
            raise _BadSetting
        return _evidence([{"port": port, "bound": bound, "owner": "agent"}], {"not-looked-at"})
    except ValueError:
        return _unknown("unreadable")


class _Unset(Exception):
    """Neither exec layer sets a policy."""


def _word(value: object) -> str | None:
    if value is _MISSING:
        return None
    if not isinstance(value, str):
        raise _BadSetting
    if value not in _STRICTNESS:
        raise LookupError
    return value


def _stricter(*values: str | None) -> str:
    present = [value for value in values if value is not None]
    if not present:
        raise _Unset
    return min(present, key=_STRICTNESS.__getitem__)


def _exec_mode(config: dict | None, config_gap: str | None, approvals: dict | None, gap: str | None) -> dict:
    """The widest agent's effective exec policy as the starting mode: per agent, the stricter of tools.exec (mode and
    security) and the approvals file (agents.<id>, else defaults); an omitted value falls back to the other layer.
    Neither file: not looked at. Unset in both layers: unknown, as the docs give no default. Unreadable or an unknown
    word in either layer: unknown, since it could be wider."""
    if config is None and approvals is None:
        return _unknown(gap or config_gap or "not-looked-at")
    if "unreadable" in (config_gap, gap):
        return _unknown("unreadable")
    try:
        tools = _section(_section(config or {}, "tools"), "exec")
        tools_words = [_word(tools.get(key, _MISSING)) for key in ("mode", "security")]
        default = _word(_section(approvals or {}, "defaults").get("security", _MISSING))
        agents = [
            _word(_object(agent).get("security", _MISSING)) for agent in _section(approvals or {}, "agents").values()
        ]
        tools_value = _stricter(*tools_words) if any(tools_words) else None
        values = [_stricter(tools_value, own if own is not None else default) for own in (default, *agents)]
    except _Unset:
        return _unknown("undocumented-by-vendor")
    except LookupError:
        return _unknown("cannot-be-known-from-disk")
    except ValueError:
        return _unknown("unreadable")
    widest = max(values, key=_STRICTNESS.__getitem__)
    return {
        "value": _AS_MODE[widest],
        "strength": "likely",
        "basis": ["settings-file"],
        "determined_by": "settings-file",
    }


def read_openclaw(*, home: Path, gateway_running: bool = False) -> dict[str, dict[str, object]]:
    """Return safe OpenClaw settings answers, using gateway config only for a known running gateway."""
    config, config_gap = _load_json_object(home, _CONFIG)
    approvals, approval_gap = _load_json_object(home, _APPROVALS)
    rule_sets, widest = _rules(approvals, approval_gap)
    config_unknown = _unknown(config_gap or "not-looked-at")
    result = {
        "permissions.agent.sandbox": _sandbox(config) if config is not None else dict(config_unknown),
        "permissions.agent.rule_sets": rule_sets,
        "permissions.agent.widest_configured": widest,
        "permissions.agent.starting_mode": _exec_mode(config, config_gap, approvals, approval_gap),
        "connections.remote_control": _remote(config) if config is not None else dict(config_unknown),
        "credentials.in_settings": _credential_counts(config, approvals, {g for g in (config_gap, approval_gap) if g}),
    }
    if gateway_running:
        result["exposure.listening"] = _gateway(config) if config is not None else dict(config_unknown)
    return result

"""Read OpenClaw's local permissions and remote-access settings (R17 and the December 7 observation pass)."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from pathlib import Path

from vigil.readers._common import _SHELL_PROGRAMS, _load_json_object, _unknown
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
_HOSTS = {"sandbox", "gateway", "node", "auto"}
_LAST_ALLOWLIST_DEFAULT = (2026, 4, 1)
_FIRST_FULL_DEFAULT = (2026, 5, 7)
"""Claims R17b (OBS-D16): unset, the policy is allowlist (ask on-miss) up to 2026.4.1 and full from 2026.5.7 on the
gateway and node hosts; the versions between are not sourced."""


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


def _per_agent_patterns(approvals: dict, denied: frozenset[str]):
    """Each allowlist entry, with whether its agent's effective policy denies everything."""
    for name, raw_agent in _section(approvals, "agents").items():
        allowlist = _object(raw_agent).get("allowlist", [])
        if not isinstance(allowlist, list):
            raise _BadSetting
        for entry in allowlist:
            yield name in denied, entry


def _rule_set(groups: Counter[str], shapes: Counter[tuple[str, str]], in_force: bool) -> dict[str, object]:
    rule_set: dict[str, object] = {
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
    return rule_set if in_force else rule_set | {"in_force": "no"}


def _rules(document: dict | None, gap: str | None, denied: frozenset[str] = frozenset()) -> tuple[dict, dict]:
    """The approval allowlists as rule sets: the agents whose policy allows anything, then (marked not in force) those
    whose policy denies everything, which stay configured evidence (Codex's reviews of #120)."""
    if document is None:
        unknown = _unknown(gap or "not-looked-at")
        return unknown, dict(unknown)
    groups: dict[bool, Counter[str]] = {False: Counter(), True: Counter()}
    shapes: dict[bool, Counter[tuple[str, str]]] = {False: Counter(), True: Counter()}
    gaps = {"not-looked-at"}  # Effective tool policy and elevated exec are separate from approval patterns (R17).
    try:
        for is_denied, entry in _per_agent_patterns(document, denied):
            pattern = _object(entry).get("pattern")
            if not isinstance(pattern, str) or not pattern.strip():
                raise _BadSetting
            name = pattern.rsplit("/", 1)[-1]
            program = name if name in _SHELL_PROGRAMS else "[other]"
            wide = "yes" if pattern.endswith("*") else "no"
            group = "ungrouped" if program == "[other]" else classify_shell_rule_stream(iter(f"{program} *"))
            groups[is_denied][group] += 1
            shapes[is_denied][program, wide] += 1
    except _BadSetting:
        unknown = _unknown("unreadable")
        return unknown, dict(unknown)
    sets = [_rule_set(groups[d], shapes[d], not d) for d in (False, True) if groups[d]]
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
            entry["group_policy"] = _choice(telegram["groupPolicy"], _GROUP)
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


def _word(value: object) -> str | None:
    if value is _MISSING:
        return None
    if not isinstance(value, str):
        raise _BadSetting
    if value not in _STRICTNESS:
        raise LookupError
    return value


def _stricter(*values: str | None) -> str | None:
    present = [value for value in values if value is not None]
    return min(present, key=_STRICTNESS.__getitem__) if present else None


def _version_default(version: object, host: str | None) -> str | None:
    """Claims R17b: the documented policy when no layer sets one, by installed version and exec host; None when not
    sourced. A sandbox host defaults to deny; gateway, node and auto (the gateway unless a sandbox runtime is active,
    so never narrower) take the gateway's default."""
    parts = re.match(r"(\d+)\.(\d+)\.(\d+)", version) if isinstance(version, str) else None
    found = tuple(int(part) for part in parts.groups()) if parts else None
    sourced = found is not None and (found <= _LAST_ALLOWLIST_DEFAULT or found >= _FIRST_FULL_DEFAULT)
    if not sourced:
        return None
    if host == "sandbox":
        return "deny"
    return "allowlist" if found <= _LAST_ALLOWLIST_DEFAULT else "full"  # type: ignore[operator]


_RUNTIME = "runtime"
"""An automatic exec host whose sandbox runtime decides: the disk cannot say which host runs."""


def _resolved_host(config: dict | None, host: str | None) -> str:
    """R17b: host auto (or omitted, which defaults to auto) is the gateway unless a sandbox runtime is active, and
    sandboxing is off by default. Off, or only the non-main sessions sandboxed (the main session runs on the
    gateway): the gateway. Every session sandboxed: the runtime decides (Codex's review of #120)."""
    if host not in (None, "auto"):
        return str(host)
    sandbox = _section(_section(_section(config or {}, "agents"), "defaults"), "sandbox")
    mode = sandbox.get("mode", "off")
    if not isinstance(mode, str):
        raise _BadSetting
    if mode not in _SANDBOX:
        raise LookupError
    return _RUNTIME if mode == "all" else "gateway"


def _host(config: dict | None) -> str | None:
    host = _section(_section(config or {}, "tools"), "exec").get("host", _MISSING)
    if host is _MISSING:
        return None
    if not isinstance(host, str):
        raise _BadSetting
    if host not in _HOSTS:
        raise LookupError
    return host


def _contexts(config: dict | None, approvals: dict | None) -> dict[str | None, str | None]:
    """Each context's stricter layer value: the defaults (None) and each agents.<id>; None when neither sets one. An
    omitted value falls back to the other layer, and an agent's own security takes the place of the defaults'."""
    tools = _section(_section(config or {}, "tools"), "exec")
    tools_value = _stricter(*(_word(tools.get(key, _MISSING)) for key in ("mode", "security")))
    default = _word(_section(approvals or {}, "defaults").get("security", _MISSING))
    contexts: dict[str | None, str | None] = {None: _stricter(tools_value, default)}
    for name, agent in _section(approvals or {}, "agents").items():
        own = _word(_object(agent).get("security", _MISSING))
        contexts[name] = _stricter(tools_value, own if own is not None else default)
    return contexts


def _exec_policy(
    config: dict | None, config_gap: str | None, approvals: dict | None, gap: str | None, version: object
) -> tuple[dict, frozenset[str], bool]:
    """The widest agent's effective exec policy as the starting mode, the agents it denies, and whether it denies
    everything.

    A layer not read (skipped or unreadable) could only narrow the other, so only a denial in every context survives
    it. A context neither layer sets takes the R17b version default; with none sourced it is unknown, not-set, ranked
    as possibly full: only a known full elsewhere decides over it. An unknown word is unknown, since it could be wider.
    """
    gaps = sorted({g for g in (config_gap, gap) if g}, key=lambda g: g != "unreadable")
    try:
        contexts = _contexts(config, approvals)
        host = _resolved_host(config, _host(config))
    except LookupError:
        return _unknown("cannot-be-known-from-disk"), frozenset(), False
    except ValueError:
        return _unknown("unreadable"), frozenset(), False
    if gaps and set(contexts.values()) != {"deny"}:
        named = frozenset(name for name, value in contexts.items() if name and value == "deny")
        return _unknown(gaps[0]), named, False
    fallback = _version_default(version, host) if host != _RUNTIME else None
    unset = "cannot-be-known-from-disk" if host == _RUNTIME and _version_default(version, "gateway") else "not-set"
    effective = {name: value or fallback for name, value in contexts.items()}
    denied = frozenset(name for name, value in effective.items() if name is not None and value == "deny")
    values = list(effective.values())
    known = [value for value in values if value is not None]
    if "full" not in known and None in values:
        return _unknown(unset), denied, False
    widest = max(known, key=_STRICTNESS.__getitem__)
    by_default = widest not in contexts.values()
    answer = {
        "value": _AS_MODE[widest],
        "strength": "likely",
        "basis": ["package-metadata", "settings-file", "vendor-documentation"] if by_default else ["settings-file"],
        "determined_by": "built-in-default-for-version" if by_default else "settings-file",
    }
    return answer, denied, widest == "deny"


def _acknowledged(document: dict | None, gap: str | None) -> dict[str, object]:
    """Claims HL3: the setup wizard stores the risk acknowledgement in wizard.securityAcknowledgedAt, so the key's
    presence is yes, from its name alone; its value is never examined. Likely: it covers full system access in
    general, not the exec setting. What an absent key means is not documented, so it is never no."""
    if document is None:
        return _unknown(gap or "not-looked-at")  # as this reader answers every field of an absent file
    try:
        if "securityAcknowledgedAt" not in _section(document, "wizard"):
            return _unknown("cannot-be-known-from-disk")
    except _BadSetting:
        return _unknown("unreadable")
    return {"value": "yes", "strength": "likely", "basis": ["settings-file"]}


def _configured(document: dict) -> dict[str, object]:
    """The gateway listener the settings configure, port and scope (owner, 2026-12-09), running or not."""
    try:
        gateway = _section(document, "gateway")
        port = gateway.get("port", _MISSING)
        bound = _gateway_scope(gateway)
        if port is _MISSING or bound is None:
            return _unknown("not-looked-at")
        if type(port) is not int or not 1 <= port <= 65535:
            raise _BadSetting
        return {
            "value": [{"port": port, "bound": bound}],
            "strength": "likely",
            "basis": ["settings-file"],
            "coverage": "complete",
        }
    except ValueError:
        return _unknown("unreadable")


def _gateway_auth(document: dict) -> dict[str, object]:
    """gateway.auth.mode (owner, 2026-12-09): none, token, password or trusted-proxy; absent is not documented."""
    try:
        auth = _section(_section(document, "gateway"), "auth")
        if "mode" not in auth:
            return _unknown("cannot-be-known-from-disk")
        return {"value": _choice(auth["mode"], _AUTH), "strength": "likely", "basis": ["settings-file"]}
    except ValueError:
        return _unknown("unreadable")


def read_openclaw(*, home: Path, gateway_running: bool = False, version: object = None) -> dict[str, dict[str, object]]:
    """Return safe OpenClaw settings answers, using gateway config only for a known running gateway. The installed
    version picks the documented exec policy when no layer sets one (R17b)."""
    config, config_gap = _load_json_object(home, _CONFIG)
    approvals, approval_gap = _load_json_object(home, _APPROVALS)
    starting_mode, denied, everything_denied = _exec_policy(config, config_gap, approvals, approval_gap, version)
    # No approvals file holds no allowlist; with everything denied that decides, rules or none (Codex's review).
    no_file = approvals is None and approval_gap is None and everything_denied
    rule_sets, widest = _rules({} if no_file else approvals, approval_gap, denied)
    config_unknown = _unknown(config_gap or "not-looked-at")
    result = {
        "permissions.agent.sandbox": _sandbox(config) if config is not None else dict(config_unknown),
        "permissions.agent.rule_sets": rule_sets,
        "permissions.agent.widest_configured": widest,
        "permissions.agent.starting_mode": starting_mode,
        "permissions.agent.bypass_previously_accepted": _acknowledged(config, config_gap),
        "connections.remote_control": _remote(config) if config is not None else dict(config_unknown),
        "exposure.configured": _configured(config) if config is not None else dict(config_unknown),
        "exposure.gateway_auth": _gateway_auth(config) if config is not None else dict(config_unknown),
        "credentials.in_settings": _credential_counts(config, approvals, {g for g in (config_gap, approval_gap) if g}),
    }
    if gateway_running:
        result["exposure.listening"] = _gateway(config) if config is not None else dict(config_unknown)
    return result

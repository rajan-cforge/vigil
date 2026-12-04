"""Reader for Antigravity CLI permissions, sandbox, modes, and proxy credentials (AG2-AG6, AG10).

Documented locations and keys (docs/claims.md AG2-AG6, AG10):
- `~/.gemini/antigravity-cli/settings.json` (sparse persistence: absent keys mean defaults);
- `agentMode` (`auto`, `default`, `accept-edits`, `plan`), `toolPermission` (`request-review`,
  `proceed-in-sandbox`, `strict`, `always-proceed` overriding `agentMode`),
  `enableTerminalSandbox` (default `false`), `allowNonWorkspaceAccess` (default `"off"`),
  `trustedWorkspaces`, `sandboxProxy` (`username`/`password` counted only, never read),
  and `permissions` (`allow`, `ask`, `deny` of `action(target)` resources).
- Project and shared rule file locations are undocumented by the vendor (AG5), and enterprise
  policy controls live in the cloud console (AG10), recorded honestly as partial/unknown gaps.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from vigil.readers._json_stream import MAX_FILE_BYTES, UNKNOWN_KEY, BadJson, JsonStream, read_json_file
from vigil.readers.rules import compute_widest_configured, group_allow_rule, group_shell_allow_rule
from vigil.record.vocab import VOCABULARIES

SETTINGS_RELPATH = Path(".gemini/antigravity-cli/settings.json")
_AGENT_MODES = {"auto": "auto", "default": "manual", "accept-edits": "accept-edits", "plan": "plan"}
_TOOL_PERMS = ("request-review", "proceed-in-sandbox", "strict", "always-proceed")
_WIDEST_ORDER = VOCABULARIES["widest_configured"]
_UNRESTRICTED_TARGETS = frozenset({"*", "**", ":*", "regex:.*", "regex:.+"})
_MAX_RULE_CHARS = 8192


def default_antigravity_cli_settings_path(home: Path) -> Path:
    """Return the documented Antigravity CLI settings.json path for `home`."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return home / SETTINGS_RELPATH


def group_antigravity_allow_rule(rule: str, *, home: Path | None = None) -> str:
    """Classify an Antigravity CLI `action(target)` allow rule into a record rule group."""
    if not isinstance(rule, str):
        raise TypeError("rule must be a string")
    if home is not None and not isinstance(home, Path):
        raise TypeError("home must be a Path or None")
    text = rule.strip()
    if "(" not in text or not text.endswith(")"):
        return "ungrouped"
    idx = text.index("(")
    action = text[:idx].strip()
    target = text[idx + 1 : -1].strip()
    if not target:
        return "ungrouped"
    if action in ("command", "unsandboxed"):
        if target in _UNRESTRICTED_TARGETS:
            return "unrestricted-shell"
        if target.startswith("regex:"):
            return "ungrouped"
        return group_shell_allow_rule(f"Bash({target})")
    if action in ("read_file", "write_file"):
        norm = f"//{target.lstrip('/')}" if target.startswith("/") and not target.startswith("//") else target
        return group_allow_rule(f"Read({norm})", home=home)
    if action == "mcp":
        if target in ("*", "**") or "/" not in target or target.endswith(("/*", ":*")):
            return "whole-tool-server"
    return "ungrouped"


def _read_allow_rule_for_classification(stream: JsonStream) -> tuple[bytes, str]:
    if stream.ws() != 34:
        raise BadJson
    stream._next()  # noqa: SLF001 - consume opening quote for single allow-rule classification
    digest = hashlib.sha256()
    chars: list[str] = []
    while (ch := stream._next_string_char()) is not None:  # noqa: SLF001
        digest.update(ch.encode("utf-8"))
        if len(chars) < _MAX_RULE_CHARS:
            chars.append(ch)
    return (digest.digest()[:16], "".join(chars))


def _scan_permissions(stream: JsonStream, home: Path | None) -> tuple[int, int, int, dict[str, int]]:
    allow_seen: set[bytes] = set()
    ask_seen: set[bytes] = set()
    deny_seen: set[bytes] = set()
    groups: dict[str, int] = {}

    def on_allow() -> None:
        digest, rule_text = _read_allow_rule_for_classification(stream)
        if digest not in allow_seen:
            allow_seen.add(digest)
            grp = group_antigravity_allow_rule(rule_text, home=home)
            groups[grp] = groups.get(grp, 0) + 1

    def on_hash(bucket: set[bytes]) -> None:
        stream.ws()
        bucket.add(stream.hash_string())

    def on_perm(k: str | object, _ln: int) -> None:
        if k == "allow":
            stream.scan_array(on_allow)
        elif k == "ask":
            stream.scan_array(lambda: on_hash(ask_seen))
        elif k == "deny":
            stream.scan_array(lambda: on_hash(deny_seen))
        else:
            stream.skip_value(2)

    stream.scan_object(("allow", "ask", "deny"), on_perm)
    return (len(allow_seen), len(ask_seen), len(deny_seen), groups)


def _scan_settings(
    stream: JsonStream, home: Path | None
) -> tuple[str | None, str | None, bool, bool, int, bool, tuple[int, int, int, dict[str, int]]]:
    agent_mode: str | None = None
    tool_perm: str | None = None
    sandbox_on = False
    non_ws = False
    trusted_seen: set[bytes] = set()
    proxy_cred = False
    perms = (0, 0, 0, {})

    def on_proxy(k: str | object, _ln: int) -> None:
        nonlocal proxy_cred
        if k in ("username", "password"):
            stream.ws()
            if stream.match_string(("",)) is UNKNOWN_KEY:
                proxy_cred = True
        else:
            stream.skip_value(2)

    def on_trusted() -> None:
        stream.ws()
        trusted_seen.add(stream.hash_string())

    def on_root(k: str | object, _ln: int) -> None:
        nonlocal agent_mode, tool_perm, sandbox_on, non_ws, perms
        if k == "agentMode":
            stream.ws()
            raw = stream.match_string(_AGENT_MODES)
            agent_mode = _AGENT_MODES[raw] if isinstance(raw, str) else "other"
        elif k == "toolPermission":
            stream.ws()
            raw = stream.match_string(_TOOL_PERMS)
            tool_perm = raw if isinstance(raw, str) else "other"
        elif k == "enableTerminalSandbox":
            sandbox_on = stream.read_bool()
        elif k == "allowNonWorkspaceAccess":
            byte = stream.ws()
            if byte in (116, 102):
                non_ws = stream.read_bool()
            elif byte == 34:
                non_ws = stream.match_string(("off",)) is UNKNOWN_KEY
            else:
                raise BadJson
        elif k == "trustedWorkspaces":
            stream.scan_array(on_trusted)
        elif k == "sandboxProxy":
            stream.scan_object(("username", "password"), on_proxy)
        elif k == "permissions":
            perms = _scan_permissions(stream, home)
        else:
            stream.skip_value(1)

    stream.scan_object(
        (
            "agentMode",
            "toolPermission",
            "enableTerminalSandbox",
            "allowNonWorkspaceAccess",
            "trustedWorkspaces",
            "sandboxProxy",
            "permissions",
        ),
        on_root,
    )
    return (agent_mode, tool_perm, sandbox_on, non_ws, len(trusted_seen), proxy_cred, perms)


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def read_antigravity_cli_permissions(
    *,
    settings_path: Path,
    home: Path | None = None,
    max_bytes: int = MAX_FILE_BYTES,
) -> dict[str, dict[str, object]]:
    """Read Antigravity CLI permissions, sandbox, modes, and proxy credential counts."""
    if not isinstance(settings_path, Path):
        raise TypeError("settings_path must be a Path")
    if home is not None and not isinstance(home, Path):
        raise TypeError("home must be a Path or None")

    managed = _unknown("held-in-vendor-account")
    status, parsed = read_json_file(settings_path, lambda s: _scan_settings(s, home), max_bytes=max_bytes)
    if status == "unreadable":
        unr = _unknown("unreadable")
        return {
            "permissions.agent.managed_settings": managed,
            "permissions.agent.sandbox": dict(unr),
            "permissions.agent.bypass_available": dict(unr),
            "permissions.agent.trusted_projects": dict(unr),
            "permissions.agent.rule_sets": dict(unr),
            "permissions.agent.widest_configured": dict(unr),
            "credentials.in_settings": dict(unr),
        }

    if parsed is None:
        rule_sets: list[dict[str, object]] = []
        sandbox_on = non_ws = proxy_cred = False
        trusted_count = 0
    else:
        agent_mode, tool_perm, sandbox_on, non_ws, trusted_count, proxy_cred, perms = parsed
        allow_n, ask_n, deny_n, groups = perms
        if tool_perm == "always-proceed":
            default_mode = "bypass"
        elif tool_perm == "strict":
            default_mode = "manual"
        elif agent_mode is not None:
            default_mode = agent_mode
        else:
            default_mode = "not-set"
        rule_sets = [
            {
                "scope": "user",
                "allow": allow_n,
                "ask": ask_n,
                "deny": deny_n,
                "groups": groups,
                "default_mode": default_mode,
            }
        ]

    widest = compute_widest_configured(
        rule_sets,
        strengths=("exact",),
        basis=("settings-file",),
        coverage="partial",
        missing=("undocumented-by-vendor",),
    )
    if non_ws:
        floor = "file-rule-on-home-or-credential-location"
        if _WIDEST_ORDER.index(str(widest["value"])) > _WIDEST_ORDER.index(floor):
            widest["value"] = floor

    in_settings = [{"kind": "password-like-in-settings", "count": 1, "scope": "user"}] if proxy_cred else []
    return {
        "permissions.agent.managed_settings": managed,
        "permissions.agent.sandbox": {
            "value": "on" if sandbox_on else "off",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account"],
        },
        "permissions.agent.bypass_available": {
            "value": "yes",
            "strength": "exact",
            "basis": ["settings-file", "vendor-documentation"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account"],
        },
        "permissions.agent.trusted_projects": {"value": trusted_count, "strength": "exact", "basis": ["settings-file"]},
        "permissions.agent.rule_sets": {
            "value": rule_sets,
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["undocumented-by-vendor"],
        },
        "permissions.agent.widest_configured": widest,
        "credentials.in_settings": {
            "value": in_settings,
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "complete",
        },
    }

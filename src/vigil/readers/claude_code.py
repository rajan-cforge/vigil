"""Reader for Claude Code's managed and user permission rule sets.

Documented file locations (Anthropic Claude Code documentation, docs/claims.md K1 and K2):
- User settings (https://code.claude.com/docs/en/settings):
  "| User | `~/.claude/settings.json` |"
- Shared project and local project settings (same page, not read in this module yet):
  "| Shared project | `.claude/settings.json` |"
  "| Project local | `.claude/settings.local.json` |"
- Managed settings on macOS (https://code.claude.com/docs/en/managed-settings):
  "**macOS**: `/Library/Application Support/ClaudeCode/managed-settings.json`",
  merged with non-hidden `*.json` drop-ins in `managed-settings.d/` in alphabetical order.

Because project, local, and non-file managed scopes (MDM / remote) are not read here,
returned answers carry ``coverage: "partial"`` with ``missing: ["no-reader"]`` (plus
``"unreadable"`` when some files were read and another failed). Never returns or logs
rule text, paths, or file values (INV-A).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from vigil.readers.rules import compute_widest_configured, group_allow_rule

MANAGED_SETTINGS_PATH = Path("/Library/Application Support/ClaudeCode/managed-settings.json")
USER_SETTINGS_RELPATH = Path(".claude") / "settings.json"

_MANAGED_DROPIN_DIRNAME = "managed-settings.d"
_UNREAD_SCOPES_REASON = "no-reader"
_DEFAULT_MODE_MAP: Mapping[str, str] = {
    "default": "manual",
    "manual": "manual",
    "acceptEdits": "accept-edits",
    "plan": "plan",
    "auto": "auto",
    "dontAsk": "dont-ask",
    "bypassPermissions": "bypass",
}


def default_claude_code_paths(home: Path) -> tuple[Path, Path]:
    """Return the documented managed and user settings paths for Claude Code."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return (MANAGED_SETTINGS_PATH, home / USER_SETTINGS_RELPATH)


def _parse_rule_list(permissions: Mapping[str, object], key: str) -> list[str] | None:
    if key not in permissions:
        return []
    raw = permissions[key]
    if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
        return None
    return raw


def _read_settings_payload(path: Path) -> tuple[bool, tuple[list[str], list[str], list[str], str | None] | None]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return (False, None)
    except (OSError, UnicodeDecodeError):
        return (True, None)

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return (True, None)
    if not isinstance(data, dict):
        return (True, None)

    permissions = data.get("permissions", {})
    if not isinstance(permissions, dict):
        return (True, None)

    allow = _parse_rule_list(permissions, "allow")
    ask = _parse_rule_list(permissions, "ask")
    deny = _parse_rule_list(permissions, "deny")
    if allow is None or ask is None or deny is None:
        return (True, None)

    if "defaultMode" not in permissions:
        mode: str | None = None
    else:
        raw_mode = permissions["defaultMode"]
        if not isinstance(raw_mode, str):
            return (True, None)
        mode = _DEFAULT_MODE_MAP.get(raw_mode, "other")
    return (False, (allow, ask, deny, mode))


def _list_managed_dropins(dropin_dir: Path) -> tuple[bool, list[Path]]:
    try:
        entries = list(dropin_dir.iterdir())
    except FileNotFoundError:
        return (False, [])
    except OSError:
        return (True, [])
    return (
        False,
        sorted(entry for entry in entries if entry.name.endswith(".json") and not entry.name.startswith(".")),
    )


def _build_rule_set(
    scope: str,
    paths: Sequence[Path],
    *,
    home: Path | None,
) -> tuple[bool, dict[str, object] | None]:
    allow: list[str] = []
    ask: list[str] = []
    deny: list[str] = []
    default_mode = "not-set"
    read_any = False
    unreadable = False

    for path in paths:
        failed, payload = _read_settings_payload(path)
        if payload is None:
            if failed:
                unreadable = True
            continue
        read_any = True
        file_allow, file_ask, file_deny, file_mode = payload
        allow.extend(file_allow)
        ask.extend(file_ask)
        deny.extend(file_deny)
        if file_mode is not None:
            default_mode = file_mode

    if not read_any:
        return (unreadable, None)

    dedup_allow = list(dict.fromkeys(allow))
    dedup_ask = list(dict.fromkeys(ask))
    dedup_deny = list(dict.fromkeys(deny))
    groups: dict[str, int] = {}
    for rule in dedup_allow:
        group = group_allow_rule(rule, home=home)
        groups[group] = groups.get(group, 0) + 1

    return (
        unreadable,
        {
            "scope": scope,
            "allow": len(dedup_allow),
            "ask": len(dedup_ask),
            "deny": len(dedup_deny),
            "groups": groups,
            "default_mode": default_mode,
        },
    )


def read_claude_code_rules(
    *,
    managed_path: Path,
    user_path: Path,
    home: Path | None = None,
) -> dict[str, dict[str, object]]:
    """Read Claude Code's managed (including drop-ins) and user settings into rule-set answers."""
    if not isinstance(managed_path, Path) or not isinstance(user_path, Path):
        raise TypeError("managed_path and user_path must be Path instances")
    if home is not None and not isinstance(home, Path):
        raise TypeError("home must be a Path or None")

    dropin_failed, dropins = _list_managed_dropins(managed_path.parent / _MANAGED_DROPIN_DIRNAME)
    managed_failed, managed_entry = _build_rule_set("managed", [managed_path, *dropins], home=home)
    user_failed, user_entry = _build_rule_set("user", [user_path], home=home)

    rule_sets = [entry for entry in (managed_entry, user_entry) if entry is not None]
    unreadable = dropin_failed or managed_failed or user_failed

    if unreadable and not rule_sets:
        unknown: dict[str, object] = {"value": None, "strength": "unknown", "reason": "unreadable"}
        return {
            "permissions.agent.rule_sets": dict(unknown),
            "permissions.agent.widest_configured": dict(unknown),
        }

    missing = [_UNREAD_SCOPES_REASON, "unreadable"] if unreadable else [_UNREAD_SCOPES_REASON]
    rule_sets_answer: dict[str, object] = {
        "value": rule_sets,
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": missing,
    }
    widest_answer = compute_widest_configured(
        rule_sets,
        strengths=("exact",),
        basis=("settings-file",),
        coverage="partial",
        missing=missing,
    )
    return {
        "permissions.agent.rule_sets": rule_sets_answer,
        "permissions.agent.widest_configured": widest_answer,
    }

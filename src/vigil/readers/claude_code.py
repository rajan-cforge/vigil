"""Reader for Claude Code's managed and user permission rule sets.

Documented file locations (Anthropic Claude Code documentation, docs/claims.md K1 and K2):
- User settings (https://code.claude.com/docs/en/settings):
  "| User | `~/.claude/settings.json` |"
- Shared project and local project settings (same page, not read in this module yet):
  "| Shared project | `.claude/settings.json` |"
  "| Project local | `.claude/settings.local.json` |"
- Managed settings on macOS (https://code.claude.com/docs/en/managed-settings):
  "**macOS**: `/Library/Application Support/ClaudeCode/managed-settings.json`"

Because project and local scopes are not read yet, both returned answers carry
``coverage: "partial"`` with ``missing: ["no-reader"]`` (plus ``"unreadable"`` if one
readable file is accompanied by an unreadable file). Never returns or logs rule text,
paths, or file values (INV-A).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from vigil.readers.rules import compute_widest_configured, group_allow_rule

MANAGED_SETTINGS_PATH = Path("/Library/Application Support/ClaudeCode/managed-settings.json")
USER_SETTINGS_RELPATH = Path(".claude") / "settings.json"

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


def _read_settings_rule_set(path: Path, scope: str) -> tuple[bool, dict[str, object] | None]:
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
        default_mode = "not-set"
    else:
        raw_mode = permissions["defaultMode"]
        if not isinstance(raw_mode, str):
            return (True, None)
        default_mode = _DEFAULT_MODE_MAP.get(raw_mode, "other")

    groups: dict[str, int] = {}
    for rule in allow:
        group = group_allow_rule(rule)
        groups[group] = groups.get(group, 0) + 1

    return (
        False,
        {
            "scope": scope,
            "allow": len(allow),
            "ask": len(ask),
            "deny": len(deny),
            "groups": groups,
            "default_mode": default_mode,
        },
    )


def read_claude_code_rules(
    *,
    managed_path: Path,
    user_path: Path,
) -> dict[str, dict[str, object]]:
    """Read Claude Code's managed and user settings files into rule-set answers."""
    if not isinstance(managed_path, Path) or not isinstance(user_path, Path):
        raise TypeError("managed_path and user_path must be Path instances")

    rule_sets: list[dict[str, object]] = []
    unreadable = False
    for path, scope in ((managed_path, "managed"), (user_path, "user")):
        failed, entry = _read_settings_rule_set(path, scope)
        if entry is not None:
            rule_sets.append(entry)
        elif failed:
            unreadable = True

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
    strengths = ("exact", "unknown") if unreadable else ("exact",)
    widest_answer = compute_widest_configured(
        rule_sets,
        strengths=strengths,
        basis=("settings-file",),
        coverage="partial",
        missing=missing,
        unknown_reason="unreadable",
    )
    return {
        "permissions.agent.rule_sets": rule_sets_answer,
        "permissions.agent.widest_configured": widest_answer,
    }

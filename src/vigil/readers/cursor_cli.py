"""Cursor CLI settings from the observation pass (OBS, ~/.cursor/cli-config.json)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from vigil.readers._common import _PROGRAM, _SHELL_PROGRAMS, _load_json_object
from vigil.readers._rule_stream import classify_file_rule_stream, classify_mcp_rule_stream, classify_shell_rule_stream
from vigil.readers.rules import compute_widest_configured

_USER = Path(".cursor/cli-config.json")
_PROJECT = Path(".cursor/cli.json")
_PREFIX = "permissions.agent."
_APPROVAL = {"allowlist": "manual", "auto-review": "auto", "unrestricted": "bypass"}
_SANDBOX = {"enabled": "on", "disabled": "off"}
_NETWORK = {"enabled": "allowed", "disabled": "blocked"}
_UNKNOWN_ORDER = ("unreadable", "not-looked-at", "cannot-be-known-from-disk", "undocumented-by-vendor")
_TOOLS = {"Shell": "shell", "Read": "file", "Write": "file", "WebFetch": "web"}
_DEFAULT_GAP = "undocumented-by-vendor"


@dataclass
class _Facts:
    values: set[str] = field(default_factory=set)
    gaps: set[str] = field(default_factory=set)

    def read(self, settings: dict, key: str, known: dict[str, str], *, fallback: str | None = None) -> str | None:
        if key not in settings:
            return fallback
        raw = settings[key]
        if not isinstance(raw, str):
            self.gaps.add("unreadable")
            return None
        value = known.get(raw)
        if value is None:
            self.gaps.add(
                "cannot-be-known-from-disk" if key == "networkAccess" and raw == "allowlist" else _DEFAULT_GAP
            )
        return value

    def answer(self, value: object) -> dict[str, object]:
        if value is None:
            reason = next((reason for reason in _UNKNOWN_ORDER if reason in self.gaps), _DEFAULT_GAP)
            return {"value": None, "strength": "unknown", "reason": reason}
        return {
            "value": value,
            "strength": "likely",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": sorted({"held-in-vendor-account", *self.gaps}),
        }


def _reduced(rule: str, home: Path) -> tuple[str, str, str, str]:
    name, separator, argument = rule.partition("(")
    if not separator or not argument.endswith(")"):
        return "ungrouped", "other", "", "no"
    inner = argument[:-1].strip()
    tool = _TOOLS.get(name, "other")
    group, program = "ungrouped", ""
    if name == "Shell":
        group = classify_shell_rule_stream(iter(inner))
        match = _PROGRAM.match(inner)
        program = match[1] if match and match[1] in _SHELL_PROGRAMS else "[other]"
    elif tool == "file":
        group = classify_file_rule_stream(iter(inner), home=home, allow_single_slash_root=True)
    elif name == "Mcp":
        # The record requires a declared server name for a tool-server shape. This slice only reads permissions.
        group = classify_mcp_rule_stream(iter(inner), allow_colon_sep=True, non_empty_first=True)
    return group, tool, program, "yes" if inner.endswith("*") else "no"


def _rules(permissions: object, home: Path, scope: dict, facts: _Facts) -> dict | None:
    if not isinstance(permissions, dict):
        facts.gaps.add("unreadable")
        return None
    lists: dict[str, set[str]] = {}
    for key in ("allow", "deny"):
        if key not in permissions:
            facts.gaps.add(_DEFAULT_GAP)
            continue
        items = permissions[key]
        if not isinstance(items, list) or any(not isinstance(item, str) or not item.strip() for item in items):
            facts.gaps.add("unreadable")
            return None
        lists[key] = {item.strip() for item in items}
    if not lists:
        return None
    groups: Counter[str] = Counter()
    shapes: Counter[tuple[str, str, str, str]] = Counter()
    for key, items in lists.items():
        for item in items:
            group, tool, program, wide = _reduced(item, home)
            if key == "allow":
                groups[group] += 1
            shapes[key, tool, program, wide] += 1
    return {
        **scope,
        "allow": len(lists.get("allow", ())),
        "ask": 0,
        "deny": len(lists.get("deny", ())),
        "groups": dict(groups),
        "rule_shapes": [
            {
                "list": key,
                "tool": tool,
                "wide": wide,
                "count": count,
                **({"program": program} if program else {}),
            }
            for (key, tool, program, wide), count in sorted(shapes.items())
        ],
    }


def _sandbox_settings(
    doc: dict, sandbox: _Facts, network: _Facts, inherited: tuple[str | None, str | None]
) -> tuple[str | None, str | None]:
    settings = doc.get("sandbox", {})
    if not isinstance(settings, dict):
        sandbox.gaps.add("unreadable")
        network.gaps.add("unreadable")
        return None, None
    mode = sandbox.read(settings, "mode", _SANDBOX, fallback=inherited[0])
    reach = network.read(settings, "networkAccess", _NETWORK, fallback=inherited[1])
    if mode is not None:
        sandbox.values.add(mode)
    if mode == "on" and reach is not None:
        network.values.add(reach)
    elif reach is not None:
        network.gaps.add("cannot-be-known-from-disk")
    return mode, reach


def read_cursor_cli(*, home: Path, project_dirs: Sequence[Path] | None = None) -> dict[str, dict[str, object]]:
    """Read observed Cursor CLI mode, sandbox and reduced permission rules from fixture-capable paths."""
    mode, sandbox, network, rules = _Facts(), _Facts(), _Facts(), _Facts()
    facts = (mode, sandbox, network, rules)
    if project_dirs is None:
        for item in facts:
            item.gaps.add("not-looked-at")
    projects = tuple(dict.fromkeys(project_dirs or ()))
    rule_sets = []
    inherited: tuple[str | None, str | None] = (None, None)
    for number, root in enumerate((home, *projects)):
        doc, gap = _load_json_object(root, _PROJECT if number else _USER)
        if gap is not None:
            for item in facts:
                item.gaps.add(gap)
        if doc is None:
            continue
        approval = mode.read(doc, "approvalMode", _APPROVAL)
        if approval is not None:
            mode.values.add(approval)
        current_sandbox = _sandbox_settings(doc, sandbox, network, inherited)
        if number == 0:
            inherited = current_sandbox
            for value, item in zip((approval, *inherited), facts, strict=False):
                if value is None and not item.gaps:
                    item.gaps.add(_DEFAULT_GAP)
        if "permissions" not in doc:
            continue
        scope = {"scope": "project", "project": f"p{number}"} if number else {"scope": "user"}
        row = _rules(doc["permissions"], home, {**scope, "default_mode": approval or "not-set"}, rules)
        if row is not None:
            rule_sets.append(row)

    configured = rules.answer(rule_sets or None)
    widest = (
        compute_widest_configured(
            rule_sets,
            strengths=("likely",),
            basis=("settings-file",),
            coverage="partial",
            missing=configured["missing"],
        )
        if rule_sets and (not rules.gaps or any(row["allow"] for row in rule_sets))
        else rules.answer(None)
    )
    answers = {
        "starting_mode": mode.answer(
            next((value for value in reversed(_APPROVAL.values()) if value in mode.values), None)
        ),
        "sandbox": sandbox.answer("some-sessions" if len(sandbox.values) > 1 else next(iter(sandbox.values), None)),
        "sandbox_network": network.answer(
            next((value for value in _NETWORK.values() if value in network.values), None)
        ),
        "rule_sets": configured,
        "widest_configured": widest,
    }
    # A known configured mode is a settings observation, including where broader scopes were unavailable.
    if answers["starting_mode"]["strength"] == "likely":
        answers["starting_mode"]["determined_by"] = "settings-file"
    return {_PREFIX + name: answer for name, answer in answers.items()}

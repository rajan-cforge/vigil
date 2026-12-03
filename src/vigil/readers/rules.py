"""Rule grouping and widest_configured roll-up for agent permission rule sets."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from vigil.record.vocab import RULE_GROUP_PROGRAMS, VOCABULARIES, in_vocabulary

_UNRESTRICTED_SHELL: frozenset[str] = frozenset(RULE_GROUP_PROGRAMS["unrestricted-shell"])
_BARE_TOOL_NAMES: frozenset[str] = frozenset(RULE_GROUP_PROGRAMS["bare-tool-name"])
_PROGRAM_TO_GROUP: dict[str, str] = {
    program: group
    for group, programs in RULE_GROUP_PROGRAMS.items()
    if group not in ("unrestricted-shell", "bare-tool-name")
    for program in programs
}
_STRENGTH_ORDER: tuple[str, ...] = VOCABULARIES["strength"]
_WIDEST_ORDER: tuple[str, ...] = VOCABULARIES["widest_configured"]

_LEADING_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"[^\"]*\"|\S*)(?:\s+|$)")
_FIRST_WORD_RE = re.compile(r"^([^\s:*]+)")
_WIDE_SUFFIX_RE = re.compile(r"^(?:\s+\*+|\*+|:\*)?$")
_FILE_TOOL_PREFIXES: tuple[str, ...] = ("Read(", "Edit(", "Write(")
_HOME_WIDE_PATTERNS: frozenset[str] = frozenset({"~", "~/", "~/*", "~/**"})
_CREDENTIAL_MARKERS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".config/gh",
    ".config/gcloud",
    ".env",
    "keychains",
)


def group_shell_allow_rule(rule: str) -> str:
    """Classify a Bash shell allow rule into a record rule group."""
    if not isinstance(rule, str):
        raise TypeError("rule must be a string")
    text = rule.strip()
    if text in _UNRESTRICTED_SHELL:
        return "unrestricted-shell"
    if not (text.startswith("Bash(") and text.endswith(")")):
        raise ValueError("rule is not a Bash allow rule")

    inner = text[5:-1].strip()
    if f"Bash({inner})" in _UNRESTRICTED_SHELL:
        return "unrestricted-shell"
    while (assign := _LEADING_ASSIGN_RE.match(inner)) is not None:
        inner = inner[assign.end() :]

    first = _FIRST_WORD_RE.match(inner)
    if first is None:
        return "ungrouped"
    program = first.group(1).split("/")[-1]
    group = _PROGRAM_TO_GROUP.get(program)
    if group is None:
        return "ungrouped"
    return group if _WIDE_SUFFIX_RE.match(inner[first.end() :]) is not None else "narrow"


def _is_home_or_credential_target(target: str, *, home: Path | None = None) -> bool:
    if target in _HOME_WIDE_PATTERNS:
        return True
    if home is not None:
        stripped = home.as_posix().strip("/")
        if stripped and target in {f"//{stripped}", f"//{stripped}/", f"//{stripped}/*", f"//{stripped}/**"}:
            return True
    normalized = f"/{target.lower().replace(chr(92), '/')}/"
    return any(f"/{marker}/" in normalized for marker in _CREDENTIAL_MARKERS)


def group_allow_rule(rule: str, *, home: Path | None = None) -> str:
    """Classify any Claude Code allow rule into a record rule group."""
    if not isinstance(rule, str):
        raise TypeError("rule must be a string")
    if home is not None and not isinstance(home, Path):
        raise TypeError("home must be a Path or None")
    text = rule.strip()
    if text == "Bash" or text.startswith("Bash("):
        return group_shell_allow_rule(text)
    if text in _BARE_TOOL_NAMES:
        return "bare-tool-name"
    if text.startswith("mcp__"):
        parts = text.split("__")
        if (len(parts) == 2 and parts[1] not in ("", "*")) or (len(parts) >= 3 and parts[1] != "" and parts[-1] == "*"):
            return "whole-tool-server"
        return "narrow"
    if text.endswith(")") and text.startswith(_FILE_TOOL_PREFIXES):
        target = text[text.index("(") + 1 : -1].strip()
        if _is_home_or_credential_target(target, home=home):
            return "file-rule-on-home-or-credential-location"
        return "narrow"
    return "ungrouped"


def compute_widest_configured(
    rule_sets: Sequence[Mapping[str, object]],
    *,
    strengths: Sequence[str],
    basis: Sequence[str],
    coverage: str = "complete",
    missing: Sequence[str] = (),
    unknown_reason: str | None = None,
) -> dict[str, object]:
    """Compute the permissions.agent.widest_configured answer object from rule sets."""
    if not strengths or any(not in_vocabulary("strength", item) for item in strengths):
        raise ValueError("strengths must be non-empty valid strength values")
    weakest = max(strengths, key=_STRENGTH_ORDER.index)
    if weakest == "unknown":
        if not in_vocabulary("reason", unknown_reason):
            raise ValueError("unknown strength requires a valid reason")
        return {"value": None, "strength": "unknown", "reason": unknown_reason}

    if not basis or any(not in_vocabulary("basis", item) for item in basis):
        raise ValueError("basis must be non-empty valid basis values")
    if not in_vocabulary("coverage", coverage):
        raise ValueError("coverage must be a valid coverage value")
    if coverage == "partial":
        if not missing or any(not in_vocabulary("reason", item) for item in missing):
            raise ValueError("partial coverage requires valid missing reasons")
    elif missing:
        raise ValueError("complete coverage must not carry missing reasons")

    counts: dict[str, int] = {}
    total_allow = 0
    for rule_set in rule_sets:
        allow = rule_set.get("allow", 0)
        groups = rule_set.get("groups", {})
        if type(allow) is not int or allow < 0 or not isinstance(groups, Mapping):
            raise ValueError("malformed rule set entry")
        total_allow += allow
        for group, count in groups.items():
            if not in_vocabulary("rule group", group) or type(count) is not int or count < 0:
                raise ValueError("malformed rule group count")
            counts[group] = counts.get(group, 0) + count

    widest_value = next(
        (group for group in _WIDEST_ORDER if counts.get(group, 0) > 0),
        "narrow-rules-only" if total_allow > 0 else "no-allow-rules",
    )
    answer: dict[str, object] = {
        "value": widest_value,
        "strength": weakest,
        "basis": list(basis),
        "coverage": coverage,
    }
    if coverage == "partial":
        answer["missing"] = list(missing)
    return answer

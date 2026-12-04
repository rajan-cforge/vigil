"""Rule grouping and widest_configured roll-up for agent permission rule sets."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from vigil.readers._rule_stream import classify_claude_allow_rule_stream
from vigil.record.vocab import VOCABULARIES, in_vocabulary

_STRENGTH_ORDER: tuple[str, ...] = VOCABULARIES["strength"]
_WIDEST_ORDER: tuple[str, ...] = VOCABULARIES["widest_configured"]


def group_shell_allow_rule(rule: str) -> str:
    """Classify a Bash shell allow rule into a record rule group."""
    if not isinstance(rule, str):
        raise TypeError("rule must be a string")
    return classify_claude_allow_rule_stream(iter(rule), shell_only=True)


def group_allow_rule(rule: str, *, home: Path | None = None) -> str:
    """Classify any Claude Code allow rule into a record rule group."""
    if not isinstance(rule, str):
        raise TypeError("rule must be a string")
    if home is not None and not isinstance(home, Path):
        raise TypeError("home must be a Path or None")
    return classify_claude_allow_rule_stream(iter(rule), home=home)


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

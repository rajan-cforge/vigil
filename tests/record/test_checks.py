"""The tests' own reading of the document (checks.py) must catch what the document forbids and pass what it allows.

Findings of Codex's review of feat/record-writer at 501409e.
"""

from __future__ import annotations

import pytest

from tests.record import checks, spec


def _answer_paths(line: dict) -> list[str]:
    """Return the dotted path of every answer object outside lists, for a line."""
    return sorted(
        path
        for path, node in checks.walk(line)
        if "[]" not in path and isinstance(node, dict) and "strength" in node and "value" in node
    )


@pytest.mark.happy
@pytest.mark.parametrize("number", sorted(spec.examples()))
def test_checks_find_nothing_wrong_with_a_worked_example(number: int) -> None:
    """The baseline for the tests below: every worked example passes every check."""
    assert checks.all_problems(spec.example(number)) == []


@pytest.mark.unhappy
@pytest.mark.parametrize("where", _answer_paths(spec.example(1)))
def test_checks_report_an_answer_without_a_strength(where: str) -> None:
    """An answer is bad when it lacks strength (record format, "What the fleet reader checks")."""
    line = spec.example(1)
    del checks.dig(line, where)["strength"]
    assert checks.all_problems(line) != []


@pytest.mark.happy
def test_checks_accept_an_unknown_team_id() -> None:
    """A Team ID that could not be read is null with a reason; the shape applies to a known value only."""
    line = spec.example(1)
    line["install"]["team_id"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert checks.all_problems(line) == []


@pytest.mark.unhappy
@pytest.mark.parametrize("where", ["ai_agent.uid", "ai_agent.version", "scan.tool_version"])
def test_checks_still_check_the_shape_of_a_plain_identifier(where: str) -> None:
    """A plain identifier is not an answer, so null is not a value it may take."""
    line = spec.example(1) if not where.startswith("scan") else spec.example(7)
    *parents, key = where.split(".")
    checks.dig(line, ".".join(parents))[key] = None
    assert checks.all_problems(line) != []


@pytest.mark.unhappy
def test_checks_report_running_agent_fields_on_an_ai_app() -> None:
    """process_count is written on an agent record that is running, never on an AI-enabled app record."""
    line = spec.example(2)
    line["run"]["process_count"] = {"value": 1, "strength": "exact", "basis": ["process-table"]}
    assert checks.field_set_problems(line) != []


@pytest.mark.unhappy
def test_checks_report_running_agent_fields_on_an_agent_that_is_not_running() -> None:
    """On an agent record, process_count and as_background_service are written only when run.running is yes."""
    line = spec.example(1)
    line["run"]["running"]["value"] = "no"
    del line["run"]["instances"]
    line["run"]["instances"] = {"value": [], "strength": "exact", "basis": ["process-table"], "coverage": "complete"}
    assert [p for p in checks.field_set_problems(line) if p.startswith(("run.process_count", "run.as_background"))]

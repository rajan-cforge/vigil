"""Instance answers from supplied process evidence only."""

from __future__ import annotations

import pytest

from vigil import runstate


@pytest.mark.happy
def test_run_instance_answers_lists_launchd_match_and_ignores_children() -> None:
    """A service has a known launch origin, and a descendant is not an agent instance."""
    state = runstate.RunState(
        "running",
        "exact",
        ("process-table", "service-registration"),
        processes=(
            runstate.MatchedProcess(5, "launchd", "exact", 0),
            runstate.MatchedProcess(6, "parent", "likely", 10),
        ),
    )
    answer = runstate.run_instance_answers(state, lambda pid, start: f"{pid}:{start}")
    (instance,) = answer["value"]
    assert answer["coverage"] == "complete"
    assert instance["instance_uid"] == "5:0"
    assert instance["started_on"] == "1970-01-01"
    assert instance["launched_from"]["value"] == "background-service"


@pytest.mark.happy
def test_run_instance_answers_has_a_complete_empty_list_for_an_empty_sweep() -> None:
    """A successful sweep with no matches can conclude there are no instances."""
    state = runstate.RunState("not-running", "exact", ("process-table",), processes=())
    assert runstate.run_instance_answers(state, lambda *_: "") == {
        "value": [],
        "strength": "exact",
        "basis": ["process-table"],
        "coverage": "complete",
    }


@pytest.mark.unhappy
@pytest.mark.parametrize("started", [None, True, -1, 10**40])
def test_run_instance_answers_has_a_gap_for_invalid_start(started: int | None) -> None:
    """An unusable start time cannot identify the instance."""
    state = runstate.RunState(
        "running",
        "exact",
        ("process-table",),
        processes=(runstate.MatchedProcess(5, "exe", "exact", started),),
    )
    assert runstate.run_instance_answers(state, lambda *_: "") == {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
    }


@pytest.mark.unhappy
def test_run_instance_answers_preserves_unknown_snapshot_reason() -> None:
    """An incomplete sweep cannot conclude there are no instances."""
    state = runstate.RunState("unknown", "unknown", ("process-table",), "not-looked-at")
    assert runstate.run_instance_answers(state, lambda *_: "")["reason"] == "not-looked-at"


@pytest.mark.unhappy
def test_run_instance_answers_records_missing_identity_and_attribution() -> None:
    """An instance without a stable identity is omitted and attribution gaps remain visible."""
    state = runstate.RunState(
        "running",
        "exact",
        ("process-table",),
        processes=(runstate.MatchedProcess(5, "exe", "exact", 0), runstate.MatchedProcess(6, "exe", "exact", 0)),
        count_reason="not-looked-at",
    )
    answer = runstate.run_instance_answers(state, lambda pid, _: "example" if pid == 5 else None)
    assert answer["coverage"] == "partial"
    assert answer["missing"] == ["not-looked-at", "unreadable"]
    assert [item["instance_uid"] for item in answer["value"]] == ["example"]

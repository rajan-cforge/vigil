from __future__ import annotations

import pytest

from vigil import runstate
from vigil.runstate import MatchedProcess, RunState


@pytest.mark.happy
@pytest.mark.parametrize(
    ("via", "basis", "is_service"),
    [
        ("exe", ("process-table",), "no"),
        ("launchd", ("process-table", "service-registration"), "yes"),
    ],
)
def test_run_state_answers_for_running_agent(via, basis, is_service):
    state = RunState(
        "running",
        "exact",
        basis,
        processes=(
            MatchedProcess(10, via, "exact"),
            MatchedProcess(11, "parent", "likely"),
            MatchedProcess(12, "exe", "exact"),
        ),
    )

    assert runstate.run_state_answers(state) == {
        "run.running": {"value": "yes", "strength": "exact", "basis": ["process-table"]},
        "run.process_count": {"value": 2, "strength": "exact", "basis": ["process-table"]},
        "run.as_background_service": {"value": is_service, "strength": "exact", "basis": ["service-registration"]},
    }


@pytest.mark.happy
def test_run_state_answers_for_stopped_agent():
    state = RunState("not-running", "exact", ("process-table",), processes=())

    assert runstate.run_state_answers(state) == {
        "run.running": {"value": "no", "strength": "exact", "basis": ["process-table"]},
    }


@pytest.mark.unhappy
@pytest.mark.parametrize("reason", ["unreadable", "not-looked-at", "shared-with-another-agent"])
def test_run_state_answers_for_unknown_agent(reason):
    state = RunState("unknown", "unknown", ("process-table",), reason=reason, detail="fixture diagnostic")

    assert runstate.run_state_answers(state) == {
        "run.running": {"value": None, "strength": "unknown", "reason": reason},
    }

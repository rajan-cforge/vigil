"""The activity window (Agent record table, ``activity`` row).

Not a numbered item of the verification plan. The window is always the number
of days the document states (7): the UTC dates ending with the date of
``observed_at``, that date included. ``credentials.used`` and its
``window_days`` use the same window. The scan's clock is the fixture's ``now``.
"""

from __future__ import annotations

from tests.record import checks, spec


def test_window_document_states_seven_days_and_the_examples_follow_it() -> None:
    """The window is stated as 7 days, and every example's ``window_days`` says so."""
    assert spec.window_days() == 7
    for number, line in spec.examples().items():
        for where in ("activity.window_days", "credentials.used.window_days"):
            value = checks.dig(line, where)
            assert value is None or value == spec.window_days(), f"example {number}: {where}"

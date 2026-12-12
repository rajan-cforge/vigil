"""The window arithmetic in readers/_common.py for the activity readers that work from timestamps rather than
transcripts (PLAN item 3): Claude Desktop's session times and Sculptor's task names. Values are invented."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from vigil.readers._common import iso_from_epoch_ms, window_activity

NOW = datetime(2026, 12, 3, 19, 0, 0, tzinfo=UTC)


@pytest.mark.happy
def test_window_activity_counts_utc_dates_in_the_seven_day_window_and_the_latest_time() -> None:
    times = [
        "2026-12-03T18:00:00Z",
        "2026-12-03T01:00:00Z",
        "2026-11-27T00:00:00Z",  # the window's first date
        "2026-11-26T23:59:59Z",  # the day before it
        "2026-10-01T00:00:00Z",
    ]
    assert window_activity(times, NOW) == (2, "2026-12-03T18:00:00Z")


@pytest.mark.unhappy
def test_window_activity_of_nothing_is_zero_days_and_no_time() -> None:
    assert window_activity([], NOW) == (0, None)


@pytest.mark.unhappy
def test_window_activity_counts_no_date_after_the_window_but_keeps_it_as_the_latest_time() -> None:
    """A clock ahead of the scan's is not a day in the window; it is still the latest time the file states."""
    assert window_activity(["2026-12-05T00:00:00Z"], NOW) == (0, "2026-12-05T00:00:00Z")


@pytest.mark.happy
def test_iso_from_epoch_ms_gives_utc_to_the_second() -> None:
    assert iso_from_epoch_ms(1796929200999) == "2026-12-10T19:00:00Z"


@pytest.mark.unhappy
@pytest.mark.parametrize("value", [0, 978307199999, -1, 10**17, 1796929200])
def test_iso_from_epoch_ms_refuses_a_time_before_2001_or_past_year_9999(value: int) -> None:
    """Milliseconds only: a seconds value lands in 1970 and is refused, never read as a date (PLAN item 3)."""
    assert iso_from_epoch_ms(value) is None

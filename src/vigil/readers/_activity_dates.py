"""Window arithmetic for activity readers that work from timestamps rather than transcripts (PLAN item 3): Claude
Desktop's session times and Sculptor's task names. The window is the shared transcript core's: the seven UTC dates
ending with the date of observed_at. Kept here for the readers that cannot use that core; a candidate for _common.py.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from vigil.readers._common import WINDOW_DAYS

_EARLIEST_MS = 978_307_200_000
"""2001-01-01T00:00:00Z: an earlier time is not a millisecond timestamp these products write (a seconds value lands
in 1970), so it is refused rather than read as a date."""


def iso_from_epoch_ms(value: int) -> str | None:
    """A time in milliseconds since the epoch as UTC YYYY-MM-DDTHH:MM:SSZ, or None before 2001 or past year 9999."""
    if value < _EARLIEST_MS:
        return None
    try:
        moment = datetime.fromtimestamp(value // 1000, UTC)
    except (OverflowError, OSError, ValueError):
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def window_activity(times: Iterable[str], observed_at: datetime) -> tuple[int, str | None]:
    """The number of window dates that hold any of these UTC timestamps, and the latest timestamp."""
    end = observed_at.astimezone(UTC).date()
    start = (end - timedelta(days=WINDOW_DAYS - 1)).isoformat()
    stamps = list(times)
    days = {stamp[:10] for stamp in stamps if start <= stamp[:10] <= end.isoformat()}
    return len(days), max(stamps, default=None)

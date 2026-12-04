"""Verification plan item 12: the limits test.

A file, a line, an item count, a nesting depth and a list length just over each
limit are rejected as the table says, and the scan refuses to write past them.
The limits are read from the document's table. Depth counts the line's own
object as 1, as the table says; line size is counted in bytes.
"""

from __future__ import annotations

from tests.record import spec

LIMITS = spec.limits()


FILE_SIZE = LIMITS["file"]


LINE_SIZE = LIMITS["line"]


def test_plan12_document_limits_table_parses_to_every_limit() -> None:
    """The limits table gives a number for file, line, item count, depth, entries and the three string caps."""
    assert sorted(LIMITS) == ["depth", "entries", "file", "items", "line", "path", "string", "tier_reason"]
    assert LIMITS["string"] < LIMITS["tier_reason"] < LIMITS["path"]
    assert all(value > 0 for value in LIMITS.values())
    assert LINE_SIZE < FILE_SIZE
    assert LIMITS["string"] < LIMITS["tier_reason"]

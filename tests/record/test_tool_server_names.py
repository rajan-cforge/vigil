"""Tool-server names at default disclosure ("By default", Tool servers row; "Reduced shapes").

Every tool server keeps its real name, and names are not replaced or numbered (owner, 2026-12-04). With
``server-names`` omitted a name is written ``[omitted]``.
"""

from __future__ import annotations

from tests.record import spec


def test_names_document_default_row_gives_the_real_name_and_no_replacement_form() -> None:
    """The "By default" Tool servers row gives a server's real name, with no replacement form."""
    row = next(row for row in spec.tables(spec.section("By default"))[0] if row[0] == "Tool servers")
    assert "real name" in row[1]
    assert "defined-1" not in row[1]
    assert "-defined-" not in spec.section("Reduced shapes")

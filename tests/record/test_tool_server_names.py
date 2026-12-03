"""Tool-server names at default disclosure ("By default", Tool servers row; "Reduced shapes").

Not a numbered item of the verification plan. A server keeps its real name
when the registry knows its package, or when a plugin from a marketplace the
registry knows supplies it. A server from a plugin of unknown origin is
``plugin-defined-N``; every other server is ``user-defined-N``. With
``server-names`` on, every server has its real name.

The registry-known server is configured under the name the registry gives it,
so the test does not depend on which of the two names "real" means. Whether a
server bundled with an app counts as known, and what makes two agents' servers
"the same server" for numbering, are open writer decisions; neither is used.
"""

from __future__ import annotations

import re

from tests.record import spec


def test_names_document_default_row_names_both_replacement_forms() -> None:
    """The "By default" Tool servers row gives ``plugin-defined-1`` and ``user-defined-1`` as the replacement names."""
    row = next(row for row in spec.tables(spec.section("By default"))[0] if row[0] == "Tool servers")
    assert re.findall(r"`((?:plugin|user)-defined-1)`", row[1]) == ["plugin-defined-1", "user-defined-1"]
    assert "marketplace the registry knows" in row[1]

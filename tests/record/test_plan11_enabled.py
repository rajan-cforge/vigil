"""Verification plan item 11: the enabled test.

For each install kind, ``enabled`` does not change when the same fixture is
scanned running and not running. The install kinds are read from the document.
Each kind needs a product the registry knows, planted by ``homes``; a kind with
no plant fails by name once the writer exists.
"""

from __future__ import annotations

from tests.record import spec


def test_plan11_document_examples_show_enabled_apart_from_running() -> None:
    """Example 6 is enabled though not running and broken; example 5 is running with ``enabled`` unknown."""
    stopped, built_in = spec.examples()[6], spec.examples()[5]
    assert (stopped["run"]["running"]["value"], stopped["install"]["state"]["value"]) == ("no", "cannot-start")
    assert stopped["enabled"] == {"value": "yes", "strength": "exact", "basis": ["registry"]}
    assert built_in["run"]["running"]["value"] == "yes"
    assert built_in["enabled"]["strength"] == "unknown"
    assert built_in["record_type"] == "agent"

"""The registry's own version, written as scan.registry_version."""

from __future__ import annotations

import re

import pytest

VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")


@pytest.mark.happy
def test_registry_version_is_a_version_string() -> None:
    """The record's version-string shape: tiers, flags and rule-group lists are read against it."""
    from vigil.registry import REGISTRY_VERSION

    assert isinstance(REGISTRY_VERSION, str) and VERSION.fullmatch(REGISTRY_VERSION)


@pytest.mark.unhappy
def test_registry_version_is_not_left_at_a_placeholder() -> None:
    """Not empty, not 0, not a placeholder word."""
    from vigil.registry import REGISTRY_VERSION

    assert REGISTRY_VERSION not in ("", "0", "0.0.0", "unknown", "dev")

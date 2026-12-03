"""Verification plan item 1: the schema test.

Every answer object has ``strength``; every ``unknown`` has a ``null`` value and a
``reason`` from the vocabulary; every other answer has a ``basis`` from the
vocabulary; no boolean appears anywhere; every composite has ``coverage``.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from tests.record import checks, spec
from tests.record.mutations import MUTATION_IDS, MUTATIONS, mutated


@pytest.mark.parametrize(("label", "number", "change"), MUTATIONS, ids=MUTATION_IDS)
def test_plan01_document_rule_breach_is_caught_by_the_test_side_checks(
    label: str, number: int, change: Callable[[dict], None]
) -> None:
    """Each broken variant of an example is reported, so a clean result from the checks means something."""
    before = set(checks.all_problems(spec.example(number)))
    assert set(checks.all_problems(mutated(number, change))) - before, f"not caught: {label}"

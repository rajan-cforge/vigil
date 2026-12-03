"""The rules that tie fields of a line together, called directly."""

from __future__ import annotations

import json

import pytest

from tests.record import spec
from tests.record.conftest import Product


@pytest.mark.happy
@pytest.mark.parametrize("number", sorted(spec.examples()))
def test_rollup_problems_finds_nothing_in_a_worked_example(product: Product, number: int) -> None:
    """Every worked example's fields agree with one another."""
    assert product.function("rollup_problems")(spec.example(number)) == []


HOSTILE_SHAPES = [
    ("permissions", {"agent": {"rule_sets": {"value": "not a list"}}}),
    ("permissions", {"agent": {"rule_sets": {"value": [1, None, {"groups": [1], "allow": "x"}]}}}),
    ("permissions", {"agent": {"rule_sets": {"value": [{"rule_shapes": 5, "allow": 0}]}}}),
    ("permissions", {"agent": {"rule_sets": {"value": [{"rule_shapes": [{"count": "x", "program": 7}]}]}}}),
    ("run", {"instances": {"value": [1, {"starting_mode": "auto", "widest_in_force": "x"}]}}),
    ("run", {"instances": {"value": [{"widest_in_force": {}, "dropped_in_starting_mode": {"value": [1]}}]}}),
    ("connections", {"tool_servers": {"value": [None, {"name": 5, "program": None}]}}),
    ("flags", "not a list"),
    ("flags", [None, "serves-models"]),
    ("disclosure", {"included": "rule-shapes"}),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("key", "value"), HOSTILE_SHAPES)
def test_rollup_problems_reports_fields_of_the_wrong_type_without_raising(
    product: Product, key: str, value: object
) -> None:
    """A line is untrusted: a field of the wrong type is reported, never raised."""
    line = spec.example(1)
    line[key] = value
    assert isinstance(product.function("rollup_problems")(line), list)
    assert product.validate_line(json.dumps(line)) != []

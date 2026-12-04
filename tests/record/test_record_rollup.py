"""The rules that tie fields of a line together, called directly."""

from __future__ import annotations

import json

import pytest

from tests.record import spec
from tests.record.conftest import DOCUMENTED_SERVER_NAMES, Product
from tests.record.test_validate_line import assert_problem_form


@pytest.mark.happy
@pytest.mark.parametrize("number", sorted(spec.examples()))
def test_rollup_problems_finds_nothing_in_a_worked_example(product: Product, number: int) -> None:
    """Every worked example's fields agree with one another."""
    assert product.function("rollup_problems")(spec.example(number), known_server_names=DOCUMENTED_SERVER_NAMES) == []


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
    (
        "permissions",
        {
            "agent": {
                "rule_sets": {"value": [{"groups": [1]}]},
                "widest_configured": {"value": "x", "strength": "exact"},
            }
        },
    ),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("key", "value"), HOSTILE_SHAPES)
def test_rollup_problems_reports_fields_of_the_wrong_type_without_raising(
    product: Product, key: str, value: object
) -> None:
    """A line is untrusted: a field of the wrong type is reported, never raised."""
    line = spec.example(1)
    line[key] = value
    problems = product.function("rollup_problems")(line)
    assert isinstance(problems, list)
    assert_problem_form(problems)
    assert product.validate_line(json.dumps(line)) != []


def _unhashable(where: str) -> dict:
    """Return example 1 with a list or a map where a name or reference is expected."""
    line = spec.example(1)
    if where == "reference":
        line["run"]["instances"]["value"][0]["rule_sets"] = [["user"]]
    elif where == "server name":
        line["connections"]["tool_servers"]["value"][0]["name"] = ["user-defined-1"]
    else:
        line["disclosure"]["included"] = ["rule-shapes"]
        line["permissions"]["agent"]["rule_sets"]["value"][1]["rule_shapes"] = [
            {"list": "allow", "tool": "tool-server", "program": {"name": "x"}, "wide": "no", "count": 40}
        ]
    return line


@pytest.mark.unhappy
@pytest.mark.parametrize("where", ["reference", "server name", "shape program"])
def test_rollup_problems_reports_an_unhashable_name_without_raising(product: Product, where: str) -> None:
    """A list or a map where a name is expected is reported; set lookups never raise on it."""
    line = _unhashable(where)
    problems = product.function("rollup_problems")(line)
    assert problems
    assert_problem_form(problems)
    assert product.validate_line(json.dumps(line))


@pytest.mark.unhappy
def test_rollup_problems_checks_the_program_of_a_server_whose_name_is_not_text(product: Product) -> None:
    """A server with a bad name is still checked for a program written without server-programs, and so are the rest."""
    line = spec.example(1)
    servers = line["connections"]["tool_servers"]["value"]
    servers[0].update({"name": ["user-defined-1"], "program": "node"})
    servers[1]["name"] = "plugin-defined-1"
    servers[1]["source"] = "user-config"
    problems = product.function("rollup_problems")(line)
    assert "connections.tool_servers.value[].name: a name is text" in problems
    assert "connections.tool_servers.value[].program: present although server-programs is not included" in problems
    assert "connections.tool_servers.value[].name: plugin-defined names are for plugin servers only" in problems

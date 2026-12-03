"""The product's line validator: what it accepts, and the breaches it reports.

The breaches are Track B's ``MUTATIONS``. Each validator pull request adds the whole kinds of
breach it catches (docs/migration-plan.md, "The line validator, in three pull requests").
"""

from __future__ import annotations

import json
from collections.abc import Callable

import pytest

from tests.record import spec
from tests.record.conftest import Product
from tests.record.mutations import MUTATIONS, mutated

# 5a-2: answer objects; common fields and identifiers; vocabulary values and shapes; text limits.
CAUGHT = frozenset(
    {
        "a boolean for a yes/no answer",
        "an unknown answer with a value",
        "an unknown answer without a reason",
        "a null value on an answer that is not unknown",
        "an answer without a strength",
        "an empty basis",
        "a path as a basis",
        "a reason outside the vocabulary",
        "a word standing in for unknown",
        "a not-applicable reason",
        "complete coverage on an answer that is not composite",
        "a machine id of the wrong shape",
        "a missing common field",
        "an upper-case derived id",
        "a value outside its vocabulary",
        "a listening owner outside the vocabulary",
        "a reader state outside the vocabulary",
        "a registry id of the wrong shape",
        "a version of the wrong shape",
        "a team id of the wrong shape",
        "a port outside its range",
        "an ai_app that is not type 0",
        "a rule-set reference of the wrong form",
        "a project reference of the wrong form",
        "a name over the cap",
        "a string over the cap that is not a name",
        "a control character in a name",
        "a time of day",
    }
)
CAUGHT_MUTATIONS = [m for m in MUTATIONS if m[0] in CAUGHT]
HOSTILE = "<script>hostile-marker-7Q</script>"


def test_validate_line_breach_list_names_only_known_mutations() -> None:
    """Every label above is a row of MUTATIONS, so a renamed row cannot drop out silently."""
    assert len(CAUGHT_MUTATIONS) == len(CAUGHT) == 28


@pytest.mark.happy
@pytest.mark.parametrize("number", sorted(spec.examples()))
def test_validate_line_accepts_each_document_example(product: Product, number: int) -> None:
    """The validator finds nothing wrong with any worked example."""
    assert product.validate_line(json.dumps(spec.example(number))) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(("label", "number", "change"), CAUGHT_MUTATIONS, ids=[m[0] for m in CAUGHT_MUTATIONS])
def test_validate_line_reports_each_breach(
    product: Product, label: str, number: int, change: Callable[[dict], None]
) -> None:
    """Each broken variant of an example is reported."""
    before = product.validate_line(json.dumps(spec.example(number)))
    problems = product.validate_line(json.dumps(mutated(number, change)))
    assert isinstance(problems, list)
    assert len(problems) > len(before), f"validate_line accepted {label}"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "text",
    ["", "not json", "[]", '"a string"', "{", "[" * 100_000],
    ids=["empty", "words", "list", "string", "cut", "deep"],
)
def test_validate_line_reports_a_line_that_is_not_one_object(product: Product, text: str) -> None:
    """A line that is not one complete JSON object is reported, not raised."""
    assert product.validate_line(text) != []


@pytest.mark.unhappy
@pytest.mark.parametrize("where", ["ai_agent.name", "install.kind.value", "tier_reason"])
def test_validate_line_problems_never_quote_a_value(product: Product, where: str) -> None:
    """A problem names where it is and the rule broken; it never repeats text read from the line."""
    line = spec.example(2)
    *parents, key = where.split(".")
    node = line
    for parent in parents:
        node = node[parent]
    node[key] = HOSTILE + "\u0007" + "x" * 600
    problems = product.validate_line(json.dumps(line))
    assert problems
    assert not [p for p in problems if "hostile-marker" in p or "xxxx" in p]

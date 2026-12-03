"""Verification plan item 9: all seven examples in the document are parsed and schema-checked.

These tests need no product code. They read the examples out of the document's
json blocks and check them against the document's own rules.
"""

from __future__ import annotations

import json

import pytest

from tests.record import checks, spec

EXAMPLE_NUMBERS = sorted(spec.examples())


def test_plan09_document_has_seven_examples_numbered_in_order() -> None:
    """The document carries examples 1 to 7 and each parses as one JSON object."""
    assert EXAMPLE_NUMBERS == [1, 2, 3, 4, 5, 6, 7]
    assert all(isinstance(spec.examples()[number], dict) for number in EXAMPLE_NUMBERS)


@pytest.mark.parametrize("number", EXAMPLE_NUMBERS)
def test_plan09_example_passes_the_schema_rules(number: int) -> None:
    """Each example obeys the answer-object, composite, roll-up and common-field rules."""
    assert checks.schema_problems(spec.example(number)) == []


@pytest.mark.parametrize("number", EXAMPLE_NUMBERS)
def test_plan09_example_uses_only_vocabulary_values(number: int) -> None:
    """Each example's vocabulary fields hold values from the document's tables."""
    assert checks.vocabulary_problems(spec.example(number)) == []


@pytest.mark.parametrize("number", EXAMPLE_NUMBERS)
def test_plan09_example_is_within_the_limits(number: int) -> None:
    """Each example fits the size limits, string caps and dates-only rule."""
    assert checks.limit_problems(spec.example(number)) == []


@pytest.mark.parametrize("number", EXAMPLE_NUMBERS)
def test_plan09_example_shows_default_disclosure_only(number: int) -> None:
    """Each example is written with no include name, so it carries no reduced-shape field."""
    line = spec.example(number)
    assert line["disclosure"] == {"included": [], "source": "default"}
    assert checks.disclosure_problems(line) == []


@pytest.mark.parametrize("number", EXAMPLE_NUMBERS)
def test_plan09_example_is_one_json_line(number: int) -> None:
    """Each example survives being written as one line and read back."""
    text = json.dumps(spec.example(number), ensure_ascii=False)
    assert "\n" not in text
    assert json.loads(text) == spec.examples()[number]


def test_plan09_example_seven_is_the_scan_record_and_the_rest_are_items() -> None:
    """Example 7 is line 1 of a file; examples 1 to 6 are the item records it counts."""
    records = spec.examples()
    assert records[7]["record_type"] == "scan"
    assert all(records[number]["record_type"] in ("agent", "ai_app") for number in range(1, 7))
    assert type(records[7]["item_count"]) is int
    assert records[7]["item_count"] >= 6, "the scan record counts at least the six item records shown"


def test_plan09_examples_form_one_file_with_shared_common_fields() -> None:
    """The seven examples agree on the fields every line of one file shares."""
    records = spec.examples()
    for name in ("format", "observed_at", "scan.uid", "machine.uid", "disclosure", "context"):
        values = {json.dumps(checks.dig(records[number], name), sort_keys=True) for number in EXAMPLE_NUMBERS}
        assert len(values) == 1, f"{name} differs between the examples"


def test_plan09_scan_example_carries_every_field_of_the_scan_table() -> None:
    """Example 7 has each field the "Scan record (line 1)" table lists."""
    listed = spec.scan_record_fields()
    assert len(listed) >= 12
    assert [name for name in listed if checks.dig(spec.examples()[7], name) is None] == []

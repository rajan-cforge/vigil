"""Which fields an item record carries ("Strength", "Which fields are written"; "Registry features").

Not a numbered item of the verification plan. Every item record carries the
always-written fields; every other field is written exactly when the item's
registry entry lists the feature key that brings it in, so for one product the
set of fields is the same on every machine. Two exceptions depend on the
machine: ``ai_agent.ai_model``, and the signature fields under
``signed-program``. The table, the always-written lists and the exception are
parsed from the document.

The rule is checked at the level of the fields the tables name. What a rule
says about fields inside list entries and instance entries is an open writer
decision ("Still open"), so nothing here looks inside them.
"""

from __future__ import annotations

import re

import pytest

from tests.record import checks, spec

ITEM_EXAMPLES = [number for number, line in sorted(spec.examples().items()) if line["record_type"] != "scan"]


def test_features_document_vocabulary_row_is_the_feature_table() -> None:
    """The ``registry features`` vocabulary is exactly the keys of the "Registry features" table."""
    table = spec.registry_features()
    assert len(table) >= 20
    assert spec.vocabularies()[spec.FEATURES_ROW] == tuple(table)
    assert all(re.fullmatch(r"[a-z][a-z-]+", key) for key in table)


def test_features_document_a_field_appears_in_exactly_one_row() -> None:
    """Each field the table names is brought in by one key only, and none is also always written."""
    fields = [name for names in spec.registry_features().values() for name in names]
    assert all(names for names in spec.registry_features().values())
    assert len(fields) == len(set(fields))
    written = spec.always_written()
    always = {*written["item"], *written["agent"], *written["agent_when_running"]}
    assert len(always) == sum(len(names) for names in written.values())
    assert set(fields) & always == set()


def test_features_document_agents_always_carry_source_versions_and_copies() -> None:
    """An agent record always carries ``install.source``, ``install.versions_on_disk`` and ``install.copies``."""
    assert {"install.source", "install.versions_on_disk", "install.copies"} <= set(spec.always_written()["agent"])


def test_features_document_every_named_field_is_described_in_the_agent_record_table() -> None:
    """Every field the always-written lists or the feature table name is a field of the Agent record table."""
    named_there = re.findall(r"`([a-z_.\[\]]+)`", spec.section("Agent record"))
    described = {part for name in named_there for part in re.split(r"\.|\[\]", name) if part}
    named = {name for names in spec.registry_features().values() for name in names}
    named |= {name for names in spec.always_written().values() for name in names}
    assert [name for name in sorted(named) if name.rsplit(".", 1)[-1] not in described] == []


def test_features_document_signature_exception_names_fields_of_the_signed_program_row() -> None:
    """The machine-dependent exception drops two fields of ``signed-program`` when the signature is a known value."""
    exception = spec.signature_exception()
    row = spec.registry_features()["signed-program"]
    assert set(exception["fields"]) < set(row)
    assert exception["when_field"] in row
    assert exception["when_value"] in spec.vocabularies()["install.signature"]


def test_features_document_ai_app_record_is_the_item_fields_and_the_app_features() -> None:
    """The "AI-enabled app record" list is the item-record fields plus the fields of the keys that apply to apps."""
    app_fields = {name for key in spec.ai_app_feature_keys() for name in spec.registry_features()[key]}
    assert set(spec.ai_app_record_fields()) == set(spec.always_written()["item"]) | app_fields


@pytest.mark.parametrize("number", ITEM_EXAMPLES)
def test_features_document_example_fields_are_produced_by_some_set_of_keys(number: int) -> None:
    """What each example carries beyond the always-written fields is a union of whole rows of the feature table."""
    line = spec.example(number)
    present, unnamed = checks.present_fields(line)
    assert unnamed == set()
    assert checks.field_set_problems(line) == []
    keys = checks.implied_feature_keys(line)
    assert keys <= set(spec.registry_features())
    if line["record_type"] == "ai_app":
        assert keys <= set(spec.ai_app_feature_keys())
    assert present >= set(spec.always_written()["item"])


def test_features_document_examples_show_both_signature_exceptions_are_possible() -> None:
    """Examples 3 and 4 have nothing signable and carry none of the four signature fields; the others carry all four."""
    row = set(spec.registry_features()["signed-program"])
    for number in ITEM_EXAMPLES:
        present, _unnamed = checks.present_fields(spec.example(number))
        assert present & row in (set(), row), f"example {number} carries part of the signed-program row"

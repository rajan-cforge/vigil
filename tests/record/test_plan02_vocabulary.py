"""Verification plan item 2: the vocabulary test.

Every vocabulary value the writer can emit is in the document's tables, and the
reverse. The tables are parsed from the document; nothing is copied by hand.
"""

from __future__ import annotations

import re

import pytest

from tests.record import checks, spec
from tests.record.conftest import Product

NOT_GROUPS_IN_WIDEST = ("bypass-mode", "auto-mode", "narrow-rules-only", "no-allow-rules")


def test_plan02_document_every_vocabulary_row_parses_to_a_list_without_repeats() -> None:
    """Each closed vocabulary has at least one value and names none twice."""
    lists = spec.vocabularies()
    assert len(lists) >= 40
    assert [name for name, values in lists.items() if not values] == []
    assert [name for name, values in lists.items() if len(set(values)) != len(values)] == []


def test_plan02_document_rows_that_are_not_word_lists_still_parse() -> None:
    """The type-id pairs and the rule-set reference pattern are read from their rows."""
    types = spec.agent_types()
    assert set(types) >= {0, 1, 99}
    assert types[99] is None
    assert all(types[number] for number in types if number != 99)
    shapes = {row: re.compile(pattern) for row, pattern in spec.patterns().items()}
    assert sorted(shapes) == sorted(
        [
            spec.REFERENCE_ROW,
            spec.PROJECT_ROW,
            spec.POWERS_ROW,
            spec.REGISTRY_ID_ROW,
            spec.VERSION_ROW,
            spec.TEAM_ID_ROW,
        ]
    )
    reference = shapes[spec.REFERENCE_ROW]
    good = ("managed", "user", "user-local", "project:~/work/acme", "local:/srv/acme", "local:[omitted]")
    assert all(reference.match(text) for text in good)
    assert not any(reference.match(text) for text in ("p1/project", "project", "project:", "user:~/x", "user "))
    assert all(shapes[spec.PROJECT_ROW].match(text) for text in ("~/work/acme", "/srv/acme", "[omitted]"))
    assert not any(shapes[spec.PROJECT_ROW].match(text) for text in ("p3", "work/acme", "~", "~/"))
    assert set(checks.PATTERN_FIELDS.values()) == set(shapes)


def test_plan02_document_checker_maps_every_closed_vocabulary_and_no_other() -> None:
    """Every vocabulary row is tied to a place in the record by the test-side checks, and the reverse."""
    used = (
        set(checks.FIELD_VOCABULARY.values())
        | set(checks.KEY_VOCABULARY.values())
        | set(checks.SUFFIX_VOCABULARY.values())
        | {checks.READER_STATE_ROW, spec.READER_REASON_ROW, spec.YES_NO_ROW}
    )
    # The registry features row is a vocabulary of the registry entry, not of a field in the record:
    # the record carries the fields a key brings in, never the key itself.
    assert used == set(spec.vocabularies()) - {spec.FEATURES_ROW}


def test_plan02_document_omit_names_agree_between_table_and_vocabulary() -> None:
    """The "How a company leaves things out" table and the ``disclosure.omitted`` row list the same names."""
    assert sorted(spec.omit_names()) == sorted(spec.vocabularies()["disclosure.omitted"])


def test_plan02_document_rule_groups_agree_between_tables() -> None:
    """Every group of the "Rule groups" table and every group in a widest list is in the rule-group vocabulary."""
    groups = set(spec.vocabularies()["rule group"])
    assert set(spec.rule_group_rows()) <= groups
    in_force = spec.vocabularies()["widest_in_force"]
    assert set(in_force) - set(NOT_GROUPS_IN_WIDEST) <= groups
    assert set(spec.rule_group_rows()) <= set(in_force)


def test_plan02_document_widest_configured_is_widest_in_force_without_its_first_value() -> None:
    """A mode is not a configured rule: the configured order is the in-force order minus the two modes, bypass-mode
    and auto-mode (owner, 2026-12-05)."""
    in_force = spec.vocabularies()["widest_in_force"]
    assert in_force[:2] == ("bypass-mode", "auto-mode")
    assert spec.vocabularies()["widest_configured"] == in_force[2:]


def test_plan02_document_a_program_belongs_to_one_rule_group_only() -> None:
    """No program is listed under two groups, so grouping never depends on which list is tried first."""
    seen: dict[str, str] = {}
    twice: list[str] = []
    for group, programs in spec.rule_group_programs().items():
        for program in programs:
            if program in seen:
                twice.append(f"{program}: {seen[program]} and {group}")
            seen[program] = group
    assert twice == []


def test_plan02_document_default_mode_is_the_starting_modes_plus_not_set() -> None:
    """The rule-set ``default_mode`` vocabulary is every ``starting_mode`` value and ``not-set``."""
    lists = spec.vocabularies()
    assert lists[spec.DEFAULT_MODE_ROW] == (*lists["starting_mode"], "not-set")


def test_plan02_document_names_the_same_four_vocabulary_bound_common_fields_in_three_places() -> None:
    """Versioning, Vocabularies and the reader rules name the same four fields, each a vocabulary row and checked."""
    named = spec.vocabulary_common_fields()
    assert sorted(named) == ["Versioning", "Vocabularies", "What the fleet reader checks"]
    assert len({frozenset(fields) for fields in named.values()}) == 1
    fields = set(named["Versioning"])
    assert len(fields) == 4
    assert fields <= set(spec.vocabularies())
    assert {name.split(".")[0] for name in fields} <= set(spec.common_fields()) | {"context", "disclosure"}
    assert fields <= set(checks.FIELD_VOCABULARY.values())


def test_plan02_document_ports_and_team_ids_follow_their_rows() -> None:
    """The ``port`` row is a range of whole numbers and the ``install.team_id`` row a shape; the examples fit both."""
    low, high = spec.port_range()
    assert (low, high) == (1, 65535)
    shape = re.compile(spec.patterns()[spec.TEAM_ID_ROW])
    for number, line in spec.examples().items():
        team = checks.dig(line, "install.team_id.value")
        assert team is None or shape.match(team), f"example {number}"
        for entry in checks.dig(line, "exposure.listening.value") or []:
            assert type(entry["port"]) is int and low <= entry["port"] <= high, f"example {number}"


@pytest.mark.happy
def test_plan02_vocabulary_product_lists_equal_the_document_tables(product: Product) -> None:
    """The writer's vocabularies and the document's tables hold the same values in the same order, both ways."""
    ours = spec.vocabularies()
    theirs = {name: tuple(values) for name, values in product.constant("VOCABULARIES").items()}
    assert sorted(theirs) == sorted(ours)
    assert [name for name in ours if theirs[name] != ours[name]] == []


@pytest.mark.happy
def test_plan02_vocabulary_product_rule_group_programs_equal_the_document_table(product: Product) -> None:
    """The programs in each rule group are the ones the "Rule groups" table lists, both ways."""
    theirs = {name: tuple(values) for name, values in product.constant("RULE_GROUP_PROGRAMS").items()}
    assert theirs == spec.rule_group_programs()

"""Verification plan item 6: the composite test.

A list with one ``likely`` part is ``likely``; ``widest_configured`` with an
unread project is ``partial``; ``widest_in_force`` is ``likely`` when the dropped
range is uncertain and ``unknown`` when its starting mode or its own rule sets
are unread. The dropped range is checked against the document's table "What
each starting mode sets aside", read from the document.
"""

from __future__ import annotations

import pytest

from tests.record import checks, spec


def _list_with_parts(whole: str, *parts: str | None) -> dict:
    """Return example 1 with ``credentials.used`` given this strength and one entry per listed part strength."""
    line = spec.example(1)
    used = line["credentials"]["used"]
    template = {key: value for key, value in used["value"][0].items() if key not in ("strength", "basis")}
    used["strength"] = whole
    used["value"] = [
        dict(template) if part is None else {**template, "strength": part, "basis": ["transcript"]} for part in parts
    ]
    return line


def test_plan06_document_example_list_states_every_part_and_takes_the_weakest() -> None:
    """Example 1's ``credentials.used`` has parts that differ: each states its own strength, the whole is the
    weakest.
    """
    used = spec.examples()[1]["credentials"]["used"]
    assert all(checks.is_part(entry) for entry in used["value"]), "where parts differ, none inherits"
    stated = [entry["strength"] for entry in used["value"]]
    assert len(set(stated)) > 1
    assert used["strength"] == max(stated, key=checks.rank)


@pytest.mark.parametrize(
    ("whole", "parts", "valid"),
    [
        ("likely", ("exact", "likely"), True),
        ("likely", ("likely", "exact", "verified"), True),
        ("exact", (None, None), True),
        ("exact", ("exact", "exact"), True),
        ("likely", ("exact", None), False),
        ("exact", ("likely", None), False),
        ("exact", ("exact", "likely"), False),
        ("likely", ("exact", "exact"), False),
    ],
)
def test_plan06_document_test_side_check_applies_the_weakest_part_rule(
    whole: str, parts: tuple[str | None, ...], valid: bool
) -> None:
    """A list is all plain entries or all parts; with one ``likely`` part the whole must be ``likely``."""
    problems = [problem for problem in checks.schema_problems(_list_with_parts(whole, *parts)) if "used" in problem]
    assert (problems == []) is valid


def test_plan06_document_nested_answers_do_not_set_the_strength_of_the_list() -> None:
    """Example 4's instance list is ``exact`` although an answer nested in its entry is ``unknown``."""
    instances = spec.examples()[4]["run"]["instances"]
    nested = [
        node["strength"]
        for _path, node in checks.walk(instances["value"])
        if isinstance(node, dict) and "strength" in node
    ]
    assert "unknown" in nested
    assert instances["strength"] != "unknown"
    assert not any(checks.is_part(entry) for entry in instances["value"])


def test_plan06_document_example_roll_ups_follow_the_rule_group_rules() -> None:
    """Example 1 shows partial ``widest_configured`` and a ``likely`` uncertain range; example 4 the unknown case."""
    first = spec.examples()[1]
    configured = first["permissions"]["agent"]["widest_configured"]
    projects = first["permissions"]["agent"]["projects"]["value"]
    assert projects["read"] < projects["known"]
    assert (configured["strength"], configured["coverage"]) == ("exact", "partial")
    uncertain = [
        instance
        for instance in first["run"]["instances"]["value"]
        if instance["dropped_in_starting_mode"]["value"]["low"] != instance["dropped_in_starting_mode"]["value"]["high"]
    ]
    assert uncertain
    assert all(instance["widest_in_force"]["strength"] == "likely" for instance in uncertain)
    unread = spec.examples()[4]["run"]["instances"]["value"][0]
    assert unread["starting_mode"]["strength"] == "unknown"
    assert unread["widest_in_force"]["strength"] == "unknown"
    assert "dropped_in_starting_mode" not in unread


def test_plan06_document_starting_mode_table_names_only_known_modes_and_groups() -> None:
    """The table "What each starting mode sets aside" uses starting modes and rule groups from the vocabularies."""
    table = spec.dropped_groups()
    assert table
    assert set(table) <= set(spec.vocabularies()["starting_mode"])
    for certain, possible in table.values():
        assert certain
        assert set(certain) | set(possible) <= set(spec.vocabularies()["rule group"])
        assert not set(certain) & set(possible)


def test_plan06_document_bypass_row_leaves_the_range_out() -> None:
    """The starting-mode table says the range does not arise in bypass mode and is left out, not written as unknown."""
    rows = spec.modes_without_a_range()
    assert list(rows) == ["bypass"]
    assert "`dropped_in_starting_mode` is left out" in rows["bypass"]
    assert "`bypass-mode`" in rows["bypass"]
    assert "bypass" not in spec.dropped_groups()

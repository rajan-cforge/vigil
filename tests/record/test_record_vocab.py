"""The vocabulary tables are shared by the writer and the validator, so nothing may change them."""

from __future__ import annotations

import pytest

from tests.record import spec
from tests.record.conftest import Product


@pytest.mark.unhappy
@pytest.mark.parametrize("name", ["VOCABULARIES", "RULE_GROUP_PROGRAMS"])
def test_vocabularies_cannot_be_changed(product: Product, name: str) -> None:
    """Adding a row, or a value to a row, fails."""
    table = product.constant(name)
    with pytest.raises(TypeError):
        table["new-row"] = ("value",)  # type: ignore[index]
    first = next(iter(table))
    with pytest.raises(AttributeError):
        table[first].append("value")  # type: ignore[union-attr]


@pytest.mark.happy
@pytest.mark.parametrize("row", sorted(spec.vocabularies()))
def test_in_vocabulary_accepts_every_value_of_every_row(product: Product, row: str) -> None:
    """Each value the document lists for a row is in that row."""
    lookup = product.function("in_vocabulary")
    assert all(lookup(row, value) for value in spec.vocabularies()[row])


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("row", "value"),
    [
        ("install.kind", "quantum-installer"),
        ("install.kind", "App"),
        ("install.kind", ""),
        ("install.kind", None),
        ("install.kind", ["app"]),
        ("strength", "app"),
        ("no such row", "app"),
        ("", ""),
    ],
)
def test_in_vocabulary_refuses_a_value_outside_its_row(product: Product, row: str, value: object) -> None:
    """A value from another row, a changed case, a non-string or an unknown row is not in the vocabulary."""
    assert product.function("in_vocabulary")(row, value) is False


@pytest.mark.happy
@pytest.mark.parametrize("program", ["nice", "command"])
def test_rule_group_programs_put_the_wrappers_nice_and_command_in_runs_other_commands(
    product: Product, program: str
) -> None:
    """nice and command run another command; followed only by a wildcard, a rule on them is runs-other-commands."""
    assert program in product.constant("RULE_GROUP_PROGRAMS")["runs-other-commands"]


@pytest.mark.happy
@pytest.mark.parametrize("rule", ["Bash(nice *)", "Bash(command *)", "Bash(nice:*)"])
def test_rule_group_programs_group_a_wrapper_rule_with_only_a_wildcard_as_runs_other_commands(rule: str) -> None:
    """The reader's grouping, which reads RULE_GROUP_PROGRAMS, puts these rules in runs-other-commands."""
    from vigil.readers.rules import group_allow_rule

    assert group_allow_rule(rule) == "runs-other-commands"

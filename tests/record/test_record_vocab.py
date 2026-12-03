"""The vocabulary tables are shared by the writer and the validator, so nothing may change them."""

from __future__ import annotations

import pytest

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

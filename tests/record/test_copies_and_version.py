"""Several copies, and the highest version ("Strength", "Several copies"; "OCSF", the ``version`` row).

Not a numbered item of the verification plan. ``ai_agent.version`` is the
highest installed version: versions are split on the separators the document
names and compared part by part, whole numbers as numbers, other parts as
text, a number above text; an extra whole-number part ranks a version higher
and an extra text part ranks it lower. Where several copies are installed,
``install.identifier``, ``source``, ``state`` and ``signature`` describe the
copy with the highest version, and ``install.versions_on_disk`` lists each
distinct version once.

Two versions that compare equal part by part, and several copies holding the
highest version, are open writer decisions ("Still open"); no test here uses
either.
"""

from __future__ import annotations

import pytest

from tests.record import checks, spec


def test_version_document_states_ordered_pairs_and_the_comparison_follows_them() -> None:
    """The document's own pairs (``1.0.1`` above ``1.0``, ``1.0-rc1`` below ``1.0``) hold under the test-side order."""
    pairs = spec.version_order_pairs()
    assert len(pairs) >= 2
    for higher, lower in pairs:
        assert checks.compare_versions(higher, lower) == 1
        assert checks.compare_versions(lower, higher) == -1
    assert set(spec.version_separators()) == set(".+-")


@pytest.mark.parametrize(
    ("higher", "lower"),
    [("1.10.0", "1.2.3"), ("1.10.0", "1.10.0-rc1"), ("2", "1.99.99"), ("1.0.0", "1.0.beta"), ("1.0+2", "1.0+1")],
)
def test_version_document_order_compares_whole_numbers_as_numbers_and_ranks_a_number_above_text(
    higher: str, lower: str
) -> None:
    """Whole-number parts compare as numbers, not as text, and a number ranks above text in the same place."""
    assert checks.compare_versions(higher, lower) == 1
    assert checks.compare_versions(lower, higher) == -1


@pytest.mark.parametrize("number", [n for n, line in sorted(spec.examples().items()) if line["record_type"] == "agent"])
def test_version_document_example_version_is_the_highest_on_disk(number: int) -> None:
    """Each agent example's ``ai_agent.version`` is the highest of its ``install.versions_on_disk``, each listed
    once.
    """
    line = spec.example(number)
    on_disk = line["install"]["versions_on_disk"]["value"]
    assert len(set(on_disk)) == len(on_disk)
    assert line["ai_agent"]["version"] == max(on_disk, key=checks.version_key)

"""The ``install.signature`` states ("Strength", rules; vocabulary row ``install.signature``).

Not a numbered item of the verification plan; added for the closing edit that
introduced ``signed-intact-unsealed-extras``: a bundle whose signature validates
and fails only the strict check is neither ``signed-and-intact`` nor
``signed-and-broken``. The result of the signature check is handed to the scan
in the fixture machine, so no real signing tool runs.
"""

from __future__ import annotations

from tests.record import spec

STATES = {
    "signed-and-intact": ("yes", "yes", "yes"),
    "signed-intact-unsealed-extras": ("yes", "yes", "no"),
    "signed-and-broken": ("yes", "no", "no"),
    "unsigned": ("no", "no", "no"),
}


def test_signature_document_states_under_test_are_vocabulary_values() -> None:
    """Every state this module expects is a value of the ``install.signature`` row, and only ``not-applicable`` is
    left.
    """
    values = spec.vocabularies()["install.signature"]
    assert set(STATES) <= set(values)
    assert set(values) == set(STATES), "there is no not-applicable value: a signature that does not apply is left out"
    assert spec.vocabularies()["native_hosts[].signature"] == values


def test_signature_document_example_of_a_browser_extension_leaves_the_signature_out() -> None:
    """Example 3, a browser extension, has no ``install.signature`` at all, and no ``not-applicable`` anywhere."""
    extension = spec.examples()[3]
    assert extension["install"]["kind"]["value"] == "browser-extension"
    assert "signature" not in extension["install"]
    assert all("not-applicable" not in str(example) for example in spec.examples().values())

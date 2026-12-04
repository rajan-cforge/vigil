"""Fixtures for the record-format tests, and the product API they call.

The tests under ``tests/record/`` were written before the code (Track B) and define the
API ``vigil.record`` offers. It never reads the machine: ``write_scan``, which does, is in
``vigil.scan`` and its tests are under ``tests/scan/`` (rulings of 2026-12-03).

Constants
    VOCABULARIES: Mapping[str, tuple[str, ...]]
        Every closed vocabulary, keyed by the "Field" cell of the document's "Vocabularies"
        table with the backticks removed, values in document order. A row that says "The `X`
        values" holds X's values followed by its own. Rows that are not closed word lists
        are left out: the type-id pairs, "rule group membership", and the rows the document
        checks by a pattern.
    RULE_GROUP_PROGRAMS: Mapping[str, tuple[str, ...]]
        For each rule group whose row in "Rule groups" lists them, the programs, rules or
        tool names in the group.

Errors
    class RecordError(Exception)
        Raised by write_record when the whole file is refused. The message names what was
        refused, never a value read from the machine.

Functions
    in_vocabulary(row: str, value: object) -> bool
        Whether a value is one of the values of a closed vocabulary row.
    validate_line(line: str) -> list[str]
        Check one line as the writer must produce it. Return the problems found; an empty
        list means the line is valid.
    write_record(machine, scan_fields, agents, out_dir, *, include=(), managed_include=None,
                 machine_id=None) -> Path
        Build the scan record and one item record per agent from field-path answers, check
        each with validate_line, write the file atomically, and return its path.
    instance_uid(hardware_uuid, pid, start) -> str
        The derived instance id under "Identifiers".

The reader and the writer join this list in the pull requests that bring them. Until a
name exists, every test that needs it fails with a message naming it.
"""

from __future__ import annotations

import importlib
from collections.abc import Collection, Mapping

import pytest

PRODUCT_MODULE = "vigil.record"
DOCUMENTED_SERVER_NAMES = frozenset({"browser-driver", "example-repl", "example-computer-use"})
"""Real tool-server names the worked examples show under default disclosure: Example 1's browser-driver, a server a
plugin from a known marketplace supplies, and Example 6's two app-bundled servers, which the example treats as known
to the registry (an open writer decision in 'Still open'). The registry hands such names to the writer."""


class Product:
    """The product API, looked up at call time so a missing piece fails the test that needs it."""

    def _need(self, name: str, role: str) -> object:
        try:
            module = importlib.import_module(PRODUCT_MODULE)
        except ModuleNotFoundError as exc:
            if exc.name != PRODUCT_MODULE:
                raise
            pytest.fail(f"record {role} not implemented: {PRODUCT_MODULE}.{name} (the module does not exist)", False)
        if not hasattr(module, name):
            pytest.fail(f"record {role} not implemented: {PRODUCT_MODULE}.{name}", False)
        return getattr(module, name)

    def constant(self, name: str) -> Mapping:
        """Return one of the product's vocabulary constants."""
        found = self._need(name, "vocabulary")
        if not isinstance(found, Mapping):
            pytest.fail(f"{PRODUCT_MODULE}.{name} must be a mapping", False)
        return found

    @property
    def error(self) -> type[Exception]:
        """The product's ``RecordError``."""
        found = self._need("RecordError", "error type")
        if not (isinstance(found, type) and issubclass(found, Exception)):
            pytest.fail(f"{PRODUCT_MODULE}.RecordError must be an Exception subclass", False)
        return found

    def function(self, name: str) -> object:
        """Return one of the product's functions."""
        found = self._need(name, "function")
        if not callable(found):
            pytest.fail(f"{PRODUCT_MODULE}.{name} must be callable", False)
        return found

    def validate_line(self, line: str, *, known_server_names: Collection[str] = DOCUMENTED_SERVER_NAMES) -> list[str]:
        """Call the product's ``validate_line`` with the tool-server names the worked examples treat as known."""
        return self._need("validate_line", "line validator")(line, known_server_names=known_server_names)


@pytest.fixture
def product() -> Product:
    """The product API; touching a missing piece fails that test."""
    return Product()

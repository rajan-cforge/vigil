"""Verification plan item 10: the identifier test.

Given a record, ``machine.uid`` and the start date, trying every process id and
every second of that day reproduces no ``instance_uid``, and trying every user
id reproduces no ``user_uid``; the same search keyed on the hardware UUID does.

How the search is bounded. Every process id times every second of a day is
8.6 thousand million hashes, hours of work in a test. The search here is the
cross through the true answer: every process id at the true second and its
neighbours, and every second of the day at the true process id and its
neighbours. A derived id keyed on a printed value would be found by it.

The formulas are the document's ("Identifiers"): ``hex16`` of the hardware UUID,
of it and the user id, and of it, the process id and the start second, joined by
one colon. The document's own test vector is parsed out of it and reproduced.
When searching on printed values the tests also try plain concatenation.
"""

from __future__ import annotations

import hashlib
import math
import re

from tests.record import spec


def derive(*parts: object, separator: str = ":") -> str:
    """Return the first 16 hex characters of SHA-256 of the parts joined by the separator."""
    return hashlib.sha256(separator.join(str(part) for part in parts).encode("utf-8")).hexdigest()[:16]


def test_plan10_document_test_vector_is_reproduced_by_the_documented_formulas() -> None:
    """The three ids of the document's test vector follow from its inputs by the formulas beside it."""
    vector = spec.identifier_vector()
    hardware = vector["U"]
    assert hardware == hardware.upper()
    assert len(hardware) == 36
    assert derive(hardware) == vector["machine.uid"]
    assert derive(hardware, vector["uid"]) == vector["context.user_uid"]
    assert derive(hardware, vector["pid"], vector["start"]) == vector["instance_uid"]
    assert vector["start"] == math.floor(vector["start_time"]) != vector["start_time"]
    assert re.search("[A-F]", hardware), "the vector's UUID has hex letters, so lower-casing it would show"
    assert derive(hardware.lower()) != vector["machine.uid"]

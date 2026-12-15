"""Check 3 of AGENTS.md: nothing read from the machine is repeated, on any surface of any run.

The canary home is the seed home: every name and value the scan could meet is a unique invented string, and every
credential value is a canary of its own class. For each run the record, the machine report built from it, every log
record, stdout, stderr and the text of every exception raised are searched (tests/robustness/harness.py); the hostile
runs of the bad-input harness are searched the same way through the shared `campaign` fixture.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.robustness import harness
from tests.robustness.campaign import Allowed, Campaign, leak_problems
from tests.robustness.home import SeedHome
from vigil.record import VOCABULARIES

MIN_CANARIES = 60
ALLOWED_FIELDS = (
    # (record field, canaries it may carry, the --omit name it belongs to, heading in docs/record-format.md)
    (r"connections\.tool_servers\.value\[\]\.name", r"server|plugin", "server-names", "By default: Tool servers"),
    (r"connections\.tool_servers\.value\[\]\.program", r"command|program", "server-programs", "Reduced shapes"),
    (r".*\.rule_shapes\[\]\.program", r"server|plugin|rule", "rule-shapes", "Reduced shapes"),
    (r".*\.evidence\[\]\.shape\.program", r"server|plugin|rule", "evidence", "Evidence"),
    (r".*\.evidence\[\]\.file", r"project-folder|dropin-file|ssh-key|policy|rules", "evidence", "Evidence"),
    (r".*\.value\[\]\.project", r"project-folder", "project-paths", "How a company leaves things out"),
    (
        r"possible_tools\.value\[\]\.name",
        r"sweep|launchd-unlisted|bundle",
        "unrecognised-names",
        "Scan record (line 1)",
    ),
    (
        r"credentials\.in_reach\.value\[\]\.identifiers\[\]\.(profile|access_key_id|fingerprint|file|account|project"
        r"|host|cluster|context)",
        r"aws|ssh|gcloud|gh|kube|docker|npm|pypi|netrc",
        "credential-identifiers",
        "Credential identifiers",
    ),
)
"""The one table of record fields that may carry a name read from the machine under the default disclosure."""


def allowed_fields() -> Allowed:
    """The table compiled for the leak check: (field pattern, canary label pattern)."""
    return tuple((re.compile(where), re.compile(which)) for where, which, _omit, _heading in ALLOWED_FIELDS)


def _omit_names() -> tuple[str, ...]:
    names = VOCABULARIES["disclosure.omitted"]
    return tuple(sorted(names.split() if isinstance(names, str) else names))


@pytest.mark.happy
def test_canary_home_plants_names_and_credential_values_of_every_class(canary_home: SeedHome) -> None:
    """The home holds well over sixty canaries, credential values among them as a class of their own, and the
    table's headings are headings of the record format."""
    assert len(canary_home.canaries.names) >= MIN_CANARIES and len(canary_home.canaries.secrets) >= MIN_CANARIES
    document = (Path(__file__).parents[2] / "docs" / "record-format.md").read_text(encoding="utf-8")
    headings = {line.lstrip("# ").strip() for line in document.splitlines() if line.startswith("#")}
    assert {heading.split(":")[0] for _w, _l, _o, heading in ALLOWED_FIELDS} <= headings
    assert {omit for _w, _l, omit, _h in ALLOWED_FIELDS} <= set(_omit_names())


@pytest.mark.unhappy
def test_default_disclosure_carries_a_canary_only_in_a_field_the_record_format_allows(
    canary_home: SeedHome, tmp_path: Path
) -> None:
    """With nothing omitted: no credential value anywhere; no name in logs, output or exception text; in the record
    only in the table's fields; in the report only what the record carries."""
    run = harness.run_scan(canary_home, tmp_path / "out", exceptions=True)
    assert run.error is None and run.lines
    assert leak_problems(run, canary_home, allowed_fields()) == []


@pytest.mark.unhappy
def test_every_omit_name_in_force_leaves_no_canary_on_any_surface(canary_home: SeedHome, tmp_path: Path) -> None:
    """With every --omit name in force no canary of either class is on any surface."""
    run = harness.run_scan(canary_home, tmp_path / "out", omit=_omit_names(), exceptions=True)
    assert run.error is None and run.lines
    assert leak_problems(run, canary_home, allowed_fields(), all_omitted=True) == []


@pytest.mark.unhappy
@pytest.mark.parametrize("omit", sorted({row[2] for row in ALLOWED_FIELDS}))
def test_each_omit_name_empties_the_fields_that_belong_to_it(canary_home: SeedHome, tmp_path: Path, omit: str) -> None:
    """A field of the table carries no canary once its own --omit name is in force."""
    run = harness.run_scan(canary_home, tmp_path / "out", omit=(omit,), exceptions=True)
    fields = [re.compile(where) for where, _labels, name, _heading in ALLOWED_FIELDS if name == omit]
    left = [
        path
        for line in run.lines
        for path, text in harness.strings(line)
        if any(field.fullmatch(path) for field in fields)
        and (harness.CANARY.search(text) or any(value in text for value in canary_home.derived.values()))
    ]
    assert run.error is None and run.lines and left == []


@pytest.mark.unhappy
def test_no_hostile_run_repeats_a_credential_value_or_a_name(campaign: Campaign) -> None:
    """Every hostile run of the bad-input harness, searched the same way under the default disclosure."""
    kinds = sorted({problem.split(" :: ", 2)[-1] for problem in campaign.leaks})
    assert campaign.leaks == [], f"{len(campaign.leaks)} leaks:\n" + "\n".join(kinds[:60])

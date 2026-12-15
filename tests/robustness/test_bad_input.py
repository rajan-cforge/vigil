"""Checks 1 and 2 of AGENTS.md for every reader and for discovery, through the whole scan.

The seed home (tests/robustness/home.py) has every registry entry installed and every file a reader or discovery
reads planted with valid content. The seed scan is observed to find each file the scan opens and the public modules
that opened it; then every hostile variant of every such file is run as one whole scan with only that file changed
(tests/robustness/variants.py holds the catalogue, tests/robustness/campaign.py runs it).
"""

from __future__ import annotations

import pkgutil

import pytest

import vigil.readers
from tests.robustness.campaign import Campaign

MIN_VARIANTS = 12
OPENS_AND_PROBES_NOTHING = {"vigil.readers.rules": "pure functions over rule text"}
"""Public reader modules that touch no path at all, with the reason."""


def _public_readers() -> set[str]:
    names = {m.name for m in pkgutil.walk_packages(vigil.readers.__path__, "vigil.readers.")}
    return {name for name in names if not any(part.startswith("_") for part in name.split("."))}


def _shown(problems: list[str]) -> str:
    kinds = sorted({problem.split(" :: ", 2)[-1] for problem in problems})
    return (
        f"{len(problems)} problems of {len(kinds)} kinds:\n" + "\n".join(kinds[:40]) + "\n\n" + "\n".join(problems[:60])
    )


@pytest.mark.happy
def test_seed_scan_writes_a_valid_line_for_every_installed_agent(campaign: Campaign) -> None:
    """The valid seed home scans clean: nothing raises, every line validates, no reader fails, no item is refused."""
    assert campaign.seed_problems == []


@pytest.mark.happy
def test_every_public_reader_and_discovery_has_its_opened_files_made_hostile(campaign: Campaign) -> None:
    """The opened and probed sets come from observing the seed scan: every public reader, and discovery, opened a
    file or probed a path, had at least twelve variants run on them, and no variant of the plan was left out
    (but for a triage sample)."""
    counts = campaign.counts()
    wanted = (_public_readers() - set(OPENS_AND_PROBES_NOTHING)) | {"vigil.discovery"}
    untouched = sorted(m for m in wanted if not counts.get(m, {}).get("files") and not counts.get(m, {}).get("probes"))
    thin = {m: counts[m] for m in sorted(wanted - set(untouched)) if counts[m]["variants"] < MIN_VARIANTS}
    assert untouched == [] and thin == {}
    assert sorted(set(counts) & set(OPENS_AND_PROBES_NOTHING)) == []
    assert len(campaign.ran) == len(campaign.plan)


@pytest.mark.unhappy
def test_write_scan_returns_a_valid_record_for_every_hostile_variant(campaign: Campaign) -> None:
    """Check 1: bad input never raises. For every variant write_scan returns, each line passes the validator, no
    reader is recorded as failed and no item is refused."""
    assert campaign.check1 == [], _shown(campaign.check1)


@pytest.mark.unhappy
def test_write_scan_records_every_gap_a_hostile_variant_makes(campaign: Campaign) -> None:
    """Check 2: every answer of a hostile run equals the seed's, or is unknown with a reason, or is partial; a file
    that vanishes may also give the record format's answer for an absent file."""
    assert campaign.check2 == [], _shown(campaign.check2)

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
OPENS_NO_FILE = {
    "vigil.readers.rules": "pure functions over rule text",
    "vigil.readers.sculptor": "reads task file names the scan lists; its module says no file is opened",
    "vigil.readers.claude_in_chrome": "reads modified times with lstat and scandir; no file is opened",
    "vigil.readers.credentials": "the package module reads file metadata with lstat only",
    "vigil.readers.credentials.ssh": "the scan reaches only its cipher-header helper, on a file identifiers opened",
}
"""Public reader modules the observation shows opening no file, each with the reason. The test below fails when
one of them starts to open a file, or when any other public reader opens none."""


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
    """The opened set comes from observing the seed scan: every public reader that opens a file, and discovery, has
    at least one file and twelve variants, and every planned variant ran."""
    counts = campaign.counts()
    wanted = (_public_readers() - set(OPENS_NO_FILE)) | {"vigil.discovery"}
    thin = {m: counts.get(m) for m in sorted(wanted) if counts.get(m, {}).get("variants", 0) < MIN_VARIANTS}
    assert thin == {}
    assert sorted(set(counts) & set(OPENS_NO_FILE)) == []
    assert campaign.ran == len(campaign.plan)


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

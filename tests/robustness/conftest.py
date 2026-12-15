"""Session fixtures of the robustness harnesses: nothing reads the real machine, and the campaign runs once."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.robustness import campaign as campaigns
from tests.robustness import harness
from tests.robustness.home import SeedHome, build_seed_home

_MANIFEST: dict[str, object] = {}


@pytest.fixture(scope="package", autouse=True)
def _no_real_machine() -> Iterator[None]:
    """Snapshots come from the seed home's mapping; the real process and socket tables fail the run if reached."""
    from vigil import runstate
    from vigil.runstate import exposure

    def refused(*_args: object) -> None:
        raise AssertionError("the harness reached the real machine")

    patch = pytest.MonkeyPatch()
    patch.setattr(runstate, "snapshot_processes", refused)
    patch.setattr(runstate, "snapshot_launchd_pids", refused)
    patch.setattr(exposure, "_load_socket_api", refused)
    patch.setattr(exposure, "snapshot_listeners", lambda _state: exposure.ListenerSnapshot(()))
    yield
    patch.undo()


@pytest.fixture(scope="session")
def campaign(tmp_path_factory: pytest.TempPathFactory) -> campaigns.Campaign:
    """Every hostile variant of every file the seed scan opens, run once for both harnesses (the shared fixture)."""
    from tests.robustness.test_no_repeat import allowed_fields

    found = campaigns.run_campaign(tmp_path_factory.mktemp("hostile"), allowed_fields())
    _MANIFEST["bad_input"] = found.counts()
    dump = os.environ.get("VIGIL_HARNESS_PROBLEMS")
    if dump:  # Every problem of the session's runs, for triage; fixture names and invented values only.
        problems = {"check1": found.check1, "check2": found.check2, "check3": found.leaks, "ran": len(found.ran)}
        Path(dump).write_text(json.dumps(problems, indent=1), encoding="utf-8")
    return found


@pytest.fixture(scope="session")
def canary_home(tmp_path_factory: pytest.TempPathFactory) -> SeedHome:
    """The canary home of the no-repeat harness: the same seed home, planted once for its own runs."""
    seed = build_seed_home(tmp_path_factory.mktemp("canary"))
    planted = len(seed.canaries.names) + len(seed.canaries.secrets) + len(seed.derived)
    _MANIFEST["no_repeat"] = {"canaries": planted, "surfaces": list(harness.SURFACES)}
    return seed


def pytest_sessionfinish() -> None:
    """Write the manifest the mission's done check reads, counted from what actually ran."""
    target = os.environ.get("VIGIL_HARNESS_MANIFEST")
    if target and _MANIFEST:
        Path(target).write_text(json.dumps(_MANIFEST, indent=1, sort_keys=True), encoding="utf-8")

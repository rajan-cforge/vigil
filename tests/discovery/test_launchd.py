from __future__ import annotations

import os
import plistlib
from pathlib import Path

import pytest

from vigil.discovery import Roots, discover
from vigil.registry import RegistryEntry, Tri, TriValue
from vigil.runstate import ProcessInfo, compute_run_states

_USER_LABEL = "example.user"
_SYSTEM_LABEL = "example.system"


@pytest.fixture
def launch_roots(tmp_path: Path) -> Roots:
    home = tmp_path / "home"
    system = tmp_path / "Library" / "LaunchAgents"
    (home / "Library" / "LaunchAgents").mkdir(parents=True)
    system.mkdir(parents=True)
    return Roots(home, (), tmp_path / "brew", system_launch_agents=(system,))


def _entry(label: str) -> RegistryEntry:
    return RegistryEntry(
        slug=label.replace(".", "-"),
        name="Fixture Agent",
        install_kind="package",
        tier="agent",
        tier_reason="Offers a fixture agent.",
        tier_basis="vendor-documentation",
        tier_claims=("D1",),
        launchd_labels=(label,),
    )


def _plist(folder: Path, name: str, **fields: object) -> Path:
    path = folder / name
    path.write_bytes(plistlib.dumps(fields, fmt=plistlib.FMT_BINARY))
    return path


@pytest.mark.happy
def test_discover_matches_launchd_labels_in_user_and_system_folders(launch_roots: Roots) -> None:
    program = launch_roots.home / "worker"
    program.touch()
    alias = launch_roots.home / "linked worker"
    alias.symlink_to(program)
    user_job = _plist(
        launch_roots.home / "Library" / "LaunchAgents", "renamed.plist", Label=_USER_LABEL, Program=str(alias)
    )
    system_job = _plist(
        launch_roots.system_launch_agents[0], "system job.plist", Label=_SYSTEM_LABEL, Program=str(program)
    )

    user, system = discover((_entry(_USER_LABEL), _entry(_SYSTEM_LABEL)), launch_roots)

    assert user.launchd_programs == {_USER_LABEL: str(program.resolve())}
    assert system.launchd_programs == {_SYSTEM_LABEL: str(program.resolve())}
    assert user.installed == system.installed == TriValue(Tri.YES)
    assert user.components[0].path == str(user_job.resolve())
    assert system.components[0].path == str(system_job.resolve())
    assert user.anchors == system.anchors == ()
    process = ProcessInfo(45, 1, 501, str(program.resolve()))
    states = compute_run_states((user, system), [process], {_USER_LABEL: 45}, uid=501, self_pid=99)
    assert states[user.id].processes[0].via == "launchd"
    assert states[system.id].state == "not-running"


@pytest.mark.unhappy
def test_discover_does_not_treat_a_plist_filename_as_a_label(launch_roots: Roots) -> None:
    program = launch_roots.home / "unrelated"
    program.touch()
    _plist(
        launch_roots.home / "Library" / "LaunchAgents",
        f"{_USER_LABEL}.plist",
        Label="example.other",
        Program=str(program),
    )

    (agent,) = discover((_entry(_USER_LABEL),), launch_roots)

    assert agent.installed == TriValue(Tri.NO)
    assert not agent.launchd_programs


@pytest.mark.unhappy
def test_discover_reports_unreadable_launchd_property_list(
    launch_roots: Roots, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = _plist(launch_roots.home / "Library" / "LaunchAgents", f"{_USER_LABEL}.plist", Label=_USER_LABEL)
    actual_open = os.open

    def fixture_open(path, flags, mode=0o777, *, dir_fd=None):
        if Path(path).name == job.name:
            raise PermissionError
        return actual_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", fixture_open)
    (agent,) = discover((_entry(_USER_LABEL),), launch_roots)

    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "unreadable"
    assert not agent.launchd_programs


@pytest.mark.unhappy
def test_discover_keeps_launchd_labels_in_unsearched_system_folders_unknown(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / "Library" / "LaunchAgents").mkdir(parents=True)
    (agent,) = discover((_entry(_SYSTEM_LABEL),), Roots(home, (), tmp_path / "brew"))

    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "not-looked-at"
    assert not agent.launchd_programs

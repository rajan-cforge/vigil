from __future__ import annotations

import os
import plistlib
from contextlib import contextmanager
from dataclasses import replace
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
        paths=("{home}/fixture-package",),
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
@pytest.mark.parametrize("kind", ["app", "package", "built-in-feature"])
def test_discover_launchd_absence_does_not_hide_an_unsearched_primary_location(launch_roots: Roots, kind: str) -> None:
    entry = replace(
        _entry(_USER_LABEL), install_kind=kind, paths=(), bundle_ids=("example.app",) if kind == "app" else ()
    )

    (agent,) = discover((entry,), launch_roots)

    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "not-looked-at"
    assert not agent.launchd_programs


@pytest.mark.unhappy
def test_discover_rejects_an_oversized_binary_launchd_plist_before_reading_selected_values(
    launch_roots: Roots, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = launch_roots.home / "fixture-executable"
    program.touch()
    job = _plist(
        launch_roots.system_launch_agents[0],
        f"{_SYSTEM_LABEL}.plist",
        Label=_SYSTEM_LABEL,
        Program=str(program),
        Padding=b"x" * 65536,
    )
    _guard_payload_reads(monkeypatch, job, str(program).encode())

    (agent,) = discover((_entry(_SYSTEM_LABEL),), launch_roots)

    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "unreadable"
    assert not agent.launchd_programs


@pytest.mark.happy
@pytest.mark.parametrize(("letter", "length"), [("x", 4096), ("é", 2048)])
def test_discover_accepts_binary_launchd_strings_at_the_limit(launch_roots: Roots, letter: str, length: int) -> None:
    label = letter * length
    program = launch_roots.home / "fixture-executable"
    program.touch()
    _plist(launch_roots.system_launch_agents[0], "at-limit.plist", Label=label, Program=str(program))

    (agent,) = discover((replace(_entry(_SYSTEM_LABEL), launchd_labels=(label,)),), launch_roots)

    assert agent.installed == TriValue(Tri.YES)
    assert agent.launchd_programs == {label: str(program)}


@pytest.mark.unhappy
@pytest.mark.parametrize(("letter", "length", "encoding"), [("x", 4097, "ascii"), ("é", 2049, "utf-16be")])
def test_discover_rejects_overlong_binary_launchd_strings_before_reading_them(
    launch_roots: Roots, monkeypatch: pytest.MonkeyPatch, letter: str, length: int, encoding: str
) -> None:
    label = letter * length
    program = launch_roots.home / "fixture-executable"
    program.touch()
    job = _plist(
        launch_roots.system_launch_agents[0],
        f"{_SYSTEM_LABEL}.plist",
        Label=_SYSTEM_LABEL,
        Program=str(program),
        **{label: "invented metadata"},
    )
    _guard_payload_reads(monkeypatch, job, label.encode(encoding))

    (agent,) = discover((_entry(_SYSTEM_LABEL),), launch_roots)

    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "unreadable"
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


@pytest.mark.happy
def test_discover_launchd_reads_only_selected_binary_fields(
    launch_roots: Roots, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = launch_roots.home / "worker"
    program.touch()
    argument = b"invented argument fixture"
    environment_value = b"invented environment fixture"
    job = _plist(
        launch_roots.home / "Library" / "LaunchAgents",
        "renamed.plist",
        Label=_USER_LABEL,
        Program=str(program),
        ProgramArguments=[str(program), argument.decode()],
        EnvironmentVariables={"FIXTURE_NAME": environment_value.decode()},
    )
    _guard_payload_reads(monkeypatch, job, argument, environment_value)

    (agent,) = discover((_entry(_USER_LABEL),), launch_roots)

    assert agent.launchd_programs == {_USER_LABEL: str(program.resolve())}


def _guard_payload_reads(monkeypatch: pytest.MonkeyPatch, job: Path, *payloads: bytes) -> None:
    data = job.read_bytes()
    protected = [(data.index(value), data.index(value) + len(value)) for value in payloads]
    original = os.fdopen

    class GuardedFile:
        def __init__(self, file):
            self.file = file

        def seek(self, position, whence=0):
            return self.file.seek(position, whence)

        def tell(self):
            return self.file.tell()

        def read(self, count):
            start = self.file.tell()
            assert count >= 0
            assert all(start + count <= first or start >= last for first, last in protected)
            return self.file.read(count)

    @contextmanager
    def fixture_fdopen(fd, mode, buffering=-1):
        with original(fd, mode, buffering) as file:
            assert buffering == 0
            yield GuardedFile(file)

    monkeypatch.setattr(os, "fdopen", fixture_fdopen)


@pytest.mark.happy
def test_discover_reads_xml_launchd_metadata_without_other_fields(launch_roots: Roots) -> None:
    program = launch_roots.home / "worker & utility"
    program.touch()
    job = launch_roots.home / "Library" / "LaunchAgents" / "renamed.plist"
    job.write_bytes(plistlib.dumps({"Label": _USER_LABEL, "Program": str(program)}, fmt=plistlib.FMT_XML))

    (agent,) = discover((_entry(_USER_LABEL),), launch_roots)

    assert agent.installed == TriValue(Tri.YES)
    assert agent.launchd_programs == {_USER_LABEL: str(program.resolve())}


@pytest.mark.unhappy
def test_discover_leaves_xml_unknown_without_reading_opaque_values(
    launch_roots: Roots, monkeypatch: pytest.MonkeyPatch
) -> None:
    environment_value = b"invented environment fixture"
    job = launch_roots.home / "Library" / "LaunchAgents" / f"{_USER_LABEL}.plist"
    job.write_bytes(
        plistlib.dumps(
            {"EnvironmentVariables": {"FIXTURE_NAME": environment_value.decode()}, "Label": _USER_LABEL},
            fmt=plistlib.FMT_XML,
        )
    )
    _guard_payload_reads(monkeypatch, job, environment_value)

    (agent,) = discover((_entry(_USER_LABEL),), launch_roots)

    assert agent.installed.reason == "not-looked-at"
    assert not agent.launchd_programs


@pytest.mark.unhappy
def test_discover_treats_trailing_non_xml_as_unreadable(launch_roots: Roots) -> None:
    program = launch_roots.home / "worker"
    program.touch()
    job = launch_roots.home / "Library" / "LaunchAgents" / f"{_USER_LABEL}.plist"
    job.write_bytes(plistlib.dumps({"Label": _USER_LABEL, "Program": str(program)}) + b"trailing fixture")
    (agent,) = discover((_entry(_USER_LABEL),), launch_roots)
    assert agent.installed.reason == "unreadable"
    assert not agent.launchd_programs


@pytest.mark.unhappy
def test_discover_does_not_select_between_conflicting_launchd_programs(launch_roots: Roots) -> None:
    for folder, name in (
        (launch_roots.home / "Library" / "LaunchAgents", "user-program"),
        (launch_roots.system_launch_agents[0], "system-program"),
    ):
        program = launch_roots.home / name
        program.touch()
        _plist(folder, f"{_USER_LABEL}.plist", Label=_USER_LABEL, Program=str(program))

    (agent,) = discover((_entry(_USER_LABEL),), launch_roots)

    assert agent.installed.state == Tri.UNKNOWN
    assert not agent.launchd_programs


@pytest.mark.unhappy
def test_discover_does_not_use_launchd_arguments_in_place_of_program(launch_roots: Roots) -> None:
    program = launch_roots.home / "worker"
    program.touch()
    _plist(
        launch_roots.home / "Library" / "LaunchAgents",
        f"{_USER_LABEL}.plist",
        Label=_USER_LABEL,
        ProgramArguments=[str(program)],
    )
    (agent,) = discover((_entry(_USER_LABEL),), launch_roots)

    assert agent.installed.reason == "not-looked-at"
    assert not agent.launchd_programs

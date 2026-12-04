"""Tests for python -m vigil.scan: the command line builds this Mac's machine mapping and hands it to write_scan.

Every test replaces the process and launchd snapshots and write_scan itself, and points HOME at a temporary folder,
so nothing here reads the real machine or writes a record.
"""

from __future__ import annotations

import os
import platform
from pathlib import Path

import pytest

from vigil.scan import ScanError
from vigil.scan import __main__ as cli

DOCUMENTED_MANAGED = Path("/" + "Library/Application Support/ClaudeCode/managed-settings.json")
"""Claims K2: the managed settings file on macOS."""
HARDWARE_UUID = "12345678-ABCD-4EF0-9ABC-DEF012345678"


@pytest.fixture(autouse=True)
def _no_real_machine(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cli, "snapshot_processes", lambda: ())
    monkeypatch.setattr(cli, "snapshot_launchd_pids", lambda: {})
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    def refused(*_args: object, **_options: object) -> Path:
        raise AssertionError("the test did not replace write_scan")

    monkeypatch.setattr(cli, "write_scan", refused)


def _capture(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    seen: dict[str, object] = {}

    def fake(machine: dict, out_dir: Path, **options: object) -> Path:
        seen.update(machine=machine, out_dir=out_dir, options=options)
        return out_dir / "vigil-example.jsonl"

    monkeypatch.setattr(cli, "write_scan", fake)
    return seen


@pytest.mark.happy
def test_machine_mapping_supplies_the_documented_managed_settings_path(tmp_path: Path) -> None:
    """Without the managed path every real scan would report managed policy as not looked at."""
    machine = cli.machine_mapping(tmp_path, hardware_uuid=HARDWARE_UUID)
    assert machine["claude_code_managed_settings"] == DOCUMENTED_MANAGED


@pytest.mark.happy
def test_machine_mapping_gives_this_user_its_folders_and_the_snapshots(tmp_path: Path) -> None:
    """The user, the process, the clock, the discovery roots and both snapshots are this Mac's."""
    machine = cli.machine_mapping(tmp_path, hardware_uuid=HARDWARE_UUID)
    assert machine["hardware_uuid"] == HARDWARE_UUID
    assert machine["user_id"] == os.getuid() and machine["self_pid"] == os.getpid()
    assert isinstance(machine["now"], float) and machine["now"] > 0
    roots = machine["roots"]
    assert roots.home == tmp_path and tmp_path / "Applications" in roots.applications
    assert Path("/Applications") in roots.applications
    assert machine["processes"] == () and machine["launchd_pids"] == {}
    assert machine["arch"] == platform.machine() and machine["os_version"] == platform.mac_ver()[0]
    # Project folders are not yet found by the scan: None leaves them not looked at, never "none".
    assert machine["project_dirs"] is None


@pytest.mark.unhappy
def test_machine_mapping_keeps_a_failed_snapshot_as_none(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A snapshot that fails stays None, so the scan records that reader as failed rather than finding nothing."""
    monkeypatch.setattr(cli, "snapshot_processes", lambda: None)
    monkeypatch.setattr(cli, "snapshot_launchd_pids", lambda: None)
    machine = cli.machine_mapping(tmp_path, hardware_uuid=HARDWARE_UUID)
    assert machine["processes"] is None and machine["launchd_pids"] is None


@pytest.mark.happy
def test_main_passes_the_documented_managed_path_to_write_scan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """With no options, the scan reads the documented managed settings path and writes to the folder given."""
    seen = _capture(monkeypatch)
    assert cli.main(["--out", str(tmp_path)], hardware_uuid=lambda: HARDWARE_UUID) == 0
    assert seen["machine"]["claude_code_managed_settings"] == DOCUMENTED_MANAGED
    assert seen["machine"]["roots"].home == tmp_path / "home"
    assert seen["out_dir"] == tmp_path
    assert seen["options"] == {"include": [], "machine_id": None}
    assert capsys.readouterr().out.strip() == str(tmp_path / "vigil-example.jsonl")


@pytest.mark.happy
def test_main_passes_include_names_and_the_machine_id(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """--include may be given more than once; --machine-id is passed as given, for the writer to check."""
    seen = _capture(monkeypatch)
    argv = ["--out", str(tmp_path), "--include", "server-names", "--include", "project-paths"]
    argv += ["--machine-id", "mac-0001"]
    assert cli.main(argv, hardware_uuid=lambda: HARDWARE_UUID) == 0
    assert seen["options"] == {"include": ["server-names", "project-paths"], "machine_id": "mac-0001"}


@pytest.mark.happy
def test_main_writes_to_the_current_folder_by_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """With no --out the record file is written to the current folder."""
    seen = _capture(monkeypatch)
    monkeypatch.chdir(tmp_path)
    assert cli.main([], hardware_uuid=lambda: HARDWARE_UUID) == 0
    assert seen["out_dir"] == Path.cwd()


@pytest.mark.unhappy
def test_main_refuses_when_the_hardware_uuid_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """No hardware UUID, no record: the writer needs it for the machine and user identifiers."""
    seen = _capture(monkeypatch)
    assert cli.main(["--out", str(tmp_path)], hardware_uuid=lambda: None) == 2
    assert seen == {}
    assert "hardware UUID" in capsys.readouterr().err


@pytest.mark.unhappy
def test_main_refuses_by_default_until_a_hardware_uuid_reader_exists(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """In this version no package reads the hardware UUID, so the command refuses rather than inventing one."""
    seen = _capture(monkeypatch)
    assert cli.main(["--out", str(tmp_path)]) == 2
    assert seen == {}


@pytest.mark.unhappy
def test_main_reports_a_refused_scan_with_its_message_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A ScanError ends the command with status 1 and its message, which never repeats a value."""

    def refused(*_args: object, **_options: object) -> Path:
        raise ScanError("the scan record failed validation")

    monkeypatch.setattr(cli, "write_scan", refused)
    assert cli.main(["--out", str(tmp_path)], hardware_uuid=lambda: HARDWARE_UUID) == 1
    assert capsys.readouterr().err.strip() == "vigil: the scan record failed validation"


@pytest.mark.unhappy
def test_main_refuses_an_out_path_that_is_not_a_folder(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An --out that is not an existing folder is refused before anything is read."""
    seen = _capture(monkeypatch)
    not_a_folder = tmp_path / "file.txt"
    not_a_folder.write_text("x", encoding="utf-8")
    for out in (not_a_folder, tmp_path / "missing"):
        assert cli.main(["--out", str(out)], hardware_uuid=lambda: HARDWARE_UUID) == 2
    assert seen == {}
    assert "not a folder" in capsys.readouterr().err

"""python -m vigil.scan: scan this Mac once and write its record file.

The command builds the machine mapping write_scan reads: this user, this process, the clock, the discovery roots, the
process and launchd snapshots, and the documented managed settings path for Claude Code (claims K2). Without that
path every real scan would report managed policy as not looked at. Project folders are not found yet, so they stay
not looked at. The command prints the record file's path and nothing read from the machine.
"""

from __future__ import annotations

import argparse
import os
import platform
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from vigil.discovery import Roots
from vigil.readers.claude_code import MANAGED_SETTINGS_PATH
from vigil.runstate import snapshot_launchd_pids, snapshot_processes
from vigil.scan import ScanError, write_scan

_BREW = {"arm64": Path("/opt/homebrew"), "x86_64": Path("/usr/local")}
_SYSTEM_LAUNCH_AGENTS = (Path("/Library/LaunchAgents"),)


def _no_hardware_uuid() -> str | None:
    """No package reads the hardware UUID yet; only vigil.runstate may run the program that prints it."""
    return None


def machine_mapping(home: Path, *, hardware_uuid: str) -> dict[str, object]:
    """Return write_scan's machine mapping for this Mac, with the documented managed settings path (claims K2)."""
    arch = platform.machine()
    return {
        "hardware_uuid": hardware_uuid,
        "user_id": os.getuid(),
        "now": time.time(),
        "self_pid": os.getpid(),
        "os_version": platform.mac_ver()[0],
        "arch": arch,
        "roots": Roots(
            home=home,
            applications=(Path("/Applications"), home / "Applications"),
            brew=_BREW.get(arch, _BREW["arm64"]),
            system_launch_agents=_SYSTEM_LAUNCH_AGENTS,
        ),
        "project_dirs": None,
        "claude_code_managed_settings": MANAGED_SETTINGS_PATH,
        "processes": snapshot_processes(),
        "launchd_pids": snapshot_launchd_pids(),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m vigil.scan", description="Scan this Mac once; write one record.")
    parser.add_argument("--out", type=Path, default=None, help="folder for the record file (default: this folder)")
    parser.add_argument("--include", action="append", default=[], help="a disclosure name to include; repeatable")
    parser.add_argument("--machine-id", default=None, help="the machine identifier to write instead of the hashed one")
    return parser


def main(argv: Sequence[str] | None = None, *, hardware_uuid: Callable[[], str | None] = _no_hardware_uuid) -> int:
    """Run one scan and print the record file's path; return 0, 1 when the scan is refused, 2 when it cannot start."""
    options = _parser().parse_args(argv)
    out_dir = options.out if options.out is not None else Path.cwd()
    if not out_dir.is_dir():
        print("vigil: the output path is not a folder", file=sys.stderr)
        return 2
    uuid = hardware_uuid()
    if uuid is None:
        print("vigil: the hardware UUID cannot be read in this version", file=sys.stderr)
        return 2
    machine = machine_mapping(Path.home(), hardware_uuid=uuid)
    try:
        path = write_scan(machine, out_dir, include=options.include, machine_id=options.machine_id)
    except ScanError as refused:
        print(f"vigil: {refused}", file=sys.stderr)
        return 1
    print(path)
    return 0


if __name__ == "__main__":  # pragma: no cover - the module's own entry
    raise SystemExit(main())

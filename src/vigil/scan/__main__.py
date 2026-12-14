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
import pwd
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from vigil.discovery import Roots
from vigil.readers.claude_code import MANAGED_SETTINGS_PATH
from vigil.report.page import ReportError, write_machine_report
from vigil.runstate import HardwareIdentity, read_hardware_identity, snapshot_launchd_pids, snapshot_processes
from vigil.scan import ScanError, write_scan

_BREW = {"arm64": Path("/opt/homebrew"), "x86_64": Path("/usr/local")}
_SYSTEM_LAUNCH_AGENTS = (Path("/Library/LaunchAgents"),)
_CODEX_ETC = Path("/etc/codex")
_GEMINI_SYSTEM = Path("/Library/Application Support/GeminiCli")
"""Claims G1 (system settings and system defaults) and G11 (admin policies)."""
"""Claims X1 (system config) and X2 (requirements, and the legacy managed file)."""
_MANAGED_PREFERENCES = Path("/Library/Managed Preferences")
_DESKTOP_DOMAIN_FILE = "com.anthropic.claudefordesktop.plist"
"""Claims MD1: the Managed Preferences folder and Claude Desktop's domain file in it."""


def machine_mapping(home: Path, *, identity: HardwareIdentity) -> dict[str, object]:
    """Return write_scan's machine mapping for this Mac, with the documented managed settings path (claims K2)."""
    arch = platform.machine()
    account = pwd.getpwuid(os.getuid()).pw_name
    return {
        "hardware_uuid": identity.hardware_uuid,
        "serial_number": identity.serial_number,
        "host_name": platform.node(),
        # The two names System Settings shows (Codex's #74): MDM tools show the computer name first.
        "computer_name": identity.computer_name,
        "local_host_name": identity.local_host_name,
        "account_name": account,
        "codex_system_config": _CODEX_ETC / "config.toml",
        "codex_requirements": _CODEX_ETC / "requirements.toml",
        "codex_legacy_managed": _CODEX_ETC / "managed_config.toml",
        "gemini_system_settings": _GEMINI_SYSTEM / "settings.json",
        "gemini_system_defaults": _GEMINI_SYSTEM / "system-defaults.json",
        "gemini_admin_policies": _GEMINI_SYSTEM / "policies",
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
        "claude_code_managed_settings": MANAGED_SETTINGS_PATH,
        # Claims MD1: the machine file, then this user's file, for the domain com.anthropic.claudefordesktop.
        "claude_desktop_managed_preferences": (
            _MANAGED_PREFERENCES / _DESKTOP_DOMAIN_FILE,
            _MANAGED_PREFERENCES / account / _DESKTOP_DOMAIN_FILE,
        ),
        "processes": snapshot_processes(),
        "launchd_pids": snapshot_launchd_pids(),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m vigil.scan", description="Scan this Mac once; write one record.")
    parser.add_argument("--out", type=Path, default=None, help="folder for the record file (default: this folder)")
    parser.add_argument("--omit", action="append", default=[], help="a disclosure name to leave out; repeatable")
    parser.add_argument("--report", action="store_true", help="also write the machine report beside the record")
    parser.add_argument("--machine-id", default=None, help="the machine identifier to write instead of the hashed one")
    return parser


def main(argv: Sequence[str] | None = None, *, read_identity: Callable[[], HardwareIdentity] | None = None) -> int:
    """Run one scan and print the record file's path; return 0, 1 when the scan is refused, 2 when it cannot start."""
    options = _parser().parse_args(argv)
    out_dir = options.out if options.out is not None else Path.cwd()
    if not out_dir.is_dir():
        print("vigil: the output path is not a folder", file=sys.stderr)
        return 2
    identity = (read_identity or read_hardware_identity)()
    if identity.hardware_uuid is None:
        print("vigil: the hardware UUID could not be read", file=sys.stderr)
        return 2
    machine = machine_mapping(Path.home(), identity=identity)
    try:
        path = write_scan(machine, out_dir, omit=options.omit, machine_id=options.machine_id)
    except ScanError as refused:
        print(f"vigil: {refused}", file=sys.stderr)
        return 1
    print(path)
    if options.report:
        try:
            print(write_machine_report(path, path.with_suffix(".html")))
        except ReportError as refused:
            print(f"vigil: {refused}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - the module's own entry
    raise SystemExit(main())

from __future__ import annotations

import os
import plistlib
from pathlib import Path

import pytest

from vigil.discovery import Roots, sweep_unlisted
from vigil.registry import RegistryEntry

_TEAM = "EXAMPLE123"


def _roots(tmp_path):
    home, apps, brew = (tmp_path / name for name in ("home", "Applications", "brew"))
    system = tmp_path / "SystemLaunchAgents"
    for directory in (home, apps, brew, system):
        directory.mkdir()
    return Roots(home, (apps,), brew, (system,))


def _entry():
    return RegistryEntry(
        slug="listed",
        name="Listed",
        install_kind="app",
        tier="agent",
        tier_reason="Runs a fixture tool.",
        tier_basis="vendor-documentation",
        tier_claims=("D1",),
        bundle_ids=("example.listed",),
        team_id=_TEAM,
        publisher="not confirmed",
    )


def _bundle(roots, name, identifier):
    path = roots.applications[0] / (name + ".app")
    contents = path / "Contents"
    contents.mkdir(parents=True)
    (contents / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": identifier}))
    program = contents / "fixture-program"
    program.touch()
    return path, program


@pytest.mark.happy
def test_sweep_unlisted_reports_only_PossibleTool_and_UnlistedSweep_evidence(tmp_path, monkeypatch):
    roots = _roots(tmp_path)
    file = roots.home / ".different" / "config" / "mcp_config.json"
    file.parent.mkdir(parents=True)
    file.write_bytes(b"fixture contents must never be opened")
    linked = roots.home / ".listed"
    linked.mkdir()
    (linked / "mcp.json").touch()
    app, program = _bundle(roots, "Different App", "example.different")
    listed, _ = _bundle(roots, "Listed", "example.listed")
    (roots.system_launch_agents[0] / "fixture.plist").write_bytes(
        plistlib.dumps({"Label": "fixture.different", "Program": str(program)}, fmt=plistlib.FMT_BINARY)
    )
    opened = os.open

    def guard(path, *args, **kwargs):
        if Path(path).name in ("mcp.json", "mcp_config.json"):
            pytest.fail("the sweep opened an MCP config file")
        return opened(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", guard)
    result = sweep_unlisted((_entry(),), roots, signed_apps={app: _TEAM, listed: _TEAM}, known_config_dirs=(linked,))
    assert {(hit.name, hit.signal, hit.assessment) for hit in result.hits} == {
        ("different", "tool-server-config", "possible AI tool, not assessed"),
        ("Different App", "known-vendor-signature", "possible AI tool, not assessed"),
        ("fixture.different", "background-service", "possible AI tool, not assessed"),
    }
    assert not result.missing


@pytest.mark.unhappy
def test_sweep_unlisted_records_Unknown_PossibleTool_and_UnlistedSweep_evidence(tmp_path):
    roots = _roots(tmp_path)
    _bundle(roots, "Different App", "example.different")
    (roots.system_launch_agents[0] / "broken.plist").write_bytes(b"not a plist")
    result = sweep_unlisted((_entry(),), roots, signed_apps={})
    assert result.hits == ()
    assert result.missing == ("not-looked-at", "unreadable")


@pytest.mark.unhappy
def test_sweep_unlisted_rejects_linked_config_and_program_outside_app(tmp_path):
    roots = _roots(tmp_path)
    target = tmp_path / "outside"
    target.mkdir()
    (target / "mcp.json").touch()
    (roots.home / ".linked").symlink_to(target, target_is_directory=True)
    app, _ = _bundle(roots, "Different App", "example.different")
    program = target / "fixture-program"
    program.touch()
    alias = app / "Contents" / "alias"
    alias.symlink_to(program)
    (roots.system_launch_agents[0] / "fixture.plist").write_bytes(
        plistlib.dumps({"Label": "fixture.different", "Program": str(alias)}, fmt=plistlib.FMT_BINARY)
    )
    result = sweep_unlisted((_entry(),), roots, signed_apps={app: _TEAM})
    assert [(hit.name, hit.signal) for hit in result.hits] == [("Different App", "known-vendor-signature")]
    assert result.missing == ("not-looked-at",)


@pytest.mark.unhappy
@pytest.mark.parametrize("scope", ["user", "system"])
@pytest.mark.parametrize(
    ("shape", "reason"),
    [("symlink", "not-looked-at"), ("file", "unreadable")],
)
def test_sweep_unlisted_records_a_launchagents_folder_gap(tmp_path, scope, shape, reason):
    roots = _roots(tmp_path)
    app, program = _bundle(roots, "Different App", "example.different")
    if scope == "user":
        folder = roots.home / "Library" / "LaunchAgents"
        folder.parent.mkdir()
    else:
        folder = roots.system_launch_agents[0]
        folder.rmdir()
    if shape == "symlink":
        target = tmp_path / "skipped-target"
        target.mkdir()
        (target / "fixture.plist").write_bytes(plistlib.dumps({"Label": "fixture.skipped", "Program": str(program)}))
        folder.symlink_to(target, target_is_directory=True)
    else:
        folder.write_bytes(b"fixture non-directory")

    result = sweep_unlisted((_entry(),), roots, signed_apps={app: _TEAM})

    assert [(hit.name, hit.signal) for hit in result.hits] == [("Different App", "known-vendor-signature")]
    assert result.missing == (reason,)

"""The seed home both robustness harnesses scan: every registry entry installed, every file a reader reads planted.

Everything is invented and lives under the test's temporary folder. Every free-form name or value is a canary
(`Canaries.canary`), every credential value a secret canary (`Canaries.secret`), so the seed home of the bad-input
harness is also the canary home of the no-repeat harness. Machine identity is plain invented text, not a canary: the
record format gives it no `--omit` name ("How a company leaves things out").
"""

from __future__ import annotations

import json
import plistlib
from dataclasses import dataclass, field
from pathlib import Path

from tests.robustness.plant_ag_claw_creds import plant_ag_claw_creds
from tests.robustness.plant_claude import plant_claude
from tests.robustness.plant_codex_gemini_cursor import plant_codex_gemini_cursor
from vigil.discovery import Roots
from vigil.registry import KNOWN_AGENTS
from vigil.runstate import ProcessInfo

HARDWARE_UUID = "0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D"
USER_ID = 502
NOW = 1_796_000_000
SELF_PID = 99
_CHROME_STORE_UPDATE = "https://clients2.google.com/service/update2/crx"


@dataclass
class Canaries:
    """Unique invented strings: `cores` maps each string's searchable core to its label."""

    names: dict[str, str] = field(default_factory=dict)
    secrets: dict[str, str] = field(default_factory=dict)

    def canary(self, label: str) -> str:
        """A name or value canary: a core no other string shares, then the label."""
        core = f"zqc{len(self.names):04d}"
        self.names[core] = label
        return f"{core}-{label}"

    def secret(self, label: str) -> str:
        """A credential-value canary."""
        core = f"zqs{len(self.secrets):04d}"
        self.secrets[core] = label
        return f"{core}-{label}"


@dataclass
class SeedHome:
    """The planted machine: write_scan's mapping, the folder holding everything, and the canaries planted."""

    machine: dict[str, object]
    root: Path
    home: Path
    outside: Path
    canaries: Canaries
    derived: dict[str, str]


def _program(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


def _bundle(folder: Path, name: str, identifier: str, version: str, program: str, extra: dict) -> Path:
    """An app bundle with its Info.plist and program; returns the program's path."""
    contents = folder / f"{name}.app" / "Contents"
    contents.mkdir(parents=True)
    info = {"CFBundleIdentifier": identifier, "CFBundleShortVersionString": version, "CFBundleExecutable": program}
    (contents / "Info.plist").write_bytes(plistlib.dumps({**info, **extra}))
    return _program(contents / "MacOS" / program, "#!/bin/sh\n")


def _package(folder: Path, name: str, version: str, command: str, extra: dict) -> Path:
    """A node package folder with its manifest and program; returns the program's path."""
    folder.mkdir(parents=True)
    manifest = {"name": name, "version": version, "bin": {command: "bin/run.js"}, **extra}
    (folder / "package.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return _program(folder / "bin" / "run.js", "#!/usr/bin/env node\n")


def _plant_installs(root: Path, home: Path, c: Canaries) -> dict[str, Path]:
    """Install every registry entry the way discovery looks for it; returns each product's program path."""
    apps, brew = root / "Applications", root / "brew"
    programs: dict[str, Path] = {}
    for index, entry in enumerate(e for e in KNOWN_AGENTS if e.install_kind == "app"):
        folder = apps / c.canary(f"app-folder-{entry.slug}") if index % 2 else apps
        extra = {
            "CFBundleName": c.canary(f"bundle-name-{entry.slug}"),
            "LSEnvironment": {c.canary(f"bundle-env-{entry.slug}"): c.secret(f"bundle-env-value-{entry.slug}")},
        }
        programs[entry.slug] = _bundle(
            folder,
            c.canary(f"bundle-{entry.slug}"),
            entry.bundle_ids[0],
            f"1.{index}.0",
            c.canary(f"bundle-program-{entry.slug}"),
            extra,
        )
    # An app the registry does not know, and one whose property list names no identifier.
    _bundle(apps, c.canary("bundle-unlisted"), f"com.{c.canary('bundle-id-unlisted')}.app", "3.0.0", "run", {})
    chatgpt = programs["chatgpt-desktop"].parents[1]
    _program(chatgpt / "Resources" / "native" / "bare-modifier-monitor", "#!/bin/sh\n")
    helper = home / ".codex" / "computer-use" / f"{c.canary('codex-helper-app')}.app" / "Contents" / "MacOS"
    _program(helper / c.canary("codex-helper-program"), "#!/bin/sh\n")

    node = brew / "lib" / "node_modules"
    note = {"description": c.canary("package-description"), "author": c.canary("package-author")}
    programs["codex-cli"] = _package(node / "@openai" / "codex", "@openai/codex", "0.9.1", "codex", note)
    programs["openclaw"] = _package(node / "openclaw", "openclaw", "2026.2.1", "openclaw", {})
    nvm = home / ".nvm" / "versions" / "node" / c.canary("node-version-folder") / "lib" / "node_modules"
    _package(nvm / "openclaw", "openclaw", "2026.1.9", "openclaw", {"homepage": c.canary("package-homepage")})
    programs["gemini-cli"] = _package(node / "@google" / "gemini-cli", "@google/gemini-cli", "0.4.2", "gemini-cli", {})
    _program(brew / "Cellar" / "gemini-cli" / "0.4.1" / "bin" / "gemini-cli", "#!/bin/sh\n")

    programs["claude-code"] = _program(home / ".local" / "share" / "claude" / "versions" / "2.1.3", "\x00")
    programs["antigravity-cli"] = _program(home / ".local" / "bin" / "agy", "#!/bin/sh\n")
    grok = home / ".grok" / "config.toml"
    grok.parent.mkdir(parents=True, exist_ok=True)
    grok.write_text(f'model = "{c.canary("grok-model")}"\n', encoding="utf-8")

    extension = next(e.extension_ids[0] for e in KNOWN_AGENTS if e.slug == "claude-in-chrome")
    profile = home / "Library" / "Application Support" / "Google" / "Chrome" / "Default" / "Extensions" / extension
    manifest = {
        "name": c.canary("extension-name"),
        "version": "1.0.5",
        "update_url": _CHROME_STORE_UPDATE,
        "key": c.secret("extension-public-key"),
        "permissions": [c.canary("extension-permission")],
    }
    (profile / "1.0.5_0").mkdir(parents=True)
    (profile / "1.0.5_0" / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return programs


def _plant_services(root: Path, home: Path, programs: dict[str, Path], c: Canaries) -> Path:
    """LaunchAgents: OpenClaw's gateway (binary) and an unlisted job in the home, Ollama's (XML) system-wide."""
    user, system = home / "Library" / "LaunchAgents", root / "system-launch-agents"
    user.mkdir(parents=True)
    system.mkdir()
    gateway = {
        "Label": "ai.openclaw.gateway",
        "Program": str(programs["openclaw"]),
        "ProgramArguments": [c.canary("launchd-argument"), f"--token={c.secret('launchd-argument-token')}"],
        "EnvironmentVariables": {c.canary("launchd-env-name"): c.secret("launchd-env-value")},
    }
    (user / "ai.openclaw.gateway.plist").write_bytes(plistlib.dumps(gateway, fmt=plistlib.FMT_BINARY))
    unlisted = {"Label": f"com.{c.canary('launchd-unlisted-label')}", "Program": str(programs["sculptor"])}
    (user / f"{c.canary('launchd-unlisted-file')}.plist").write_bytes(plistlib.dumps(unlisted, fmt=plistlib.FMT_BINARY))
    ollama = {"Label": "com.ollama.ollama", "Program": str(programs["ollama"])}
    (system / "com.ollama.ollama.plist").write_bytes(plistlib.dumps(ollama, fmt=plistlib.FMT_XML, sort_keys=True))
    # Signals for the unlisted-tool sweep: tool-server configs in folders no registry entry owns.
    for folder in (home / f".{c.canary('sweep-dot-folder')}", home / ".config" / c.canary("sweep-config-folder")):
        folder.mkdir(parents=True)
        servers = {c.canary("sweep-server"): {"command": c.canary("sweep-command"), "env": {"K": c.secret("sweep")}}}
        (folder / "mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return system


def _processes(programs: dict[str, Path], c: Canaries) -> tuple[tuple[ProcessInfo, ...], dict[str, int]]:
    """A process snapshot: every product running, a child with an invented program, and unrelated processes."""
    found = [ProcessInfo(1, 0, 0, None), ProcessInfo(SELF_PID, 1, USER_ID, "/usr/bin/python3", NOW - 5)]
    launchd: dict[str, int] = {}
    for index, (slug, program) in enumerate(sorted(programs.items())):
        pid = 500 + index * 10
        hosted = slug in ("codex-cli", "openclaw", "gemini-cli")
        executable = f"/opt/{c.canary(f'process-node-{slug}')}/bin/node" if hosted else str(program)
        found.append(ProcessInfo(pid, 1, USER_ID, executable, NOW - 3_600 - index))
        child = f"/opt/{c.canary(f'process-child-folder-{slug}')}/{c.canary(f'process-child-{slug}')}"
        found.append(ProcessInfo(pid + 1, pid, USER_ID, child, NOW - 1_800))
        if slug == "openclaw":
            launchd["ai.openclaw.gateway"] = pid
        if slug == "ollama":
            launchd["com.ollama.ollama"] = pid
    found.append(ProcessInfo(900, 1, USER_ID, f"/usr/local/bin/{c.canary('process-unrelated')}", NOW - 60))
    found.append(ProcessInfo(901, 1, 0, None))
    return tuple(found), launchd


def build_seed_home(tmp_path: Path) -> SeedHome:
    """Plant the whole machine under tmp_path and return its mapping for write_scan."""
    c = Canaries()
    root = tmp_path.resolve()
    home, managed, outside = root / f"home-{c.canary('home-folder')}", root / "managed", root / "outside"
    home.mkdir(parents=True)
    outside.mkdir()
    programs = _plant_installs(root, home, c)
    system_agents = _plant_services(root, home, programs, c)
    machine: dict[str, object] = {}
    claude = plant_claude(home, managed, NOW, c.canary, c.secret)
    machine.update(claude["machine"])
    project = claude["project_dirs"][0]
    machine.update(plant_codex_gemini_cursor(home, managed, project, NOW, c.canary, c.secret)["machine"])
    derived = plant_ag_claw_creds(home, project, NOW, c.canary, c.secret)["derived"]
    processes, launchd = _processes(programs, c)
    roots = Roots(home=home, applications=(root / "Applications",), brew=root / "brew")
    machine.update(
        hardware_uuid=HARDWARE_UUID,
        serial_number="FX0HARNESS01",
        host_name="harness-host.example",
        computer_name="Harness Fixture Mac",
        local_host_name="harness-fixture-mac",
        account_name="fixture-account",
        user_id=USER_ID,
        now=NOW,
        self_pid=SELF_PID,
        os_version="27.1",
        arch="arm64",
        tool_version="0.1.0",
        roots=Roots(roots.home, roots.applications, roots.brew, (system_agents,)),
        processes=processes,
        launchd_pids=launchd,
    )
    return SeedHome(machine, root, home, outside, c, derived)

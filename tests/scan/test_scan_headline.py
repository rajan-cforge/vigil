"""The headline answers the scan gives from vendor documentation or from settings another agent shares (claims D5,
R17b, HL1 to HL3, HL6 and DS1): each cell, its value, basis and reason, through product_answers and write_scan."""

from __future__ import annotations

import json
import plistlib
from pathlib import Path

import pytest

from tests.scan.test_scan import (
    NOW,
    USER_ID,
    _discovery_settled,
    _no_real_machine,  # noqa: F401 - fixture
    _scan,
)
from tests.scan.test_scan_readers import _every_product
from vigil.registry import Agent, Tri, TriValue
from vigil.runstate import ProcessInfo

_A = "permissions.agent."
_UNDOCUMENTED = {"value": None, "strength": "unknown", "reason": "undocumented-by-vendor"}
_UNREADABLE = {"value": None, "strength": "unknown", "reason": "unreadable"}


def _answers(machine: dict, slug: str, version: str | None = None) -> dict:
    from vigil.scan import _readers

    agent = Agent(id=slug, name=slug, known=True, installed=TriValue(Tri.YES), version=version)
    return _readers.product_answers(agent, machine, machine["roots"], {})


# --- Grok Build desktop (C2), Claude in Chrome (D5, HL2), OpenClaw (R17b, HL3), Claude Desktop's acceptance (HL6).
@pytest.mark.happy
def test_product_answers_leaves_grok_build_desktops_bypass_acceptance_undocumented(tmp_path: Path) -> None:
    """C2: Run Everything exists, and no file or store is named for the run mode or for its acceptance."""
    assert _answers(_every_product(tmp_path), "cursor")[_A + "bypass_previously_accepted"] == _UNDOCUMENTED


@pytest.mark.unhappy
def test_product_answers_declares_grok_build_desktops_bypass_acceptance_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    def broken(**_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_grok_build_permissions", broken)
    assert _answers(_every_product(tmp_path), "cursor")[_A + "bypass_previously_accepted"] == _UNREADABLE


@pytest.mark.happy
def test_product_answers_gives_claude_in_chromes_documented_modes(tmp_path: Path) -> None:
    """HL2: Skip turns approvals off; an organisation's controls are in its account (MD2). D5: the mode in use is on
    disk in no place the docs name. The cells that do not apply stay unwritten."""
    answers = _answers(_every_product(tmp_path), "claude-in-chrome")
    assert answers[_A + "bypass_available"] == {
        "value": "yes",
        "strength": "exact",
        "basis": ["vendor-documentation"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account"],
    }
    assert answers[_A + "starting_mode"] == _UNDOCUMENTED
    for name in ("widest_in_force", "widest_configured", "sandbox", "bypass_previously_accepted"):
        assert _A + name not in answers, name


@pytest.mark.happy
def test_product_answers_gives_openclaws_documented_bypass(tmp_path: Path) -> None:
    """R17b: exec security full runs anything without asking, in every version the row quotes."""
    answers = _answers(_every_product(tmp_path), "openclaw")
    documented = {"value": "yes", "strength": "exact", "basis": ["vendor-documentation"]}
    assert answers[_A + "bypass_available"] == documented


@pytest.mark.unhappy
def test_product_answers_declares_openclaws_acknowledgement_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    def broken(**_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_openclaw", broken)
    assert _answers(_every_product(tmp_path), "openclaw")[_A + "bypass_previously_accepted"] == _UNREADABLE


@pytest.mark.happy
def test_product_answers_leaves_claude_desktops_bypass_acceptance_undocumented(tmp_path: Path) -> None:
    """HL6: a dialog is reported, and no vendor page says where its acceptance is kept."""
    assert _answers(_every_product(tmp_path), "claude-desktop")[_A + "bypass_previously_accepted"] == _UNDOCUMENTED


@pytest.mark.happy
def test_write_scan_writes_the_documented_headline_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Each line passes the validator with the new answers in it, and none is refused."""
    _discovery_settled(monkeypatch, {"claude-in-chrome", "openclaw", "cursor", "claude-desktop"})
    machine = _every_product(tmp_path)
    folder = machine["roots"].home / ".openclaw"
    folder.mkdir()
    (folder / "openclaw.json").write_text(json.dumps({"wizard": {"securityAcknowledgedAt": "zq-when"}}), "utf-8")
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    items = {line["ai_agent"]["uid"]: line["permissions"]["agent"] for line in lines[1:]}
    assert items["claude-in-chrome"]["bypass_available"]["value"] == "yes"
    assert items["claude-in-chrome"]["starting_mode"] == _UNDOCUMENTED
    assert items["openclaw"]["bypass_previously_accepted"]["value"] == "yes"
    assert items["cursor"]["bypass_previously_accepted"] == _UNDOCUMENTED
    assert items["claude-desktop"]["bypass_previously_accepted"] == _UNDOCUMENTED
    assert "zq-when" not in json.dumps(lines)


# --- Sculptor (HL1).
_SCULPTOR = ("widest_in_force", "starting_mode", "bypass_available", "sandbox")


@pytest.mark.happy
def test_product_answers_gives_sculptors_documented_answers_from_0_42_0(tmp_path: Path) -> None:
    answers = _answers(_every_product(tmp_path), "sculptor", "0.42.0")
    assert answers[_A + "widest_in_force"]["value"] == "bypass-mode"
    assert answers[_A + "bypass_available"]["value"] == "yes"
    assert answers[_A + "starting_mode"]["value"] == "bypass"
    assert answers[_A + "sandbox"] == _UNDOCUMENTED
    for name in ("widest_configured", "bypass_previously_accepted"):
        assert _A + name not in answers, name


@pytest.mark.unhappy
def test_product_answers_leaves_an_earlier_sculptor_undocumented(tmp_path: Path) -> None:
    answers = _answers(_every_product(tmp_path), "sculptor", "0.41.9")
    assert {name: answers[_A + name] for name in _SCULPTOR} == dict.fromkeys(_SCULPTOR, _UNDOCUMENTED)
    assert _A + "widest_configured" not in answers


@pytest.mark.unhappy
def test_product_answers_declares_sculptors_permissions_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    def broken(*_args: object, **_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_sculptor_permissions", broken)
    answers = _answers(_every_product(tmp_path), "sculptor", "0.41.9")
    assert {name: answers[_A + name] for name in _SCULPTOR} == dict.fromkeys(_SCULPTOR, _UNREADABLE)


def _bundle(machine: dict, name: str, identifier: str, version: object) -> Path:
    """Plant an app bundle where discovery looks, and return its program's path."""
    contents = machine["roots"].applications[0] / f"{name}.app" / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "MacOS" / "run").write_bytes(b"\x00")
    info = {"CFBundleIdentifier": identifier, "CFBundleExecutable": "run", "CFBundleShortVersionString": version}
    (contents / "Info.plist").write_bytes(plistlib.dumps(info))
    return contents / "MacOS" / "run"


def _written(tmp_path: Path, machine: dict, slug: str) -> tuple[dict, dict]:
    """The scan record and one agent's permissions, with no line refused."""
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    return lines[0], next(line for line in lines[1:] if line["ai_agent"]["uid"] == slug)["permissions"]["agent"]


def _sculptor_line(tmp_path: Path, version: object, *, running: bool = False) -> dict:
    machine = _every_product(tmp_path)
    program = _bundle(machine, "Sculptor", "com.electron.sculptor", version)
    if running:
        machine["processes"] = (ProcessInfo(511, 1, USER_ID, str(program), NOW),)
    return _written(tmp_path, machine, "sculptor")[1]


@pytest.mark.happy
@pytest.mark.parametrize("running", [False, True])
def test_write_scan_writes_sculptors_documented_bypass(tmp_path: Path, running: bool) -> None:
    """Valid with a session running, when the format leaves the install's starting mode out, or with none."""
    agent = _sculptor_line(tmp_path, "0.42.0", running=running)
    assert agent["widest_in_force"]["value"] == "bypass-mode"
    assert ("starting_mode" in agent) is not running
    assert "widest_configured" not in agent


@pytest.mark.unhappy
@pytest.mark.parametrize("version", [42, True, ["0.42.0"], {"a": "0.42.0"}])
def test_write_scan_reads_a_malformed_sculptor_version_as_unreadable(tmp_path: Path, version: object) -> None:
    agent = _sculptor_line(tmp_path, version)
    assert {name: agent[name] for name in _SCULPTOR} == dict.fromkeys(_SCULPTOR, _UNREADABLE)


# --- Claude Desktop: its Code tab reads Claude Code's settings (DS1).
def _desktop_machine(tmp_path: Path, settings: str | None, mode: str | None = "acceptEdits") -> dict:
    machine = _every_product(tmp_path)
    home = machine["roots"].home
    if settings is not None:
        (home / ".claude" / "settings.json").write_text(settings, "utf-8")
    if mode is not None:
        folder = home / "Library" / "Application Support" / "Claude" / "claude-code-sessions" / "account"
        folder.mkdir(parents=True)
        (folder / "local_a.json").write_text(json.dumps({"permissionMode": mode}), "utf-8")
    return machine


def _allow(*rules: str, mode: str | None = None) -> str:
    return json.dumps({"permissions": {"allow": list(rules)} | ({"defaultMode": mode} if mode else {})})


@pytest.mark.happy
def test_product_answers_gives_claude_desktop_the_settings_it_shares_with_claude_code(tmp_path: Path) -> None:
    """DS1: the vendor states the sharing, so the rules keep the strength they were read with."""
    answers = _answers(_desktop_machine(tmp_path, _allow("Bash(python3 *)")), "claude-desktop")
    assert answers[_A + "shared_settings_with"] == {
        "value": ["claude-code"],
        "strength": "exact",
        "basis": ["registry"],
        "coverage": "complete",
    }
    widest = answers[_A + "widest_configured"]
    assert (widest["value"], widest["strength"]) == ("interpreter-or-shell", "exact")
    assert answers[_A + "rule_sets"]["strength"] == "exact"
    assert answers[_A + "widest_in_force"]["value"] == "interpreter-or-shell"
    assert "no-reader" not in answers[_A + "widest_in_force"]["missing"]
    assert _A + "projects" not in answers


@pytest.mark.unhappy
def test_product_answers_keeps_a_claude_desktop_bypass_session_over_the_shared_default_mode(tmp_path: Path) -> None:
    machine = _desktop_machine(tmp_path, _allow("Bash(git status)", mode="default"), "bypassPermissions")
    assert _answers(machine, "claude-desktop")[_A + "widest_in_force"]["value"] == "bypass-mode"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "settings", ["{", "[]", '{"permissions": 5}', '{"permissions": {"allow": [5]}}', '{"permissions": null}']
)
def test_product_answers_reads_claude_desktops_malformed_shared_settings_as_unreadable(
    tmp_path: Path, settings: str
) -> None:
    answers = _answers(_desktop_machine(tmp_path, settings), "claude-desktop")
    for name in ("rule_sets", "widest_configured", "widest_in_force"):
        assert answers[_A + name] == _UNREADABLE, name


@pytest.mark.unhappy
def test_product_answers_declares_claude_desktops_shared_settings_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    def broken(**_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_claude_code_rules", broken)
    answers = _answers(_desktop_machine(tmp_path, None), "claude-desktop")
    for name in ("rule_sets", "widest_configured", "widest_in_force"):
        assert answers[_A + name] == _UNREADABLE, name


@pytest.mark.unhappy
def test_product_answers_carries_project_discoverys_gaps_to_claude_desktop(tmp_path: Path) -> None:
    """Folders project discovery missed could hold a wider rule: the shared answers stay partial, with the reason."""
    machine = _desktop_machine(tmp_path, _allow("Bash(git status)"))
    machine |= {"project_dirs": [], "project_gaps": ("unreadable",)}
    answers = _answers(machine, "claude-desktop")
    for name in ("rule_sets", "widest_configured", "widest_in_force"):
        assert answers[_A + name]["coverage"] == "partial" and "unreadable" in answers[_A + name]["missing"], name


@pytest.mark.happy
@pytest.mark.parametrize("running", [False, True])
def test_write_scan_writes_claude_desktops_shared_rules_without_claude_code_installed(
    tmp_path: Path, running: bool
) -> None:
    """Projects are discovered for Claude Desktop alone, and its line is valid with a session running or none."""
    machine = _desktop_machine(tmp_path, _allow("Bash(git status)", mode="plan"), "bypassPermissions")
    del machine["project_dirs"]
    (machine["roots"].home / ".local/share/claude/versions/2.1.3").unlink()
    program = _bundle(machine, "Claude", "com.anthropic.claudefordesktop", "1.2.3")
    if running:
        machine["processes"] = (ProcessInfo(510, 1, USER_ID, str(program), NOW),)
    scan_record, agent = _written(tmp_path, machine, "claude-desktop")
    assert agent["widest_in_force"]["value"] == "bypass-mode"
    assert agent["widest_configured"]["value"] == "narrow-rules-only"
    assert ("starting_mode" in agent) is not running
    assert scan_record["scan_coverage"]["readers"]["project-discovery"] == {"state": "ran"}


@pytest.mark.unhappy
def test_product_answers_leaves_claude_desktops_in_force_unknown_in_a_mode_it_does_not_know(tmp_path: Path) -> None:
    """An unrecognised session mode could be wider than any rule: the shared rules do not answer for it."""
    answers = _answers(_desktop_machine(tmp_path, _allow("Bash(git status)"), "zqInventedMode"), "claude-desktop")
    assert answers[_A + "starting_mode"]["value"] == "other"
    assert answers[_A + "widest_in_force"]["reason"] == "cannot-be-known-from-disk"
    assert "zqInventedMode" not in json.dumps(answers)


@pytest.mark.happy
@pytest.mark.parametrize(
    ("user", "project", "value"),
    [
        (None, None, "off"),
        ({"enabled": True}, None, "on"),
        ({"enabled": False}, None, "off"),
        ({"enabled": True}, {"enabled": False}, "some-sessions"),
    ],
)
def test_product_answers_gives_claude_desktop_claude_codes_sandbox(
    tmp_path: Path, user: dict | None, project: dict | None, value: str
) -> None:
    """DS1: the shared settings decide, and likely as the vendor's page never names the sandbox settings. Cowork's
    VM is not counted (DS2)."""
    machine = _desktop_machine(tmp_path, json.dumps({"sandbox": user} if user else {}))
    folder = tmp_path / "shared-project"
    (folder / ".claude").mkdir(parents=True)
    (folder / ".claude" / "settings.json").write_text(json.dumps({"sandbox": project} if project else {}), "utf-8")
    machine["project_dirs"] = [folder]
    desktop, code = (_answers(machine, slug)[_A + "sandbox"] for slug in ("claude-desktop", "claude-code"))
    assert (desktop["value"], desktop["strength"]) == (value, "likely")
    assert {**desktop, "strength": code["strength"]} == code


@pytest.mark.unhappy
@pytest.mark.parametrize("settings", ["{", "[" * 5000])
def test_product_answers_reads_claude_desktops_malformed_shared_sandbox_as_unreadable(
    tmp_path: Path, settings: str
) -> None:
    assert _answers(_desktop_machine(tmp_path, settings), "claude-desktop")[_A + "sandbox"] == _UNREADABLE


@pytest.mark.unhappy
def test_product_answers_declares_claude_desktops_sandbox_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    def broken(**_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_claude_code_modes", broken)
    assert _answers(_desktop_machine(tmp_path, None), "claude-desktop")[_A + "sandbox"] == _UNREADABLE


@pytest.mark.unhappy
def test_product_answers_carries_project_discoverys_gaps_to_claude_desktops_sandbox(tmp_path: Path) -> None:
    """A project discovery missed could switch the shared sandbox: the answer stays partial, with the reason."""
    machine = _desktop_machine(tmp_path, "{}") | {"project_dirs": [], "project_gaps": ("unreadable",)}
    sandbox = _answers(machine, "claude-desktop")[_A + "sandbox"]
    assert sandbox["coverage"] == "partial" and "unreadable" in sandbox["missing"]


@pytest.mark.happy
def test_product_answers_keeps_claude_desktops_own_bypass_answers(tmp_path: Path) -> None:
    """DS1 does not cover bypass: Claude Code's recorded acceptance and switch never answer for Claude Desktop."""
    settings = {"skipDangerousModePermissionPrompt": True, "permissions": {"disableBypassPermissionsMode": "disable"}}
    plain = _answers(_desktop_machine(tmp_path / "a", "{}"), "claude-desktop")
    answers = _answers(_desktop_machine(tmp_path / "b", json.dumps(settings)), "claude-desktop")
    for name in ("bypass_available", "bypass_previously_accepted", "managed_settings"):
        assert answers[_A + name] == plain[_A + name], name

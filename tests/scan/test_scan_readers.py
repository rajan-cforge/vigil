"""Every reader on main is wired into the scan: on a fixture machine with every product installed, no field a reader
produces reads "no reader".

The fixture home holds each product's files; every system path comes through the machine mapping and points into the
temporary folder, so nothing here reads the real machine.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.scan.test_scan import _discovery_settled, _no_real_machine, _plant, _scan  # noqa: F401 - fixture
from vigil.registry import KNOWN_AGENTS, TIER_AGENT

_CLAUDE = {
    "permissions.agent.rule_sets",
    "permissions.agent.widest_configured",
    "permissions.agent.managed_settings",
    "permissions.agent.sandbox",
    "permissions.agent.bypass_available",
    "permissions.agent.bypass_previously_accepted",
    "activity.active_days",
    "activity.tool_uses",
    "run.ever_used",
    "run.last_active_on",
    "credentials.used",
}
_CODEX = {
    "permissions.agent.sandbox",
    "permissions.agent.managed_settings",
    "permissions.agent.bypass_available",
    "permissions.agent.bypass_previously_accepted",
    "permissions.agent.shared_settings_with",
    "permissions.agent.trusted_projects",
    "permissions.agent.projects",
    "connections.tool_servers",
    "credentials.in_settings",
    "run.ever_used",
}
_ANTIGRAVITY = {"activity.active_days", "activity.tool_uses", "run.ever_used", "run.last_active_on", "credentials.used"}
WIRED = {"claude-code": _CLAUDE, "codex-cli": _CODEX, "chatgpt-desktop": _CODEX, "antigravity-cli": _ANTIGRAVITY}
"""Per product, the fields a reader on main produces; every agent also gets credentials.in_reach."""


def _every_product(tmp_path: Path) -> dict:
    machine, _program = _plant(tmp_path)
    home = machine["roots"].home
    (home / ".claude" / "projects" / "-work-acme").mkdir(parents=True)
    (home / ".codex" / "sessions" / "2027" / "11").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text('sandbox_mode = "workspace-write"\n', encoding="utf-8")
    (home / ".codex" / "auth.json").write_text("{}", encoding="utf-8")
    (home / ".codex" / "auth.json").chmod(0o600)
    (home / ".gemini" / "antigravity-cli" / "brain").mkdir(parents=True)
    (home / ".ssh").mkdir()
    key = home / ".ssh" / "id_example"
    key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n", encoding="utf-8")
    system = tmp_path / "etc-codex"
    system.mkdir()
    machine["codex_system_config"] = system / "config.toml"
    machine["codex_requirements"] = system / "requirements.toml"
    machine["codex_legacy_managed"] = system / "managed_config.toml"
    return machine


def _no_reader(node: object, path: str = "") -> set[str]:
    """Field paths whose answer is unknown with reason no-reader."""
    if isinstance(node, dict):
        if node.get("strength") == "unknown" and node.get("reason") == "no-reader":
            return {path}
        return {found for key, value in node.items() for found in _no_reader(value, f"{path}.{key}" if path else key)}
    return set()


@pytest.mark.happy
def test_write_scan_wires_every_reader_on_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """With every product installed, no field a reader produces reads no reader, and no item is refused."""
    _discovery_settled(monkeypatch, {entry.slug for entry in KNOWN_AGENTS})
    lines = _scan(tmp_path, _every_product(tmp_path))
    scan_line, items = lines[0], {line["ai_agent"]["uid"]: line for line in lines[1:]}
    assert scan_line["item_refused"] == []
    assert set(items) == {entry.slug for entry in KNOWN_AGENTS}
    agents = {entry.slug for entry in KNOWN_AGENTS if entry.tier == TIER_AGENT}
    for slug, line in items.items():
        produced = WIRED.get(slug, set()) | ({"credentials.in_reach"} if slug in agents else set())
        assert not _no_reader(line) & produced, slug
    for name in ("agent-settings", "transcripts", "credentials-in-reach"):
        assert scan_line["scan_coverage"]["readers"][name] == {"state": "ran"}


@pytest.mark.happy
def test_write_scan_merges_login_files_and_ssh_keys_into_one_credential_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Login files and SSH keys are both in reach, in one list, the same on every agent's line."""
    _discovery_settled(monkeypatch, {"claude-code", "codex-cli"})
    lines = _scan(tmp_path, _every_product(tmp_path))
    answers = [line["credentials"]["in_reach"] for line in lines[1:]]
    assert all(answer == answers[0] for answer in answers)
    kinds = {entry["kind"] for entry in answers[0]["value"]}
    assert {"agent-login-file", "ssh-private-key"} <= kinds


@pytest.mark.unhappy
def test_write_scan_records_a_failed_reader_and_goes_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A reader that raises is recorded as failed; its fields are unknown, unreadable; the file is still written."""
    from vigil.scan import _readers

    def broken(*_args: object, **_kwargs: object) -> dict:
        raise RuntimeError("broken reader")

    monkeypatch.setattr(_readers, "read_codex", broken)
    _discovery_settled(monkeypatch, {"codex-cli"})
    lines = _scan(tmp_path, _every_product(tmp_path))
    assert lines[0]["scan_coverage"]["readers"]["agent-settings"]["state"] == "failed"
    codex = lines[1]
    assert codex["permissions"]["agent"]["sandbox"] == {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert "broken reader" not in json.dumps(lines)


@pytest.mark.unhappy
def test_write_scan_without_codex_system_paths_marks_the_managed_layer_not_looked_at(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the system paths in the machine mapping, none is built: the managed layer is not looked at."""
    _discovery_settled(monkeypatch, {"codex-cli"})
    machine = _every_product(tmp_path)
    for key in ("codex_system_config", "codex_requirements", "codex_legacy_managed"):
        del machine[key]
    managed = _scan(tmp_path, machine)[1]["permissions"]["agent"]["managed_settings"]
    assert managed["strength"] == "unknown" and managed["reason"] == "not-looked-at"

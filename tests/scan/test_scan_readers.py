"""Every reader on main is wired into the scan: on a fixture machine with every product installed, no field a reader
produces reads "no reader".

The fixture home holds each product's files; every system path comes through the machine mapping and points into the
temporary folder, so nothing here reads the real machine.
"""

from __future__ import annotations

import base64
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
    # An unencrypted OpenSSH header, made at runtime; it carries no key material.
    header = b"openssh-key-v1\0" + (4).to_bytes(4, "big") + b"none" + (4).to_bytes(4, "big") + b"none"
    key.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(header + bytes(range(64))) + b"\n")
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


# --- The two public functions of vigil.scan._readers, called directly.
def _roots(tmp_path: Path) -> object:
    return _every_product(tmp_path)["roots"]


def _developer_files(home: Path) -> None:
    """Invented developer credential locations (#74): files exist; their contents are never read."""
    for relative in (".aws/credentials", ".kube/config"):
        (home / relative).parent.mkdir(parents=True, exist_ok=True)
        (home / relative).write_text("invented", encoding="utf-8")
        (home / relative).chmod(0o600)


@pytest.mark.happy
def test_credentials_in_reach_lists_login_files_developer_credentials_and_ssh_keys(tmp_path: Path) -> None:
    """Every agent's login file (another agent's is in reach too), developer locations (#74) and SSH keys, in one
    answer. Kinds no reader inventories yet (web sessions, project env files) keep the no-reader gap."""
    from vigil.scan._readers import credentials_in_reach

    roots = _roots(tmp_path)
    _developer_files(roots.home)
    readers: dict = {}
    answer = credentials_in_reach(roots, readers)["credentials.in_reach"]
    kinds = {entry["kind"] for entry in answer["value"]}
    assert kinds == {"agent-login-file", "ssh-private-key", "aws-long-lived-key", "kube-context"}
    assert {"no-reader", "cannot-be-known-from-disk"} <= set(answer["missing"])
    assert answer["strength"] == "likely" and answer["coverage"] == "partial"
    assert readers == {"credentials-in-reach": {"state": "ran"}}


@pytest.mark.unhappy
def test_credentials_in_reach_keeps_a_gap_when_the_ssh_folder_is_a_link_or_unlistable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A linked ~/.ssh is not followed (nothing listed); a folder that cannot be listed is not looked at."""
    from vigil.scan import _readers

    roots = _roots(tmp_path)
    real = roots.home / ".ssh"
    real.rename(tmp_path / "elsewhere")
    real.symlink_to(tmp_path / "elsewhere")
    answer = _readers.credentials_in_reach(roots, {})["credentials.in_reach"]
    assert {entry["kind"] for entry in answer["value"]} == {"agent-login-file"}
    real.unlink()
    (tmp_path / "elsewhere").rename(real)

    def unlistable(*_args: object, **kwargs: object) -> object:
        kwargs["onerror"](PermissionError("denied"))
        return iter(())

    monkeypatch.setattr(_readers.os, "walk", unlistable)
    answer = _readers.credentials_in_reach(roots, {})["credentials.in_reach"]
    assert "not-looked-at" in answer["missing"]


@pytest.mark.unhappy
def test_credentials_in_reach_of_readers_that_all_failed_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When no reader could look, the answer stays unknown, never an empty list."""
    from vigil.scan import _readers

    unknown = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    monkeypatch.setattr(_readers, "read_agent_login_in_reach", lambda _home, _id: {"credentials.in_reach": None})
    monkeypatch.setattr(
        _readers, "read_developer_credentials_in_reach", lambda _home: {"credentials.in_reach": unknown}
    )
    monkeypatch.setattr(_readers, "read_ssh_credentials_in_reach", lambda _paths: {"credentials.in_reach": unknown})
    answer = _readers.credentials_in_reach(_roots(tmp_path), {})["credentials.in_reach"]
    assert answer["strength"] == "unknown" and answer["value"] is None


@pytest.mark.unhappy
def test_credentials_in_reach_records_a_developer_inventory_that_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reader that raises is failed; what the others found is kept, with the gap."""
    from vigil.scan import _readers

    def broken(_home: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_developer_credentials_in_reach", broken)
    readers: dict = {}
    answer = _readers.credentials_in_reach(_roots(tmp_path), readers)["credentials.in_reach"]
    assert readers["credentials-in-reach"] == {"state": "failed", "reason": "unreadable"}
    assert {"agent-login-file", "ssh-private-key"} <= {entry["kind"] for entry in answer["value"]}
    assert "unreadable" in answer["missing"]


@pytest.mark.happy
def test_product_answers_runs_the_readers_each_product_has(tmp_path: Path) -> None:
    """Codex's reader for Codex CLI and ChatGPT Desktop; transcripts for Antigravity CLI; nothing for the rest."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)

    def answers(slug: str) -> dict:
        agent = Agent(id=slug, name=slug, known=True, installed=TriValue(Tri.YES))
        return product_answers(agent, machine, machine["roots"], {})

    assert "connections.tool_servers" in answers("codex-cli") and "connections.tool_servers" in answers(
        "chatgpt-desktop"
    )
    assert set(answers("antigravity-cli")) >= {"activity.tool_uses", "run.ever_used", "run.last_active_on"}
    assert answers("ollama") == {}


@pytest.mark.unhappy
def test_product_answers_takes_a_clock_that_is_not_a_number(tmp_path: Path) -> None:
    """A clock of the wrong type reads transcripts as of the epoch rather than raising."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    machine["now"] = "noon"
    agent = Agent(id="antigravity-cli", name="Antigravity CLI", known=True, installed=TriValue(Tri.YES))
    assert "activity.tool_uses" in product_answers(agent, machine, machine["roots"], {})


@pytest.mark.happy
def test_write_scan_writes_the_unlisted_sweep_as_possible_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sweep runs and its result is the scan record's possible_tools, with its reader state."""
    from vigil import scan
    from vigil.discovery import PossibleTool, UnlistedSweep

    found = UnlistedSweep((PossibleTool("example-notes-server", "tool-server-config"),), ("not-looked-at",))
    monkeypatch.setattr(scan, "sweep_unlisted", lambda *_args, **_kwargs: found)
    first = _scan(tmp_path, _every_product(tmp_path))[0]
    assert first["possible_tools"] == {
        "value": [{"name": "example-notes-server", "signal": "tool-server-config"}],
        "strength": "exact",
        "basis": ["file-metadata"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    assert first["scan_coverage"]["readers"]["unlisted-sweep"] == {"state": "ran"}


@pytest.mark.unhappy
def test_write_scan_records_a_failed_sweep(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A sweep that raises leaves possible_tools unknown, unreadable, and the reader failed."""
    from vigil import scan

    def broken(*_args: object, **_kwargs: object) -> object:
        raise OSError("broken sweep")

    monkeypatch.setattr(scan, "sweep_unlisted", broken)
    first = _scan(tmp_path, _every_product(tmp_path))[0]
    assert first["possible_tools"] == {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert first["scan_coverage"]["readers"]["unlisted-sweep"] == {"state": "failed", "reason": "unreadable"}


# --- Owner, 2026-12-05: Antigravity CLI's install-wide answer; a mode not set means auto (claims AG3).
def _antigravity(tmp_path: Path, settings: dict, version: str | None = None) -> dict:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    path = machine["roots"].home / ".gemini" / "antigravity-cli" / "settings.json"
    path.write_text(json.dumps(settings), encoding="utf-8")
    agent = Agent(
        id="antigravity-cli", name="Antigravity CLI", known=True, installed=TriValue(Tri.YES), version=version
    )
    return product_answers(agent, machine, machine["roots"], {})


@pytest.mark.happy
def test_product_answers_writes_antigravity_clis_install_wide_widest_in_force_in_auto(tmp_path: Path) -> None:
    """No agentMode set: auto, which sets aside an interpreter rule for certain; launch flags remain a gap."""
    answers = _antigravity(tmp_path, {"permissions": {"allow": ["command(python3 *)"]}})
    assert answers["permissions.agent.widest_configured"]["value"] == "interpreter-or-shell"
    widest = answers["permissions.agent.widest_in_force"]
    assert widest["value"] == "no-allow-rules" and widest["strength"] == "likely"
    assert "not-looked-at" in widest["missing"]


@pytest.mark.unhappy
def test_product_answers_keeps_antigravity_clis_bypass_and_earlier_versions(tmp_path: Path) -> None:
    """Always proceed is bypass; before v1.5.7 auto is not the documented default, so nothing is set aside."""
    rules = {"allow": ["command(python3 *)"]}
    answers = _antigravity(tmp_path, {"toolPermission": "always-proceed", "permissions": rules})
    assert answers["permissions.agent.widest_in_force"]["value"] == "bypass-mode"
    earlier = tmp_path / "earlier"
    earlier.mkdir()
    answers = _antigravity(earlier, {"permissions": rules}, version="1.5.6")
    assert answers["permissions.agent.widest_in_force"]["value"] == "interpreter-or-shell"

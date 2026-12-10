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
_ANTIGRAVITY |= {"connections.tool_servers", "connections.hooks", "connections.plugins"}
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
    key.write_bytes(_invented_openssh_key())
    system = tmp_path / "etc-codex"
    system.mkdir()
    machine["codex_system_config"] = system / "config.toml"
    machine["codex_requirements"] = system / "requirements.toml"
    machine["codex_legacy_managed"] = system / "managed_config.toml"
    return machine


def _field(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _invented_openssh_key() -> bytes:
    """An unencrypted OpenSSH key file made at runtime from invented bytes: the structure is complete, so a reader
    can take its fingerprint; there is no real key material in it."""
    public = _field(b"ssh-ed25519") + _field(bytes(range(32)))
    private = bytes(range(64))
    body = b"openssh-key-v1\0" + _field(b"none") + _field(b"none") + _field(b"")
    body += (1).to_bytes(4, "big") + _field(public) + _field(private)
    armour = base64.b64encode(body)
    lines = [armour[i : i + 70] for i in range(0, len(armour), 70)]
    return b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + b"\n".join(lines) + b"\n-----END OPENSSH PRIVATE KEY-----\n"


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
    monkeypatch.setattr(
        _readers,
        "read_identified_credentials_in_reach",
        lambda _home, ssh_paths=None: {"credentials.in_reach": unknown},
    )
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


# --- Owner, 2026-12-05: credential identifiers (#89) and listening ports (#79) in a full scan.
def _identified_home(home: Path) -> None:
    """Invented credential files: a profile with a placeholder key ID and a secret line the reader must not keep."""
    aws = home / ".aws"
    aws.mkdir(exist_ok=True)
    key_id = "AKIA" + "EXAMPLE0" * 2
    secret = "zq" + "Secret0" * 5
    (aws / "credentials").write_text(
        f"[example-deploy]\naws_access_key_id = {key_id}\naws_secret_access_key = {secret}\n", encoding="utf-8"
    )
    (aws / "credentials").chmod(0o600)
    kube = home / ".kube"
    kube.mkdir(exist_ok=True)
    (kube / "config").write_text(
        json.dumps({"contexts": [{"name": "staging-admin", "context": {"cluster": "example-staging"}}]}),
        encoding="utf-8",
    )


@pytest.fixture
def _one_listener(monkeypatch: pytest.MonkeyPatch) -> None:
    """The socket layer is stubbed: one listener on every interface for whatever process the scan matched."""
    from vigil.runstate import exposure

    def snapshot(state: object) -> object:
        pids = [process.pid for process in getattr(state, "processes", None) or ()]
        if not pids:
            return exposure.ListenerSnapshot(())
        return exposure.ListenerSnapshot((exposure.Listener(pid=pids[0], port=8765, scope="every-interface"),))

    monkeypatch.setattr(exposure, "snapshot_listeners", snapshot)


@pytest.mark.happy
def test_write_scan_writes_credential_identifiers_and_listening_ports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _one_listener: None
) -> None:
    """A full scan against invented files: identifiers that pass the validator, never the secret, and the running
    agent's listening port with its owner."""
    _discovery_settled(monkeypatch, {"claude-code"})
    machine = _every_product(tmp_path)
    _identified_home(machine["roots"].home)
    lines = _scan(tmp_path, machine)
    claude = [line for line in lines[1:] if line["ai_agent"]["uid"] == "claude-code"][0]
    entries = {entry["kind"]: entry for entry in claude["credentials"]["in_reach"]["value"]}
    assert entries["aws-long-lived-key"]["identifiers"] == [
        {"profile": "example-deploy", "access_key_id": "AKIA" + "EXAMPLE0" * 2}
    ]
    assert entries["kube-context"]["identifiers"] == [{"cluster": "example-staging", "context": "staging-admin"}]
    assert "Secret0" not in json.dumps(lines)
    assert claude["exposure"]["listening"]["value"] == [{"port": 8765, "bound": "every-interface", "owner": "agent"}]


@pytest.mark.unhappy
def test_credentials_in_reach_drops_identifiers_the_validator_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An identifier that fails identifier_problems is left out, with an unreadable gap; the entry is kept."""
    from vigil.scan import _readers

    bad = {
        "value": [
            {
                "kind": "kube-context",
                "count": 1,
                "protection": "plain-file",
                "identifiers": [{"cluster": "ghp_" + "a1B2" * 9}],
            }
        ],
        "strength": "likely",
        "basis": ["file-metadata"],
        "coverage": "complete",
    }
    monkeypatch.setattr(
        _readers, "read_identified_credentials_in_reach", lambda _home, ssh_paths=None: {"credentials.in_reach": bad}
    )
    answer = _readers.credentials_in_reach(_roots(tmp_path), {})["credentials.in_reach"]
    kube = [entry for entry in answer["value"] if entry["kind"] == "kube-context"][0]
    assert "identifiers" not in kube and kube["count"] == 1
    assert "unreadable" in answer["missing"]


@pytest.mark.unhappy
def test_write_scan_records_listening_ports_it_could_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A socket layer that raises is a failed reader; the listening answer is unknown, never an empty list."""
    from vigil.runstate import exposure

    def broken(_state: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(exposure, "snapshot_listeners", broken)
    _discovery_settled(monkeypatch, {"claude-code"})
    lines = _scan(tmp_path, _every_product(tmp_path))
    claude = [line for line in lines[1:] if line["ai_agent"]["uid"] == "claude-code"][0]
    assert claude["exposure"]["listening"] == {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert lines[0]["scan_coverage"]["readers"]["listening-sockets"] == {"state": "failed", "reason": "unreadable"}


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
    """No agentMode set: auto (claims AG3), which sets no rule aside; launch flags remain a gap."""
    answers = _antigravity(tmp_path, {"permissions": {"allow": ["command(python3 *)"]}})
    assert answers["permissions.agent.widest_configured"]["value"] == "interpreter-or-shell"
    widest = answers["permissions.agent.widest_in_force"]
    # Auto mode is auto-mode (owner, 2026-12-05).
    assert widest["value"] == "auto-mode" and widest["strength"] == "likely"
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


# --- Owner, 2026-12-04: real tool-server names on by default; --omit server-names writes [omitted].
@pytest.mark.happy
@pytest.mark.parametrize(("omit", "shown"), [([], "example-notes"), (["server-names"], "[omitted]")])
def test_write_scan_writes_claude_codes_tool_server_names_at_each_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, omit: list[str], shown: str
) -> None:
    """A server in ~/.claude.json keeps its real name by default, and is [omitted] with --omit server-names."""
    from vigil import scan

    _discovery_settled(monkeypatch, {"claude-code"})
    machine = _every_product(tmp_path)
    home = machine["roots"].home
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"example-notes": {"command": "node"}}}), "utf-8")
    out = tmp_path / "out"
    out.mkdir()
    lines = [json.loads(line) for line in scan.write_scan(machine, out, omit=omit).read_text("utf-8").splitlines()]
    claude = [line for line in lines[1:] if line["ai_agent"]["uid"] == "claude-code"][0]
    names = [server["name"] for server in claude["connections"]["tool_servers"]["value"]]
    assert names == [shown]


# --- Codex CLI and ChatGPT Desktop (Codex's #100 follow-up): trusted projects the caller knows, the new fields
# declared for a reader that fails, and the install-wide widest_in_force from Codex's own mode and rules.
def _codex_rules(folder: Path) -> None:
    (folder / "rules").mkdir(parents=True, exist_ok=True)
    (folder / "rules" / "default.rules").write_text(
        'prefix_rule(pattern = ["python3"], decision = "allow")\n', encoding="utf-8"
    )


@pytest.mark.happy
def test_write_scan_writes_codexs_install_wide_widest_in_force_on_both_codex_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both Codex agents get rule sets, a starting mode and the install-wide answer, and both lines are written."""
    _discovery_settled(monkeypatch, {"codex-cli", "chatgpt-desktop"})
    machine = _every_product(tmp_path)
    _codex_rules(machine["roots"].home / ".codex")
    lines = _scan(tmp_path, machine)
    codex = {line["ai_agent"]["uid"]: line for line in lines[1:]}
    assert set(codex) >= {"codex-cli", "chatgpt-desktop"}
    for uid in ("codex-cli", "chatgpt-desktop"):
        agent = codex[uid]["permissions"]["agent"]
        assert agent["widest_in_force"]["strength"] in ("likely", "unknown"), uid
        if agent["starting_mode"]["strength"] != "unknown":
            assert agent["widest_in_force"]["value"] in ("bypass-mode", "auto-mode", "interpreter-or-shell"), uid


@pytest.mark.happy
def test_product_answers_passes_the_trusted_project_configs_the_caller_knows(tmp_path: Path) -> None:
    """Each folder in codex_trusted_projects is read as <folder>/.codex/config.toml; with none given, projects are
    not looked at, never none."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    del machine["project_dirs"]  # no discovery either: projects are not looked at
    agent = Agent(id="codex-cli", name="Codex CLI", known=True, installed=TriValue(Tri.YES))
    absent = product_answers(agent, machine, machine["roots"], {})
    assert absent["permissions.agent.projects"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    project = tmp_path / "example-project"
    (project / ".codex").mkdir(parents=True)
    (project / ".codex" / "config.toml").write_text('sandbox_mode = "workspace-write"\n', encoding="utf-8")
    machine["codex_trusted_projects"] = [project]
    answers = product_answers(agent, machine, machine["roots"], {})
    assert answers["permissions.agent.projects"]["value"] == {"known": 1, "read": 1}


@pytest.mark.unhappy
def test_product_answers_declares_codexs_new_fields_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Codex reader that raises leaves the rule sets, widest groups and starting mode unknown, unreadable."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    def broken(*_args: object, **_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_codex", broken)
    machine = _every_product(tmp_path)
    agent = Agent(id="chatgpt-desktop", name="ChatGPT", known=True, installed=TriValue(Tri.YES))
    answers = _readers.product_answers(agent, machine, machine["roots"], {})
    unknown = {"value": None, "strength": "unknown", "reason": "unreadable"}
    for field in ("rule_sets", "widest_configured", "widest_in_force", "starting_mode", "sandbox_network"):
        assert answers[f"permissions.agent.{field}"] == unknown, field


# --- Codex's #103 follow-up: the scan clock, both session folders, their listing gaps, and the activity fields.
def _codex_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, machine: dict | None = None) -> dict:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    seen: dict = {}

    def capture(agent: object, **kwargs: object) -> dict:
        seen.update(kwargs)
        return {}

    monkeypatch.setattr(_readers, "read_codex", capture)
    machine = machine or _every_product(tmp_path)
    agent = Agent(id="codex-cli", name="Codex CLI", known=True, installed=TriValue(Tri.YES))
    _readers.product_answers(agent, machine, machine["roots"], {})
    return seen


@pytest.mark.happy
def test_product_answers_gives_codex_the_scan_clock_and_both_session_folders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """observed_at is the scan's own time; sessions lists sessions/ and archived_sessions/ (claims X15)."""
    from datetime import UTC, datetime

    machine = _every_product(tmp_path)
    codex = machine["roots"].home / ".codex"
    for folder in ("sessions", "archived_sessions"):
        (codex / folder).mkdir(parents=True, exist_ok=True)
        (codex / folder / f"rollout-{folder}.jsonl").write_text("{}\n", encoding="utf-8")
    seen = _codex_call(tmp_path, monkeypatch, machine)
    assert seen["observed_at"] == datetime.fromtimestamp(machine["now"], tz=UTC)
    assert sorted(path.name for path in seen["sessions"]) == [
        "rollout-archived_sessions.jsonl",
        "rollout-sessions.jsonl",
    ]
    assert list(seen["session_missing"]) == []


@pytest.mark.unhappy
def test_product_answers_tells_codex_which_session_folder_it_could_not_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder that cannot be listed is session_missing 'unreadable', never an empty history."""
    from vigil.scan import _readers

    def unlistable(*_args: object, **kwargs: object) -> object:
        kwargs["onerror"](PermissionError("denied"))
        return iter(())

    machine = _every_product(tmp_path)
    (machine["roots"].home / ".codex" / "archived_sessions").mkdir(parents=True)
    monkeypatch.setattr(_readers.os, "walk", unlistable)
    seen = _codex_call(tmp_path, monkeypatch, machine)
    assert "unreadable" in seen["session_missing"]


@pytest.mark.unhappy
def test_product_answers_declares_codexs_activity_fields_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Codex reader that raises leaves activity, last active and credentials used unknown, unreadable."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    def broken(*_args: object, **_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_codex", broken)
    machine = _every_product(tmp_path)
    agent = Agent(id="codex-cli", name="Codex CLI", known=True, installed=TriValue(Tri.YES))
    answers = _readers.product_answers(agent, machine, machine["roots"], {})
    unknown = {"value": None, "strength": "unknown", "reason": "unreadable"}
    for field in ("activity.active_days", "activity.tool_uses", "run.last_active_at", "credentials.used"):
        assert answers[field] == unknown, field


# --- Antigravity CLI connections (claims AG7; gate scan 2026-12-07): tool servers by real name, hooks, plugins.
@pytest.mark.happy
def test_product_answers_reads_antigravity_clis_connections(tmp_path: Path) -> None:
    """A server in ~/.gemini/config/mcp_config.json is in the record under its real name."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    config = machine["roots"].home / ".gemini" / "config"
    config.mkdir(parents=True, exist_ok=True)
    (config / "mcp_config.json").write_text(json.dumps({"mcpServers": {"example-notes": {"command": "node"}}}), "utf-8")
    agent = Agent(id="antigravity-cli", name="Antigravity CLI", known=True, installed=TriValue(Tri.YES))
    answers = product_answers(agent, machine, machine["roots"], {})
    assert [server["name"] for server in answers["connections.tool_servers"]["value"]] == ["example-notes"]


@pytest.mark.unhappy
def test_product_answers_declares_antigravity_clis_connections_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A connections reader that raises leaves tool servers, hooks and plugins unknown, unreadable."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    def broken(**_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_antigravity_cli_connections", broken)
    machine = _every_product(tmp_path)
    agent = Agent(id="antigravity-cli", name="Antigravity CLI", known=True, installed=TriValue(Tri.YES))
    answers = _readers.product_answers(agent, machine, machine["roots"], {})
    unknown = {"value": None, "strength": "unknown", "reason": "unreadable"}
    for field in ("connections.tool_servers", "connections.hooks", "connections.plugins"):
        assert answers[field] == unknown, field


# --- Claude Desktop (board 2026-12-07): the reader in the scan, its Code sessions, and the install-wide answer.
def _desktop(tmp_path: Path, mode: str) -> dict:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    app = machine["roots"].home / "Library" / "Application Support" / "Claude"
    folder = app / "claude-code-sessions" / "account" / "org"
    folder.mkdir(parents=True)
    (app / "claude_desktop_config.json").write_text(json.dumps({"mcpServers": {"notes": {"command": "node"}}}), "utf-8")
    (folder / "local_a.json").write_text(json.dumps({"permissionMode": mode}), "utf-8")
    (folder / "other.json").write_text(json.dumps({"permissionMode": "bypassPermissions"}), "utf-8")
    agent = Agent(id="claude-desktop", name="Claude Desktop", known=True, installed=TriValue(Tri.YES))
    return product_answers(agent, machine, machine["roots"], {})


@pytest.mark.happy
@pytest.mark.parametrize(("mode", "in_force"), [("auto", "auto-mode"), ("bypassPermissions", "bypass-mode")])
def test_product_answers_reads_claude_desktop_and_its_install_wide_answer(
    tmp_path: Path, mode: str, in_force: str
) -> None:
    """Servers by real name; only local_*.json session files are read; auto or bypass gives the in-force mode."""
    answers = _desktop(tmp_path, mode)
    assert [s["name"] for s in answers["connections.tool_servers"]["value"]] == ["notes"]
    assert answers["permissions.agent.widest_in_force"]["value"] == in_force


@pytest.mark.unhappy
def test_product_answers_leaves_claude_desktops_in_force_unknown_in_a_narrower_mode(tmp_path: Path) -> None:
    """In a narrower mode the rules would decide, and Claude Desktop has none Vigil reads: unknown, never narrow."""
    assert _desktop(tmp_path, "acceptEdits")["permissions.agent.widest_in_force"]["strength"] == "unknown"


@pytest.mark.unhappy
def test_product_answers_declares_claude_desktops_fields_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    def broken(*_args: object, **_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_claude_desktop", broken)
    machine = _every_product(tmp_path)
    agent = Agent(id="claude-desktop", name="Claude Desktop", known=True, installed=TriValue(Tri.YES))
    answers = _readers.product_answers(agent, machine, machine["roots"], {})
    unknown = {"value": None, "strength": "unknown", "reason": "unreadable"}
    for field in ("connections.tool_servers", "permissions.agent.starting_mode", "permissions.agent.widest_in_force"):
        assert answers[field] == unknown, field


# --- OpenClaw (#114; board 2026-12-07): the reader in the scan, fields declared on failure, the install-wide answer.
def _openclaw_home(home: Path) -> None:
    folder = home / ".openclaw"
    folder.mkdir(parents=True, exist_ok=True)
    config = {"agents": {"defaults": {"sandbox": {"mode": "non-main"}}}, "channels": {"telegram": {"enabled": False}}}
    (folder / "openclaw.json").write_text(json.dumps(config), "utf-8")
    approvals = {"agents": {"main": {"allowlist": [{"pattern": "/fixture/bin/git"}]}}}
    (folder / "exec-approvals.json").write_text(json.dumps(approvals), "utf-8")


@pytest.mark.happy
def test_write_scan_writes_openclaws_settings_and_install_wide_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The OpenClaw line carries its sandbox, rule sets, remote control and in-force answer, and is written."""
    _discovery_settled(monkeypatch, {"openclaw"})
    machine = _every_product(tmp_path)
    _openclaw_home(machine["roots"].home)
    lines = _scan(tmp_path, machine)
    claw = [line for line in lines[1:] if line["ai_agent"]["uid"] == "openclaw"][0]
    agent = claw["permissions"]["agent"]
    assert agent["sandbox"]["value"] == "some-sessions"
    assert agent["widest_configured"]["value"] == "runs-other-commands"
    assert agent["widest_in_force"]["value"] == "runs-other-commands"
    assert "remote_control" in claw["connections"]


@pytest.mark.unhappy
def test_product_answers_declares_openclaws_fields_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    def broken(**_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_openclaw", broken)
    machine = _every_product(tmp_path)
    agent = Agent(id="openclaw", name="OpenClaw", known=True, installed=TriValue(Tri.YES))
    answers = _readers.product_answers(agent, machine, machine["roots"], {})
    unknown = {"value": None, "strength": "unknown", "reason": "unreadable"}
    for field in (
        "permissions.agent.sandbox",
        "permissions.agent.rule_sets",
        "connections.remote_control",
        "credentials.in_settings",
        "permissions.agent.widest_in_force",
    ):
        assert answers[field] == unknown, field


# --- Cursor CLI (#124): its settings join the Cursor app's for slug cursor; a merge never lowers a rank.
def _cursor(tmp_path: Path, cli: dict | None) -> dict:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    if cli is not None:
        folder = machine["roots"].home / ".cursor"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "cli-config.json").write_text(json.dumps(cli), "utf-8")
    agent = Agent(id="cursor", name="Cursor", known=True, installed=TriValue(Tri.YES))
    return product_answers(agent, machine, machine["roots"], {})


@pytest.mark.happy
def test_product_answers_joins_cursor_clis_settings_to_cursors(tmp_path: Path) -> None:
    """Run Everything in the CLI (unrestricted) is bypass for Cursor, whatever the app says; its network access and
    its rule sets are in the answers, and the install-wide answer follows."""
    cli = {
        "approvalMode": "unrestricted",
        "sandbox": {"mode": "enabled", "networkAccess": "enabled"},
        "permissions": {"allow": ["Shell(git status)"], "deny": []},
    }
    answers = _cursor(tmp_path, cli)
    assert answers["permissions.agent.starting_mode"]["value"] == "bypass"
    assert answers["permissions.agent.sandbox_network"]["value"] == "allowed"
    assert answers["permissions.agent.widest_in_force"]["value"] == "bypass-mode"
    assert any(entry.get("allow") for entry in answers["permissions.agent.rule_sets"]["value"])


@pytest.mark.unhappy
def test_product_answers_keeps_cursors_mode_unknown_when_one_source_is_unknown(tmp_path: Path) -> None:
    """The CLI says allowlist (manual) but the app's mode is unknown: the joined mode stays unknown, never manual."""
    answers = _cursor(tmp_path, {"approvalMode": "allowlist"})
    assert answers["permissions.agent.starting_mode"]["strength"] == "unknown"


@pytest.mark.unhappy
def test_product_answers_declares_cursor_clis_fields_when_its_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    def broken(**_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_cursor_cli", broken)
    answers = _cursor(tmp_path, {"approvalMode": "allowlist"})  # a config exists, so the CLI reader is run
    assert answers["permissions.agent.sandbox_network"] == {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
    }
    assert answers["permissions.agent.starting_mode"]["strength"] == "unknown"


@pytest.mark.happy
def test_product_answers_leaves_cursors_answers_to_the_app_without_a_cli_config(tmp_path: Path) -> None:
    """No ~/.cursor/cli-config.json, no evidence the CLI is used: Cursor's sandbox is the app's, unjoined."""
    machine = _every_product(tmp_path)
    folder = machine["roots"].home / ".cursor"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "sandbox.json").write_text(json.dumps({"enabled": True}), "utf-8")
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    agent = Agent(id="cursor", name="Cursor", known=True, installed=TriValue(Tri.YES))
    answers = product_answers(agent, machine, machine["roots"], {})
    assert answers["permissions.agent.sandbox"]["value"] == "on"


# --- Codex's review of #126 at 36c9090: the joined summary follows the joined rule sets; project-only CLI settings;
# both sides' sandbox gaps.
def _cursor_files(home: Path, app: dict | None = None, cli: dict | None = None) -> None:
    folder = home / ".cursor"
    folder.mkdir(parents=True, exist_ok=True)
    if app is not None:
        (folder / "permissions.json").write_text(json.dumps(app), "utf-8")
    if cli is not None:
        (folder / "cli-config.json").write_text(json.dumps(cli), "utf-8")


@pytest.mark.unhappy
def test_write_scan_writes_cursor_with_a_wider_app_rule_and_a_narrower_cli_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both real readers, through the writer: the joined summary agrees with the joined rule sets, so no refusal."""
    _discovery_settled(monkeypatch, {"cursor"})
    machine = _every_product(tmp_path)
    app = {"terminalAllowlist": ["*"], "mcpAllowlist": ["github"]}
    _cursor_files(
        machine["roots"].home, app, {"approvalMode": "allowlist", "permissions": {"allow": ["Shell(git status)"]}}
    )
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    (cursor,) = [line for line in lines[1:] if line["ai_agent"]["uid"] == "cursor"]
    agent = cursor["permissions"]["agent"]
    assert agent["widest_configured"]["strength"] == agent["rule_sets"]["strength"]


@pytest.mark.unhappy
def test_product_answers_reads_a_project_only_cursor_cli_config(tmp_path: Path) -> None:
    """No user CLI config, but a project's .cursor/cli.json runs everything: Cursor is bypass, never missed."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    project = tmp_path / "work"
    (project / ".cursor").mkdir(parents=True)
    (project / ".cursor" / "cli.json").write_text(json.dumps({"approvalMode": "unrestricted"}), "utf-8")
    machine["project_dirs"] = [project]
    agent = Agent(id="cursor", name="Cursor", known=True, installed=TriValue(Tri.YES))
    answers = product_answers(agent, machine, machine["roots"], {})
    assert answers["permissions.agent.starting_mode"]["value"] == "bypass"


@pytest.mark.unhappy
def test_product_answers_leaves_cursors_project_cli_settings_as_a_gap_when_projects_are_unknown(
    tmp_path: Path,
) -> None:
    """Project folders unknown and no user CLI config: a project could configure the CLI, so the answers say so."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    (machine["roots"].home / ".cursor").mkdir(parents=True, exist_ok=True)
    (machine["roots"].home / ".cursor" / "sandbox.json").write_text(json.dumps({"enabled": True}), "utf-8")
    machine["project_dirs"] = None
    agent = Agent(id="cursor", name="Cursor", known=True, installed=TriValue(Tri.YES))
    answers = product_answers(agent, machine, machine["roots"], {})
    assert answers["permissions.agent.sandbox_network"] == {
        "value": None,
        "strength": "unknown",
        "reason": "not-looked-at",
    }
    sandbox = answers["permissions.agent.sandbox"]
    assert "not-looked-at" in (sandbox.get("missing") or [sandbox.get("reason")])


@pytest.mark.happy
def test_write_scan_finds_projects_for_a_cursor_only_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from vigil import scan

    seen: list[object] = []
    real = scan._projects

    def projects(*args: object) -> object:
        seen.append(args)
        return real(*args)

    monkeypatch.setattr(scan, "_projects", projects)
    _discovery_settled(monkeypatch, {"cursor"})
    _scan(tmp_path, _every_product(tmp_path))
    assert seen


@pytest.mark.unhappy
def test_sandbox_of_keeps_both_sides_gaps(tmp_path: Path) -> None:
    from vigil.scan._readers import _sandbox_of

    app = {"value": "on", "strength": "likely", "basis": ["settings-file"], "coverage": "partial"}
    cli = {"value": "on", "strength": "likely", "basis": ["settings-file"], "coverage": "partial"}
    cli["missing"] = ["unreadable"]
    assert _sandbox_of(app | {"missing": ["not-looked-at"]}, cli)["missing"] == ["not-looked-at", "unreadable"]
    assert _sandbox_of({**app, "coverage": "complete"}, cli | {"value": "off"})["missing"] == ["unreadable"]


# --- #122: every discovered project folder goes to the Codex reader as project_dirs (it keeps the trusted ones);
# discovery's gaps reach Codex's project answers; discovery runs when only Codex is installed.
def _codex_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outside: bool = False) -> tuple[dict, dict]:
    from vigil.scan import _readers

    seen: dict = {}
    known = {"value": [], "strength": "exact", "basis": ["settings-file"], "coverage": "complete"}

    def capture(agent: object, **kwargs: object) -> dict:
        seen.update(kwargs)
        return {"permissions.agent.rule_sets": dict(known), "permissions.agent.projects": dict(known)}

    monkeypatch.setattr(_readers, "read_codex", capture)
    _discovery_settled(monkeypatch, {"codex-cli"})
    machine = _every_product(tmp_path)
    del machine["project_dirs"]
    home = machine["roots"].home
    project = home / "work" / "payments"
    project.mkdir(parents=True)
    for folder in [project, *([tmp_path / "elsewhere"] if outside else [])]:
        name = "".join(c if c.isascii() and c.isalnum() else "-" for c in str(folder))
        (home / ".claude" / "projects" / name).mkdir(parents=True, exist_ok=True)
    lines = _scan(tmp_path, machine)
    codex = [line for line in lines[1:] if line["ai_agent"]["uid"] == "codex-cli"][0]
    return seen, codex


@pytest.mark.happy
def test_write_scan_passes_every_discovered_project_to_codex(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen, _codex = _codex_scan(tmp_path, monkeypatch)
    assert [path.name for path in seen["project_dirs"]] == ["payments"]
    assert seen.get("trusted_projects") is None


@pytest.mark.unhappy
def test_write_scan_carries_discovery_gaps_to_codexs_project_answers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recorded project outside the home folder is a discovery gap: Codex's project answers are partial with it."""
    _seen, codex = _codex_scan(tmp_path, monkeypatch, outside=True)
    for field in ("rule_sets", "projects"):
        answer = codex["permissions"]["agent"][field]
        assert answer["coverage"] == "partial" and "cannot-be-known-from-disk" in answer["missing"], field


# --- Codex's review of #127 at c601b29: discovery's gaps reach every Codex answer that reads project layers.
@pytest.mark.unhappy
@pytest.mark.parametrize("uid", ["codex-cli", "chatgpt-desktop"])
def test_write_scan_carries_a_failed_discovery_to_every_codex_project_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, uid: str
) -> None:
    """The real reader, through the writer: an unreadable discovery reaches the mode, sandbox, network, servers and
    settings credentials; known answers are partial with it, unknown ones say unreadable."""
    from vigil import scan

    def broken(*_args: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(scan, "discover_claude_projects", broken)
    _discovery_settled(monkeypatch, {"codex-cli", "chatgpt-desktop"})
    machine = _every_product(tmp_path)
    del machine["project_dirs"]
    (machine["roots"].home / ".codex" / "config.toml").write_text(
        'approval_policy = "on-request"\nsandbox_mode = "workspace-write"\n', encoding="utf-8"
    )
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    (line,) = [line for line in lines[1:] if line["ai_agent"]["uid"] == uid]
    for path in (
        ("permissions", "agent", "starting_mode"),
        ("permissions", "agent", "sandbox"),
        ("permissions", "agent", "sandbox_network"),
        ("connections", "tool_servers"),
        ("credentials", "in_settings"),
    ):
        answer = line[path[0]][path[1]] if len(path) == 2 else line[path[0]][path[1]][path[2]]
        assert "unreadable" in (answer.get("missing") or [answer.get("reason")]), path


# --- Codex's review of #126 at 14e6ef8: discovery gaps reach Cursor; an inaccessible CLI config is not absent.
@pytest.mark.unhappy
def test_write_scan_carries_a_failed_discovery_to_cursors_rule_sets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil import scan

    def broken(*_args: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(scan, "discover_claude_projects", broken)
    _discovery_settled(monkeypatch, {"cursor"})
    machine = _every_product(tmp_path)
    del machine["project_dirs"]
    _cursor_files(machine["roots"].home, {"terminalAllowlist": ["git status"], "mcpAllowlist": ["github"]})
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    (cursor,) = [line for line in lines[1:] if line["ai_agent"]["uid"] == "cursor"]
    answer = cursor["permissions"]["agent"]["rule_sets"]
    assert "unreadable" in (answer.get("missing") or [answer.get("reason")])


@pytest.mark.unhappy
def test_product_answers_reads_an_inaccessible_cursor_cli_config_as_a_gap(tmp_path: Path) -> None:
    """A CLI config under a folder that cannot be searched is not absent: the CLI reader runs and keeps the gap."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    folder = machine["roots"].home / ".cursor"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "cli-config.json").write_text("{}", "utf-8")
    machine["project_dirs"] = []
    agent = Agent(id="cursor", name="Cursor", known=True, installed=TriValue(Tri.YES))
    folder.chmod(0o600)
    try:
        answers = product_answers(agent, machine, machine["roots"], {})
    finally:
        folder.chmod(0o700)
    assert answers["permissions.agent.sandbox_network"]["strength"] == "unknown"

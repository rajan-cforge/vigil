"""Every reader on main is wired into the scan: on a fixture machine with every product installed, no field a reader
produces reads "no reader".

The fixture home holds each product's files; every system path comes through the machine mapping and points into the
temporary folder, so nothing here reads the real machine.
"""

from __future__ import annotations

import base64
import json
import plistlib
from pathlib import Path

import pytest

from tests.scan.test_scan import (
    NOW,
    USER_ID,
    _discovery_settled,
    _no_real_machine,  # noqa: F401 - fixture
    _plant,
    _scan,
)
from vigil.registry import KNOWN_AGENTS, TIER_AGENT
from vigil.runstate import ProcessInfo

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
_TIMED = {"activity.active_days", "run.ever_used", "run.last_active_at"}
_HELD_ELSEWHERE = _TIMED | {"activity.tool_uses", "credentials.used"}
WIRED = {"claude-code": _CLAUDE, "codex-cli": _CODEX, "chatgpt-desktop": _CODEX, "antigravity-cli": _ANTIGRAVITY}
WIRED |= {"claude-desktop": _HELD_ELSEWHERE, "openclaw": _HELD_ELSEWHERE, "claude-in-chrome": _HELD_ELSEWHERE}
WIRED |= {"sculptor": _TIMED, "cursor": _TIMED}  # PLAN item 3: the activity readers
WIRED |= {"gemini-cli": {"permissions.agent.managed_settings"}}  # PLAN item 4: the documented system layers
_MANAGED = "permissions.agent.managed_settings"
for _slug in ("claude-desktop", "claude-in-chrome", "openclaw", "sculptor"):  # PLAN item 4: MD1 to MD4
    WIRED[_slug] = WIRED[_slug] | {_MANAGED}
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
    """With every product installed, no field a reader produces reads no reader, and no item is refused. Cursor's
    headers are planted: without one, its use is unknown with no-reader for the unread CLI transcripts."""
    _discovery_settled(monkeypatch, {entry.slug for entry in KNOWN_AGENTS})
    machine = _every_product(tmp_path)
    _grok_state(machine["roots"].home)
    lines = _scan(tmp_path, machine)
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
def _desktop(tmp_path: Path, mode: str, shared: str | None = None) -> dict:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    if shared is not None:
        (machine["roots"].home / ".claude" / "settings.json").write_text(shared, "utf-8")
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
    """In a narrower mode the shared rules decide: with those unreadable, unknown, never narrow."""
    answers = _desktop(tmp_path, "acceptEdits", shared="{")
    assert answers["permissions.agent.widest_in_force"]["strength"] == "unknown"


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


@pytest.mark.unhappy
def test_product_answers_declares_claude_desktops_managed_settings_when_its_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    def broken(*_args: object, **_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_claude_desktop_managed", broken)
    machine = _every_product(tmp_path)
    agent = Agent(id="claude-desktop", name="Claude Desktop", known=True, installed=TriValue(Tri.YES))
    answers = _readers.product_answers(agent, machine, machine["roots"], {})
    assert answers[_MANAGED] == {"value": None, "strength": "unknown", "reason": "unreadable"}


# --- PLAN item 4 (MD1 to MD4): managed_settings for Claude Desktop, Claude in Chrome, OpenClaw and Sculptor.
@pytest.mark.happy
def test_product_answers_reads_claude_desktops_managed_preferences_from_the_machine_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """MD1: the two Managed Preferences files come from the machine mapping; without them, not looked at."""
    import plistlib

    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    agent = Agent(id="claude-desktop", name="Claude Desktop", known=True, installed=TriValue(Tri.YES))
    machine = _every_product(tmp_path)
    answers = _readers.product_answers(agent, machine, machine["roots"], {})
    assert answers[_MANAGED] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    managed = tmp_path / "Managed Preferences" / "com.anthropic.claudefordesktop.plist"
    managed.parent.mkdir(parents=True)
    managed.write_bytes(plistlib.dumps({"zqInventedManagedKey": True}))
    machine["claude_desktop_managed_preferences"] = (managed, managed.parent / "zq-user" / managed.name)
    answers = _readers.product_answers(agent, machine, machine["roots"], {})
    assert answers[_MANAGED] == {"value": "yes", "strength": "exact", "basis": ["preferences-file"]}


@pytest.mark.happy
@pytest.mark.parametrize(
    ("slug", "name", "reason"),
    [
        ("claude-in-chrome", "Claude in Chrome", "held-in-vendor-account"),
        ("openclaw", "OpenClaw", "undocumented-by-vendor"),
        ("sculptor", "Sculptor", "undocumented-by-vendor"),
    ],
)
def test_product_answers_gives_the_vendors_managed_settings_reason(
    tmp_path: Path, slug: str, name: str, reason: str
) -> None:
    """MD2: Claude in Chrome's controls are in the vendor's organisation settings. MD3: OpenClaw's Policy plugin
    reports and does not enforce, and no managed location is documented. MD4: Sculptor documents none."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    machine = _every_product(tmp_path)
    agent = Agent(id=slug, name=name, known=True, installed=TriValue(Tri.YES))
    answers = _readers.product_answers(agent, machine, machine["roots"], {})
    assert answers[_MANAGED] == {"value": None, "strength": "unknown", "reason": reason}


# --- OpenClaw (#114; board 2026-12-07): the reader in the scan, fields declared on failure, the install-wide answer.
def _openclaw_home(home: Path) -> None:
    folder = home / ".openclaw"
    folder.mkdir(parents=True, exist_ok=True)
    config = {"agents": {"defaults": {"sandbox": {"mode": "non-main"}}}, "channels": {"telegram": {"enabled": False}}}
    (folder / "openclaw.json").write_text(json.dumps(config), "utf-8")
    approvals = {
        "defaults": {"security": "allowlist"},
        "agents": {"main": {"allowlist": [{"pattern": "/fixture/bin/git"}]}},
    }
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


# --- Gemini CLI (#118; board 2026-12-09): the reader in the scan, its documented paths, fields on failure, and its
# login files reconciled with the credentials inventory by file.
def _gemini_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, session: str = "{}", admin: Path | None = None
) -> tuple[dict, dict]:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    seen: dict = {}
    real = _readers.read_gemini_cli

    def capture(**kwargs: object) -> dict:
        seen.update(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(_readers, "read_gemini_cli", capture)
    machine = _every_product(tmp_path)
    home = machine["roots"].home
    for folder in ("policies", "extensions/notes", "tmp/abc/chats"):
        (home / ".gemini" / folder).mkdir(parents=True, exist_ok=True)
    (home / ".gemini" / "policies" / "auto-saved.toml").write_text("", "utf-8")
    (home / ".gemini" / "extensions" / "notes" / "gemini-extension.json").write_text("{}", "utf-8")
    (home / ".gemini" / "tmp" / "abc" / "chats" / "session-1.json").write_text(session, "utf-8")
    (home / ".gemini" / "tmp" / "abc" / "logs.json").write_text("{}", "utf-8")
    machine["gemini_system_settings"] = tmp_path / "GeminiCli" / "settings.json"
    if admin is not None:
        machine["gemini_admin_policies"] = admin
    agent = Agent(id="gemini-cli", name="Gemini CLI", known=True, installed=TriValue(Tri.YES))
    return seen, _readers.product_answers(agent, machine, machine["roots"], {})


@pytest.mark.happy
def test_product_answers_gives_gemini_cli_its_documented_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """System settings from the machine mapping (G1); user policies (G11), extension manifests (G14) and chat files
    under tmp/<hash>/chats (G17) listed from the home; the scan clock; no trusted project folder is known."""
    seen, answers = _gemini_call(tmp_path, monkeypatch)
    assert seen["system"] == tmp_path / "GeminiCli" / "settings.json"
    assert [(path.name, scope) for path, scope in seen["policy_files"]] == [("auto-saved.toml", "user")]
    assert [path.name for path in seen["extensions"]] == ["gemini-extension.json"]
    assert [path.name for path in seen["sessions"]] == ["session-1.json"]
    assert seen["observed_at"] is not None and seen["trusted_projects"] is None
    assert "credentials.in_reach" not in answers  # the shared inventory decides, counted once per file
    assert "permissions.agent.widest_in_force" in answers


@pytest.mark.happy
def test_credentials_in_reach_counts_gemini_clis_oauth_file_once(tmp_path: Path) -> None:
    """~/.gemini/oauth_creds.json (G16) is in reach of every agent: counted once, beside the MCP token file the
    inventory already counts."""
    from vigil.scan._readers import credentials_in_reach

    roots = _roots(tmp_path)
    (roots.home / ".gemini").mkdir(exist_ok=True)
    (roots.home / ".gemini" / "oauth_creds.json").write_text("{}", "utf-8")
    (roots.home / ".gemini" / "mcp-oauth-tokens.json").write_text("{}", "utf-8")
    answer = credentials_in_reach(roots, {})["credentials.in_reach"]
    logins = [entry for entry in answer["value"] if entry["kind"] == "agent-login-file"]
    assert sum(entry["count"] for entry in logins) == 3  # Codex's auth.json, Gemini's MCP tokens, Gemini's OAuth


@pytest.mark.unhappy
def test_product_answers_declares_gemini_clis_fields_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    def broken(**_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_gemini_cli", broken)
    machine = _every_product(tmp_path)
    agent = Agent(id="gemini-cli", name="Gemini CLI", known=True, installed=TriValue(Tri.YES))
    answers = _readers.product_answers(agent, machine, machine["roots"], {})
    unknown = {"value": None, "strength": "unknown", "reason": "unreadable"}
    for field in (
        "permissions.agent.starting_mode",
        "connections.tool_servers",
        "activity.tool_uses",
        "permissions.agent.widest_in_force",
        "permissions.agent.managed_settings",
    ):
        assert answers[field] == unknown, field


@pytest.mark.happy
def test_product_answers_reads_gemini_clis_admin_policy_folder_as_managed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PLAN item 4: a policy file in the documented admin folder (G11) is managed; the folder's listing gaps go to
    the reader, which alone decides the answer."""
    admin = tmp_path / "GeminiCli" / "policies"
    admin.mkdir(parents=True)
    (admin / "team.toml").write_text("", "utf-8")
    seen, answers = _gemini_call(tmp_path, monkeypatch, admin=admin)
    assert ("team.toml", "managed") in [(path.name, scope) for path, scope in seen["policy_files"]]
    assert seen["admin_policy_gaps"] == set()
    assert answers["permissions.agent.managed_settings"] == {
        "value": "yes",
        "strength": "exact",
        "basis": ["settings-file"],
    }


@pytest.mark.unhappy
def test_product_answers_leaves_gemini_clis_managed_settings_unknown_when_its_admin_folder_cannot_be_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An admin policy folder that cannot be listed is unknown unreadable, never not managed; without an admin
    path in the machine mapping, the folder is not looked at."""
    from vigil.scan import _readers

    seen, answers = _gemini_call(tmp_path, monkeypatch)
    assert seen["admin_policy_gaps"] is None
    assert answers["permissions.agent.managed_settings"]["reason"] == "not-looked-at"
    admin = tmp_path / "GeminiCli" / "policies"
    admin.mkdir(parents=True)
    real = _readers.os.walk

    def walk(folder: object, *args: object, **kwargs: object) -> object:
        if Path(str(folder)) == admin:
            kwargs["onerror"](PermissionError("denied"))
            return iter(())
        return real(folder, *args, **kwargs)

    monkeypatch.setattr(_readers.os, "walk", walk)
    seen, answers = _gemini_call(tmp_path / "second", monkeypatch, admin=admin)
    assert seen["admin_policy_gaps"] == {"unreadable"}
    assert answers["permissions.agent.managed_settings"] == {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
    }


# --- Codex's review of #123: listing gaps reach the answers they feed; an unreadable OAuth file keeps its gap.
@pytest.mark.unhappy
def test_product_answers_keeps_a_gemini_policy_folder_it_could_not_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unlistable policy folder is an unreadable gap on the rules, never an empty policy list."""
    from vigil.scan import _readers

    real = _readers.os.walk

    def walk(folder: object, *args: object, **kwargs: object) -> object:
        if Path(str(folder)).name == "policies":
            kwargs["onerror"](PermissionError("denied"))
            return iter(())
        return real(folder, *args, **kwargs)

    monkeypatch.setattr(_readers.os, "walk", walk)
    settings = tmp_path / "home-zq-machine-marker" / ".gemini" / "settings.json"
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(json.dumps({"tools": {"allowed": ["run_shell_command(git status)"]}}), "utf-8")
    _seen, answers = _gemini_call(tmp_path, monkeypatch)
    for field in ("permissions.agent.rule_sets", "permissions.agent.widest_configured"):
        assert answers[field]["strength"] != "unknown" and "unreadable" in answers[field]["missing"], field


@pytest.mark.unhappy
def test_listing_reports_a_skipped_link_the_cap_and_a_folder_it_could_not_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The listing behind Gemini CLI's paths says what it did not list: links not followed and a capped list are
    not looked at; a folder that cannot be listed is unreadable (Codex's review of #123)."""
    from vigil.scan import _readers

    folder = tmp_path / "chats"
    folder.mkdir()
    (folder / "a.json").write_text("{}", "utf-8")
    (tmp_path / "elsewhere.json").write_text("{}", "utf-8")
    (folder / "linked.json").symlink_to(tmp_path / "elsewhere.json")
    paths, gaps = _readers._listing(folder, ".json")
    assert [path.name for path in paths] == ["a.json"] and gaps == {"not-looked-at"}
    (folder / "b.json").write_text("{}", "utf-8")
    monkeypatch.setattr(_readers, "FILE_LIST_LIMIT", 1)
    paths, gaps = _readers._listing(folder, ".json")
    assert len(paths) == 1 and "not-looked-at" in gaps

    def denied(*_args: object, **kwargs: object) -> object:
        kwargs["onerror"](PermissionError("denied"))
        return iter(())

    monkeypatch.setattr(_readers.os, "walk", denied)
    assert _readers._listing(folder, ".json") == ([], {"unreadable"})
    assert _readers._listing(tmp_path / "absent", ".json") == ([], set())


@pytest.mark.unhappy
@pytest.mark.parametrize(("gap", "expect_unreadable"), [("unreadable", True), (None, False)])
def test_credentials_in_reach_keeps_an_unreadable_gemini_oauth_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gap: str | None, expect_unreadable: bool
) -> None:
    """Metadata that cannot be inspected is an unreadable gap; an absent file adds nothing."""
    from vigil.scan import _readers

    real = _readers._file_metadata

    def metadata(path: Path) -> object:
        return (None, gap) if path.name == "oauth_creds.json" else real(path)

    monkeypatch.setattr(_readers, "_file_metadata", metadata)
    answer = _readers.credentials_in_reach(_roots(tmp_path), {})["credentials.in_reach"]
    assert ("unreadable" in answer.get("missing", [])) is expect_unreadable


# --- Codex's review of #123 at 1f127f7: an unknown answer takes the listing's failure; a file in place of a folder is
# unreadable; the scan never hands the reader more than it reads.
@pytest.mark.unhappy
def test_product_answers_gives_unknown_gemini_activity_the_chat_listings_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable chat listing with no surviving sessions is unreadable, not the generic not-looked-at."""
    from vigil.scan import _readers

    real = _readers.os.walk

    def walk(folder: object, *args: object, **kwargs: object) -> object:
        if Path(str(folder)).name == "tmp":
            kwargs["onerror"](PermissionError("denied"))
            return iter(())
        return real(folder, *args, **kwargs)

    monkeypatch.setattr(_readers.os, "walk", walk)
    _seen, answers = _gemini_call(tmp_path, monkeypatch)
    for field in ("activity.active_days", "activity.tool_uses", "run.last_active_at", "run.ever_used"):
        assert answers[field] == {"value": None, "strength": "unknown", "reason": "unreadable"}, field


@pytest.mark.unhappy
def test_listing_reports_a_file_in_place_of_its_folder_as_unreadable(tmp_path: Path) -> None:
    from vigil.scan import _readers

    (tmp_path / "policies").write_text("", "utf-8")
    assert _readers._listing(tmp_path / "policies", ".toml") == ([], {"unreadable"})


@pytest.mark.unhappy
def test_product_answers_cuts_gemini_sessions_at_the_readers_own_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Above the reader's 4,096 inputs (and below the scan's 10,000): the scan hands over what the reader reads and
    carries the cut as not-looked-at, instead of the reader dropping the rest silently."""
    chats = tmp_path / "home-zq-machine-marker" / ".gemini" / "tmp" / "many" / "chats"
    chats.mkdir(parents=True)
    for index in range(4097):
        (chats / f"s{index:05}.json").write_text("{}", "utf-8")
    seen, answers = _gemini_call(tmp_path, monkeypatch)
    assert len(seen["sessions"]) == 4096
    for field in ("activity.active_days", "run.ever_used"):
        answer = answers[field]
        assert "not-looked-at" in (answer.get("missing") or [answer.get("reason")]), field


# --- Codex's review of #123 at 7046703: a failed folder probe never stops the scan; an unread extension folder is a
# gap on the settings-credential answer too.
@pytest.mark.unhappy
def test_product_answers_survives_a_gemini_folder_it_cannot_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A parent folder that cannot be searched: the probe fails, the scan goes on, and the rules say unreadable."""
    from vigil.scan import _readers

    real = _readers.os.lstat

    def lstat(path: object, *args: object, **kwargs: object) -> object:
        if Path(str(path)).name == "policies":
            raise PermissionError("denied")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(_readers.os, "lstat", lstat)
    settings = tmp_path / "home-zq-machine-marker" / ".gemini" / "settings.json"
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(json.dumps({"tools": {"allowed": ["run_shell_command(git status)"]}}), "utf-8")
    _seen, answers = _gemini_call(tmp_path, monkeypatch)
    assert "unreadable" in answers["permissions.agent.rule_sets"]["missing"]


@pytest.mark.unhappy
def test_listing_keeps_what_it_could_check_when_one_file_cannot_be_probed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    folder = tmp_path / "chats"
    folder.mkdir()
    (folder / "a.json").write_text("{}", "utf-8")
    (folder / "b.json").write_text("{}", "utf-8")
    real = _readers.os.lstat

    def lstat(path: object, *args: object, **kwargs: object) -> object:
        if Path(str(path)).name == "b.json":
            raise PermissionError("denied")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(_readers.os, "lstat", lstat)
    paths, gaps = _readers._listing(folder, ".json")
    assert [path.name for path in paths] == ["a.json"] and gaps == {"unreadable"}


@pytest.mark.unhappy
def test_product_answers_carries_an_unread_extension_folder_to_settings_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    real = _readers.os.walk

    def walk(folder: object, *args: object, **kwargs: object) -> object:
        if Path(str(folder)).name == "extensions":
            kwargs["onerror"](PermissionError("denied"))
            return iter(())
        return real(folder, *args, **kwargs)

    monkeypatch.setattr(_readers.os, "walk", walk)
    _seen, answers = _gemini_call(tmp_path, monkeypatch)
    answer = answers["credentials.in_settings"]
    assert "unreadable" in (answer.get("missing") or [answer.get("reason")])


@pytest.mark.unhappy
def test_listing_reports_a_folder_behind_an_unsearchable_parent_as_unreadable(tmp_path: Path) -> None:
    """Codex's case: the parent cannot be searched, so the folder can be neither probed nor listed: unreadable,
    never absent, and never an error that stops the scan."""
    from vigil.scan import _readers

    parent = tmp_path / "gemini"
    (parent / "policies").mkdir(parents=True)
    parent.chmod(0o600)
    try:
        assert _readers._listing(parent / "policies", ".toml") == ([], {"unreadable"})
    finally:
        parent.chmod(0o700)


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


# --- Codex's review of #123 at fdf522c: the listing is anchored beneath its root; a parent in the way is never absence
# and a linked parent is never followed.
@pytest.mark.unhappy
def test_listing_reports_a_file_in_place_of_a_parent_folder_as_unreadable(tmp_path: Path) -> None:
    from vigil.scan import _readers

    (tmp_path / ".gemini").write_text("", "utf-8")
    assert _readers._listing(tmp_path / ".gemini" / "policies", ".toml", root=tmp_path) == ([], {"unreadable"})


@pytest.mark.unhappy
def test_listing_does_not_follow_a_linked_parent_folder(tmp_path: Path) -> None:
    from vigil.scan import _readers

    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "policies").mkdir(parents=True)
    (elsewhere / "policies" / "outside.toml").write_text("", "utf-8")
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gemini").symlink_to(elsewhere)
    assert _readers._listing(home / ".gemini" / "policies", ".toml", root=home) == ([], {"not-looked-at"})


@pytest.mark.happy
def test_listing_treats_a_missing_parent_as_absent(tmp_path: Path) -> None:
    from vigil.scan import _readers

    assert _readers._listing(tmp_path / ".gemini" / "policies", ".toml", root=tmp_path) == ([], set())


@pytest.mark.unhappy
def test_product_answers_reports_a_linked_gemini_folder_as_not_looked_at(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through the scan: a ~/.gemini that is a link is not followed, so the policy answers are partial."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    machine = _every_product(tmp_path)
    home = machine["roots"].home
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "policies").mkdir(parents=True)
    (elsewhere / "policies" / "outside.toml").write_text("", "utf-8")
    (home / ".gemini").rename(tmp_path / "moved-gemini")
    (home / ".gemini").symlink_to(elsewhere)
    seen: dict = {}
    real = _readers.read_gemini_cli

    def capture(**kwargs: object) -> dict:
        seen.update(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(_readers, "read_gemini_cli", capture)
    agent = Agent(id="gemini-cli", name="Gemini CLI", known=True, installed=TriValue(Tri.YES))
    _readers.product_answers(agent, machine, machine["roots"], {})
    assert seen["policy_files"] == []


# --- Codex's reviews of #125: both Claude Desktop session trees, a cut list, and a tree that cannot be probed.
@pytest.mark.unhappy
def test_product_answers_reads_claude_desktops_local_agent_mode_sessions_too(tmp_path: Path) -> None:
    """Codex's review of #125 (OBS-D12): a wider mode found only in the local-agent-mode tree decides."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    app = machine["roots"].home / "Library" / "Application Support" / "Claude"
    for tree, mode in (("claude-code-sessions", "acceptEdits"), ("local-agent-mode-sessions", "bypassPermissions")):
        folder = app / tree / "account" / "org"
        folder.mkdir(parents=True)
        (folder / "local_a.json").write_text(json.dumps({"permissionMode": mode}), "utf-8")
    agent = Agent(id="claude-desktop", name="Claude Desktop", known=True, installed=TriValue(Tri.YES))
    answers = product_answers(agent, machine, machine["roots"], {})
    assert answers["permissions.agent.starting_mode"]["value"] == "bypass"


@pytest.mark.unhappy
def test_product_answers_carries_a_claude_desktop_session_list_cut_at_its_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    monkeypatch.setattr(_readers, "FILE_LIST_LIMIT", 1)
    answers = _desktop(tmp_path, "auto")  # local_a.json and other.json: the list is cut at one
    assert "not-looked-at" in answers["permissions.agent.starting_mode"]["missing"]


@pytest.mark.unhappy
def test_product_answers_keeps_one_claude_desktop_tree_when_the_other_cannot_be_probed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    machine = _every_product(tmp_path)
    app = machine["roots"].home / "Library" / "Application Support" / "Claude"
    for tree, mode in (("claude-code-sessions", "acceptEdits"), ("local-agent-mode-sessions", "bypassPermissions")):
        folder = app / tree / "account" / "org"
        folder.mkdir(parents=True)
        (folder / "local_a.json").write_text(json.dumps({"permissionMode": mode}), "utf-8")
    real = _readers.os.lstat

    def lstat(path: object, *args: object, **kwargs: object) -> object:
        if Path(str(path)).name == "claude-code-sessions":
            raise PermissionError("denied")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(_readers.os, "lstat", lstat)
    agent = Agent(id="claude-desktop", name="Claude Desktop", known=True, installed=TriValue(Tri.YES))
    answer = _readers.product_answers(agent, machine, machine["roots"], {})["permissions.agent.starting_mode"]
    assert answer["value"] == "bypass" and "unreadable" in answer["missing"]


# --- #120: OpenClaw's version defaults, denied agents and a definite deny, through the scan and the writer.
@pytest.mark.unhappy
def test_product_answers_leaves_a_denied_openclaw_agents_allowlist_out_of_force(tmp_path: Path) -> None:
    """Codex's case on #120: a denied agent's interpreter allowlist is configured, never in force."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    folder = machine["roots"].home / ".openclaw"
    folder.mkdir(parents=True)
    approvals = {"agents": {"main": {"security": "deny", "allowlist": [{"pattern": "/fixture/bin/python3"}]}}}
    (folder / "exec-approvals.json").write_text(json.dumps(approvals), "utf-8")
    agent = Agent(id="openclaw", name="OpenClaw", known=True, installed=TriValue(Tri.YES), version="2026.4.1")
    answers = product_answers(agent, machine, machine["roots"], {})
    assert answers["permissions.agent.widest_configured"]["value"] == "interpreter-or-shell"
    assert answers["permissions.agent.widest_in_force"]["value"] == "no-allow-rules"
    assert not any(key.startswith("openclaw.") for key in answers)


@pytest.mark.unhappy
def test_write_scan_writes_a_denied_openclaw_agents_allowlist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Codex's review of #120 at 6594431: the writer accepts the line; it never refuses the OpenClaw item."""
    _discovery_settled(monkeypatch, {"openclaw"})
    machine = _every_product(tmp_path)
    folder = machine["roots"].home / ".openclaw"
    folder.mkdir(parents=True)
    approvals = {"agents": {"main": {"security": "deny", "allowlist": [{"pattern": "/fixture/bin/python3"}]}}}
    (folder / "exec-approvals.json").write_text(json.dumps(approvals), "utf-8")
    (folder / "openclaw.json").write_text(json.dumps({"tools": {"exec": {"security": "allowlist"}}}), "utf-8")
    claw = [line for line in _scan(tmp_path, machine)[1:] if line["ai_agent"]["uid"] == "openclaw"]
    assert len(claw) == 1
    agent = claw[0]["permissions"]["agent"]
    assert agent["widest_configured"]["value"] == "interpreter-or-shell"
    assert agent["widest_in_force"]["value"] != "interpreter-or-shell"


@pytest.mark.happy
def test_product_answers_passes_openclaws_version_for_its_default_policy(tmp_path: Path) -> None:
    """R17b: from 2026.5.7 an unset policy is full on gateway and node, so the install-wide answer is bypass."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    agent = Agent(id="openclaw", name="OpenClaw", known=True, installed=TriValue(Tri.YES), version="2026.5.7")
    answers = product_answers(agent, machine, machine["roots"], {})
    assert answers["permissions.agent.widest_in_force"]["value"] == "bypass-mode"


@pytest.mark.unhappy
@pytest.mark.parametrize(("security", "in_force"), [("full", "bypass-mode"), (None, None)])
def test_product_answers_takes_openclaws_exec_security_mode_over_its_allowlist(
    tmp_path: Path, security: str | None, in_force: str | None
) -> None:
    """Full security runs anything (the widest); an absent mode leaves the answer unknown, never the allowlist's."""
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    folder = machine["roots"].home / ".openclaw"
    folder.mkdir(parents=True)
    approvals: dict = {"agents": {}}
    if security:
        approvals["defaults"] = {"security": security}
    (folder / "exec-approvals.json").write_text(json.dumps(approvals), "utf-8")
    agent = Agent(id="openclaw", name="OpenClaw", known=True, installed=TriValue(Tri.YES))
    widest = product_answers(agent, machine, machine["roots"], {})["permissions.agent.widest_in_force"]
    assert widest["value"] == in_force
    if in_force is None:
        assert widest["strength"] == "unknown"


@pytest.mark.unhappy
def test_write_scan_writes_openclaws_definite_deny_without_an_approvals_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex's review of #120 at eae176b: deny decides, so the headline is known, never unknown for want of rules."""
    _discovery_settled(monkeypatch, {"openclaw"})
    machine = _every_product(tmp_path)
    folder = machine["roots"].home / ".openclaw"
    folder.mkdir(parents=True)
    (folder / "openclaw.json").write_text(json.dumps({"tools": {"exec": {"security": "deny"}}}), "utf-8")
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    (claw,) = [line for line in lines[1:] if line["ai_agent"]["uid"] == "openclaw"]
    assert claw["permissions"]["agent"]["widest_in_force"]["value"] == "no-allow-rules"


# --- Cursor CLI (#124; Codex's reviews of #126): joined to Cursor's answers, never lowering a rank.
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


@pytest.mark.unhappy
def test_write_scan_carries_a_failed_discovery_to_cursors_unknown_answers_and_headline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil import scan

    def broken(*_args: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(scan, "discover_claude_projects", broken)
    _discovery_settled(monkeypatch, {"cursor"})
    machine = _every_product(tmp_path)
    del machine["project_dirs"]
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    (cursor,) = [line for line in lines[1:] if line["ai_agent"]["uid"] == "cursor"]
    agent = cursor["permissions"]["agent"]
    for field in ("starting_mode", "sandbox", "sandbox_network", "rule_sets", "widest_in_force"):
        answer = agent[field]
        assert "unreadable" in (answer.get("missing") or [answer.get("reason")]), field


@pytest.mark.happy
@pytest.mark.parametrize(
    ("policy", "sandbox", "mode", "widest"),
    [
        ("on-request", "workspace-write", "auto", "auto-mode"),
        ("on-request", "danger-full-access", "bypass", "bypass-mode"),
        ("untrusted", "workspace-write", "manual", "interpreter-or-shell"),
    ],
)
def test_write_scan_keeps_both_codex_modes_when_running(
    tmp_path: Path, policy: str, sandbox: str, mode: str, widest: str
) -> None:
    """Both products keep the install-wide roll-up and each instance carries the shared mode and its source."""
    machine = _every_product(tmp_path)
    roots = machine["roots"]
    config = roots.home / ".codex"
    (config / "config.toml").write_text(f'approval_policy = "{policy}"\nsandbox_mode = "{sandbox}"\n', encoding="utf-8")
    _codex_rules(config)
    cli = roots.brew / "lib/node_modules/@openai/codex"
    cli.mkdir(parents=True)
    (cli / "package.json").write_text(json.dumps({"name": "@openai/codex", "version": "0.120.0"}), "utf-8")
    app = roots.applications[0] / "Fixture.app"
    (app / "Contents").mkdir(parents=True)
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.openai.codex"}))
    stopped = {item["ai_agent"]["uid"]: item for item in _scan(tmp_path, {**machine, "processes": ()})[1:]}
    machine["processes"] = (
        ProcessInfo(510, 1, USER_ID, str(cli / "bin/codex"), NOW),
        ProcessInfo(511, 1, USER_ID, str(cli / "bin/codex"), NOW - 1),
        ProcessInfo(512, 1, USER_ID, str(app / "Contents/MacOS/Fixture"), NOW),
    )
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    running = {item["ai_agent"]["uid"]: item for item in lines[1:]}
    for uid, count in (("codex-cli", 2), ("chatgpt-desktop", 1)):
        before = stopped[uid]["permissions"]["agent"]
        after = running[uid]["permissions"]["agent"]
        assert before["widest_in_force"]["value"] == widest
        assert after["widest_in_force"] == before["widest_in_force"]
        assert "starting_mode" not in after
        instances = running[uid]["run"]["instances"]["value"]
        assert len(instances) == count
        for instance in instances:
            assert instance["starting_mode"] == before["starting_mode"]
            assert instance["starting_mode"]["value"] == mode
            assert instance["starting_mode"]["determined_by"] == "settings-file"
            if mode == "bypass":
                assert "dropped_in_starting_mode" not in instance
            else:
                assert instance["dropped_in_starting_mode"]["value"] == {"low": 0, "high": 0}
            if mode in ("auto", "bypass"):
                assert instance["widest_in_force"]["value"] == widest


@pytest.mark.happy
def test_write_scan_keeps_openclaws_install_wide_rollup_with_a_running_instance(tmp_path: Path) -> None:
    """A configured bypass policy remains an install-wide answer without claiming it for the matched PID."""
    machine = _every_product(tmp_path)
    roots = machine["roots"]
    package = roots.brew / "lib/node_modules/openclaw"
    package.mkdir(parents=True)
    (package / "package.json").write_text(json.dumps({"name": "openclaw", "version": "2026.5.7"}), "utf-8")
    config = roots.home / ".openclaw"
    config.mkdir()
    (config / "exec-approvals.json").write_text(json.dumps({"agents": {}, "defaults": {"security": "full"}}), "utf-8")
    machine["processes"] = (ProcessInfo(510, 1, USER_ID, str(package / "cli"), NOW),)
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    item = next(item for item in lines[1:] if item["ai_agent"]["uid"] == "openclaw")
    assert item["permissions"]["agent"]["widest_in_force"]["value"] == "bypass-mode"
    assert "starting_mode" not in item["permissions"]["agent"]
    assert item["run"]["instances"]["value"][0]["starting_mode"]["strength"] == "unknown"


# --- PLAN item 3 (OBS-D17 to OBS-D22): the activity readers for Claude Desktop, OpenClaw, Sculptor and Claude in
# Chrome, each given the scan's clock and paths from the home; and Grok Build desktop through readers/_sqlite.py.
def _activity(tmp_path: Path, slug: str, plant: object = None, readers: dict | None = None) -> dict:
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    machine = _every_product(tmp_path)
    if callable(plant):
        plant(machine["roots"].home)
    agent = Agent(id=slug, name=slug, known=True, installed=TriValue(Tri.YES))
    return product_answers(agent, machine, machine["roots"], {} if readers is None else readers)


def _desktop_session(home: Path) -> None:
    folder = home / "Library" / "Application Support" / "Claude" / "local-agent-mode-sessions" / "account"
    folder.mkdir(parents=True)
    session = {"createdAt": NOW * 1000 - 86_400_000, "lastActivityAt": NOW * 1000 - 1_000}
    (folder / "local_a.json").write_text(json.dumps(session), "utf-8")


def _claw_session(home: Path) -> None:
    folder = home / ".openclaw" / "agents" / "main" / "sessions"
    folder.mkdir(parents=True)
    call = {"type": "toolCall", "id": "c1", "name": "exec", "arguments": {"command": "ls"}}
    message = {"role": "assistant", "content": [call]}
    record = {"type": "message", "timestamp": "2026-11-30T00:00:00Z", "message": message}
    (folder / "s.jsonl").write_text(json.dumps(record) + "\n", "utf-8")


def _sculptor_task(home: Path) -> None:
    folder = home / ".sculptor" / "logs" / "tasks"
    folder.mkdir(parents=True)
    ms, alphabet = NOW * 1000 - 2_000, "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    head = "".join(alphabet[(ms >> (5 * shift)) & 31] for shift in range(9, -1, -1))
    (folder / f"tsk_{head}{'0' * 16}.json").write_text("{", "utf-8")


def _grok_state(home: Path) -> None:
    import sqlite3

    path = home / "Library/Application Support/Cursor/User/globalStorage/state.vscdb"
    path.parent.mkdir(parents=True)
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE composerHeaders (composerId, createdAt, lastUpdatedAt, value)")
    connection.execute("INSERT INTO composerHeaders VALUES ('c', ?, ?, 'invented')", (NOW * 1000 - 90_000, None))
    connection.commit()
    connection.close()


def _chrome_storage(home: Path) -> None:
    import os

    folder = home / "Library/Application Support/Google/Chrome/Default/Local Extension Settings"
    folder = folder / "fcoeoabgfenejglbffodgkkbkcdhcgfn"
    folder.mkdir(parents=True)
    (folder / "000003.log").write_bytes(b"")
    os.utime(folder / "000003.log", (NOW - 60, NOW - 60))


@pytest.mark.happy
@pytest.mark.parametrize(
    ("slug", "plant", "field", "value"),
    [
        ("claude-desktop", _desktop_session, "run.last_active_at", "2026-11-30T00:53:19Z"),
        ("claude-desktop", _desktop_session, "activity.active_days", 2),
        ("openclaw", _claw_session, "activity.tool_uses", {"shell": 1}),
        ("sculptor", _sculptor_task, "run.last_active_at", "2026-11-30T00:53:18Z"),
        ("claude-in-chrome", _chrome_storage, "run.last_active_at", "2026-11-30T00:52:20Z"),
        ("cursor", _grok_state, "run.last_active_at", "2026-11-30T00:51:50Z"),
    ],
)
def test_product_answers_reads_each_products_activity_from_its_home(
    tmp_path: Path, slug: str, plant: object, field: str, value: object
) -> None:
    readers: dict = {}
    answers = _activity(tmp_path, slug, plant, readers)
    assert answers[field]["value"] == value
    assert readers and all(state == {"state": "ran"} for state in readers.values())


@pytest.mark.happy
def test_product_answers_keeps_openclaws_settings_beside_its_activity(tmp_path: Path) -> None:
    def plant(home: Path) -> None:
        _openclaw_home(home)
        _claw_session(home)

    answers = _activity(tmp_path, "openclaw", plant)
    assert answers["permissions.agent.sandbox"]["value"] == "some-sessions"
    assert answers["run.ever_used"]["value"] == "yes"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("slug", "reader"),
    [
        ("openclaw", "read_openclaw_transcripts"),
        ("sculptor", "read_sculptor_tasks"),
        ("claude-in-chrome", "read_claude_in_chrome"),
        ("cursor", "read_grok_build_desktop_activity"),
    ],
)
def test_product_answers_declares_the_activity_fields_when_an_activity_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, slug: str, reader: str
) -> None:
    from vigil.scan import _readers

    def broken(*_args: object, **_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, reader, broken)
    readers: dict = {}
    answers = _activity(tmp_path, slug, readers=readers)
    unknown = {"value": None, "strength": "unknown", "reason": "unreadable"}
    for field in ("activity.active_days", "run.ever_used", "run.last_active_at"):
        assert answers[field] == unknown, field
    assert readers["transcripts"]["state"] == "failed"


@pytest.mark.unhappy
def test_product_answers_carries_a_sculptor_task_listing_it_could_not_follow(tmp_path: Path) -> None:
    """A tasks folder that is a link is not followed: Sculptor's activity is not looked at, never none."""

    def plant(home: Path) -> None:
        (home / "elsewhere").mkdir()
        (home / ".sculptor" / "logs").mkdir(parents=True)
        (home / ".sculptor" / "logs" / "tasks").symlink_to(home / "elsewhere")

    answers = _activity(tmp_path, "sculptor", plant)
    assert answers["run.ever_used"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.happy
def test_write_scan_writes_valid_activity_lines_for_the_new_readers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Planted activity for all five products: each line is written, valid, and carries active_days."""
    slugs = {"claude-desktop", "openclaw", "sculptor", "claude-in-chrome", "cursor"}
    _discovery_settled(monkeypatch, slugs | {"claude-code"})
    machine = _every_product(tmp_path)
    for plant in (_desktop_session, _claw_session, _sculptor_task, _chrome_storage, _grok_state):
        plant(machine["roots"].home)
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    items = {line["ai_agent"]["uid"]: line for line in lines[1:]}
    for slug in slugs:
        assert "active_days" in items[slug]["activity"], slug
    assert items["claude-desktop"]["activity"]["active_days"]["value"] == 2
    assert items["claude-in-chrome"]["activity"]["active_days"]["reason"] == "held-in-vendor-account"


@pytest.mark.unhappy
def test_scan_readers_import_no_private_name_from_discovery() -> None:
    import ast

    import vigil.scan._readers

    tree = ast.parse(Path(vigil.scan._readers.__file__).read_text(encoding="utf-8"))
    private = [
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "vigil.discovery"
        for alias in node.names
        if alias.name.startswith("_")
    ]
    assert private == []


@pytest.mark.unhappy
def test_listing_reports_a_folder_in_place_of_a_file_as_unreadable(tmp_path: Path) -> None:
    """Found by the bad-input harness (check 2): a folder where a listed file belongs was passed over, so answers
    built from the list stayed complete. A folder named as the files are is a gap; any other folder is walked."""
    from vigil.scan import _readers

    tasks = tmp_path / "tasks"
    (tasks / "tsk_fixture.json").mkdir(parents=True)
    (tasks / "nested").mkdir()
    (tasks / "nested" / "inner.json").write_text("{}", "utf-8")
    assert _readers._listing(tasks, ".json") == ([tasks / "nested" / "inner.json"], {"unreadable"})


@pytest.mark.unhappy
def test_write_scan_leaves_the_background_service_unknown_when_its_launch_agent_was_not_read(tmp_path: Path) -> None:
    """Found by the bad-input harness (check 2): with a product's LaunchAgent file unreadable, run-state had no
    service program for it and the record said it is no background service, with nothing missing."""
    from tests.robustness.home import build_seed_home

    seed = build_seed_home(tmp_path)
    agents = seed.machine["roots"].system_launch_agents[0]
    (agents / "com.ollama.ollama.plist").write_bytes(b"\x00 not a property list")
    lines = _scan(tmp_path, seed.machine)
    ollama = next(line for line in lines[1:] if line["ai_agent"]["uid"] == "ollama")
    assert ollama["run"]["as_background_service"] == {"value": None, "strength": "unknown", "reason": "unreadable"}

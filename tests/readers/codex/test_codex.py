from __future__ import annotations

import json
from pathlib import Path

import pytest

from vigil.readers.codex import read_codex
from vigil.registry import Agent, Tri, TriValue


def _agent(uid="codex-cli"):
    return Agent(id=uid, name="Fixture agent", known=True, installed=TriValue(Tri.YES))


def _file(root, name, contents):
    path = root / name
    path.write_text(contents, encoding="utf-8")
    return path


def _settings(root, **paths):
    defaults = {key: root / key for key in ("user", "system", "managed", "legacy_managed", "profile")}
    return {**defaults, "trusted_projects": (), **paths}


@pytest.mark.happy
def test_read_codex_reports_configuration_without_repeating_values(tmp_path):
    base = _file(
        tmp_path,
        "user",
        """
        sandbox_mode = "read-only"
        approval_policy = "on-request"
        [projects."/invented/fixture-project"]
        trust_level = "trusted"
        [mcp_servers.invented_fixture]
        command = "invented-fixture-command"
        enabled = false
        [mcp_servers.invented_fixture.env]
        INVENTED_FIXTURE_NAME = "invented-fixture-value"
        [mcp_servers.invented_fixture.oauth]
        client_secret = "invented-fixture-secret"
    """,
    )
    project = _file(
        tmp_path,
        "project",
        """
        default_permissions = ":workspace"
        [mcp_servers.invented_remote]
        url = "https://example.invalid/invented-fixture"
    """,
    )
    answers = read_codex(_agent(), **_settings(tmp_path, user=base, trusted_projects=(project,)))
    assert answers["permissions.agent.sandbox"]["value"] == "workspace-write"
    assert answers["permissions.agent.trusted_projects"]["value"] == 1
    assert answers["permissions.agent.shared_settings_with"]["value"] == ["chatgpt-desktop"]
    assert answers["permissions.agent.bypass_available"]["strength"] == "likely"
    assert answers["permissions.agent.bypass_previously_accepted"]["value"] is None
    assert answers["connections.tool_servers"]["value"] == [
        {"name": "user-defined-1", "scope": "user", "source": "user-config", "transport": "stdio", "enabled": "no"},
        {
            "name": "user-defined-2",
            "scope": "project",
            "source": "project-config",
            "transport": "streamable-http",
            "enabled": "yes",
        },
    ]
    assert answers["credentials.in_settings"]["value"] == [
        {"kind": "token-shaped-in-settings", "count": 2, "scope": "user"},
    ]
    assert "invented" not in repr(answers).lower()


@pytest.mark.unhappy
@pytest.mark.parametrize("value", ["false", "[]", "{}", "9", '"custom-built-in"'])
def test_read_codex_never_falls_back_past_an_unclassified_permission_profile(tmp_path, value):
    user = _file(tmp_path, "user", 'sandbox_mode = "danger-full-access"\n')
    profile = _file(tmp_path, "profile", f"default_permissions = {value}\n")
    answers = read_codex(_agent(), **_settings(tmp_path, user=user, profile=profile))
    result = answers["permissions.agent.sandbox"]
    assert result["value"] is None
    assert result["reason"] == ("cannot-be-known-from-disk" if value.startswith('"') else "unreadable")


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("content", "reason"),
    [
        ("sandbox_mode = [", "unreadable"),
        ("mcp_servers = []", "unreadable"),
        ('mcp_servers.invented_fixture = { command = "invented" }', "not-looked-at"),
        ('[mcp_servers.invented_fixture]\nenabled = "invented-value"\ncommand = 42', "unreadable"),
    ],
)
def test_read_codex_reports_a_gap_instead_of_an_empty_server_list(tmp_path, content, reason):
    user = _file(tmp_path, "user", content)
    answers = read_codex(_agent(), **_settings(tmp_path, user=user))
    assert answers["connections.tool_servers"]["reason"] == reason
    assert "invented" not in repr(answers)


@pytest.mark.happy
def test_read_codex_keeps_gaps_when_other_scopes_produce_answers(tmp_path):
    user = _file(tmp_path, "user", 'sandbox_mode = "read-only"\n')
    project = _file(tmp_path, "project", "broken = [")
    managed = _file(tmp_path, "managed", 'allowed_sandbox_modes = ["read-only"]')
    answers = read_codex(_agent(), **_settings(tmp_path, user=user, trusted_projects=(project,), managed=managed))
    assert answers["permissions.agent.sandbox"]["reason"] == "unreadable"
    assert answers["permissions.agent.managed_settings"]["value"] == "yes"
    assert answers["permissions.agent.projects"]["value"] == {"known": 1, "read": 0}
    assert answers["permissions.agent.projects"]["missing"] == ["unreadable"]


@pytest.mark.happy
def test_read_codex_distinguishes_absence_and_unscanned_layers(tmp_path):
    absent = read_codex(_agent(), **_settings(tmp_path))
    unknown = read_codex(_agent())
    assert absent["connections.tool_servers"]["reason"] == "held-in-vendor-account"
    assert absent["permissions.agent.trusted_projects"]["value"] == 0
    assert absent["permissions.agent.sandbox"]["reason"] == "cannot-be-known-from-disk"
    assert unknown["permissions.agent.trusted_projects"]["reason"] == "not-looked-at"
    assert unknown["permissions.agent.managed_settings"]["reason"] == "not-looked-at"


@pytest.mark.unhappy
def test_read_codex_never_assigns_answers_to_an_unrelated_agent():
    assert read_codex(_agent("other-fixture")) == {}


def _session(root, originator, policy, name="session.jsonl"):
    return _file(
        root,
        name,
        "\n".join(
            json.dumps(row)
            for row in (
                {"type": "session_meta", "payload": {"originator": originator, "invented": "invented-value"}},
                {
                    "type": "turn_context",
                    "payload": {
                        "approval_policy": "never",
                        "sandbox_policy": {"type": policy},
                        "payload": {"invented-fixture-command": "invented-fixture-value"},
                    },
                },
            )
        )
        + "\n",
    )


@pytest.mark.happy
def test_read_codex_uses_only_attributed_terminal_sessions(tmp_path):
    first = _session(tmp_path, "codex-tui", "read-only")
    second = _session(tmp_path, "codex-tui", "danger-full-access", "second.jsonl")
    foreign = _session(tmp_path, "invented-originator", "read-only", "third.jsonl")
    cli = read_codex(_agent(), sessions=(first, second, foreign))
    desktop = read_codex(_agent("chatgpt-desktop"), sessions=(first, second, foreign))
    assert cli["run.ever_used"] == {"value": "yes", "strength": "exact", "basis": ["transcript"]}
    assert cli["permissions.agent.sandbox"]["value"] == "some-sessions"
    assert cli["permissions.agent.sandbox"]["basis"] == ["transcript"]
    assert desktop["run.ever_used"]["reason"] == "shared-with-another-agent"
    assert desktop["permissions.agent.shared_settings_with"]["value"] == ["codex-cli"]
    assert "invented" not in repr((cli, desktop))


@pytest.mark.unhappy
def test_read_codex_handles_a_bad_session_without_losing_good_siblings(tmp_path):
    good = _session(tmp_path, "codex-tui", "workspace-write")
    bad = _file(tmp_path, "malformed.jsonl", '{"type":"turn_context", "payload":[')
    answers = read_codex(_agent(), sessions=(bad, good, Path("relative")))
    assert answers["run.ever_used"]["value"] == "yes"
    assert answers["permissions.agent.sandbox"]["value"] == "workspace-write"
    assert answers["permissions.agent.sandbox"]["missing"] == ["unreadable"]

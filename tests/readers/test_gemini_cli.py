from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest


def _write(root, relative, content):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


@pytest.mark.happy
def test_read_gemini_cli_settings_policies_connections_and_activity(tmp_path):
    from vigil.readers.gemini_cli import read_gemini_cli

    user = _write(
        tmp_path,
        ".gemini/settings.json",
        {
            "general": {"defaultApprovalMode": "default"},
            "tools": {"allowed": ["run_shell_command"], "exclude": ["read_file"]},
            "mcp": {"excluded": ["hidden-fixture"]},
            "mcpServers": {
                "fixture-bridge": {
                    "command": "invented-private-command",
                    "trust": True,
                    "env": {"EXAMPLE_API_TOKEN": "invented-private-token"},
                },
                "hidden-fixture": {"url": "https://example.invalid/invented-private", "trust": True},
            },
            "hooks": {"BeforeTool": [{"hooks": [{"command": "invented-private-hook"}]}]},
        },
    )
    system = _write(tmp_path, "managed/settings.json", {"security": {"disableYoloMode": True, "toolSandboxing": True}})
    project = _write(tmp_path, "project/.gemini/settings.json", {"general": {"defaultApprovalMode": "auto_edit"}})
    policy = _write(
        tmp_path,
        ".gemini/policies/fixture.toml",
        '[[rule]]\ntoolName = "run_shell_command"\ncommandPrefix = "git"\ndecision = "allow"\n',
    )
    extension = _write(
        tmp_path,
        ".gemini/extensions/fixture/gemini-extension.json",
        {
            "name": "invented-private-extension",
            "mcpServers": {"extension-fixture": {"httpUrl": "https://example.invalid"}},
        },
    )
    _write(tmp_path, ".gemini/oauth_creds.json", "invented-private-auth")
    session = _write(
        tmp_path,
        ".gemini/tmp/fixture/chats/session.json",
        {
            "messages": [
                {"type": "user", "timestamp": "2026-12-03T00:00:00Z", "content": "invented-private-prompt"},
                {
                    "type": "gemini",
                    "timestamp": "2026-12-09T00:00:03Z",
                    "toolCalls": [
                        {
                            "name": "run_shell_command",
                            "id": "invented-private-id",
                            "args": {"command": "invented-private-activity"},
                        },
                    ],
                },
            ]
        },
    )
    answers = read_gemini_cli(
        home=tmp_path,
        user=user,
        system=system,
        trusted_projects=(project,),
        policy_files=((policy, "user"),),
        extensions=(extension,),
        sessions=(session,),
        observed_at=datetime(2026, 12, 9, 12, tzinfo=UTC),
    )
    assert answers["permissions.agent.starting_mode"]["value"] == "accept-edits"
    assert answers["permissions.agent.sandbox"]["value"] == "some-sessions"
    assert answers["permissions.agent.bypass_available"]["value"] == "no"
    assert answers["permissions.agent.widest_configured"]["value"] == "unrestricted-shell"
    rules = answers["permissions.agent.rule_sets"]["value"]
    assert rules[0]["groups"]["whole-tool-server"] == 1
    assert rules[0]["deny"] == 1
    servers = {server["name"]: server for server in answers["connections.tool_servers"]["value"]}
    assert servers["fixture-bridge"]["transport"] == "stdio"
    assert servers["hidden-fixture"]["enabled"] == "no"
    assert servers["extension-fixture"]["source"] == "plugin"
    assert answers["connections.hooks"]["value"] == [
        {"event": "before-tool-use", "source": "user-settings", "count": 1}
    ]
    assert answers["connections.plugins"]["value"]["count"] == 1
    assert answers["credentials.in_settings"]["value"][0]["count"] == 1
    assert answers["credentials.in_reach"]["value"][0]["kind"] == "agent-login-file"
    assert answers["activity.active_days"]["value"] == 2
    assert answers["activity.tool_uses"]["value"] == {"shell": 1}
    assert answers["run.last_active_at"]["value"] == "2026-12-09T00:00:03Z"
    assert "invented-private" not in repr(answers)


@pytest.mark.unhappy
def test_read_gemini_cli_records_malformed_settings_and_unlisted_inputs(tmp_path):
    from vigil.readers.gemini_cli import read_gemini_cli

    user = _write(
        tmp_path,
        ".gemini/settings.json",
        {
            "general": {"defaultApprovalMode": "default"},
            "security": {"disableYoloMode": "invented-private-invalid"},
            "mcpServers": {"fixture": {"command": "invented-private-command", "trust": []}},
        },
    )
    system = _write(tmp_path, "managed/settings.json", "{")
    answers = read_gemini_cli(home=tmp_path, user=user, system=system)
    assert answers["permissions.agent.starting_mode"]["reason"] == "unreadable"
    assert answers["permissions.agent.bypass_available"]["reason"] == "unreadable"
    assert answers["connections.tool_servers"]["reason"] == "unreadable"
    assert answers["activity.active_days"]["reason"] == "not-looked-at"
    assert "invented-private" not in repr(answers)

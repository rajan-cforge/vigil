from __future__ import annotations

import json

import pytest


def _settings(tmp_path, name, data):
    state = tmp_path / ".openclaw"
    state.mkdir(exist_ok=True)
    (state / name).write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.happy
def test_read_openclaw_reports_safe_rule_shapes_sandbox_channels_and_gateway(tmp_path):
    from vigil.readers.openclaw import read_openclaw

    _settings(
        tmp_path,
        "openclaw.json",
        {
            "agents": {"defaults": {"sandbox": {"mode": "non-main"}}},
            "gateway": {"port": 18791, "bind": "lan", "auth": {"mode": "token", "token": "invented-private-gateway"}},
            "channels": {
                "telegram": {
                    "enabled": True,
                    "dmPolicy": "allowlist",
                    "groupPolicy": "disabled",
                    "allowFrom": ["invented-private-sender"],
                    "botToken": "invented-private-telegram",
                }
            },
        },
    )
    _settings(
        tmp_path,
        "exec-approvals.json",
        {
            "agents": {
                "invented-private-agent": {
                    "allowlist": [
                        {"pattern": "/fixture/bin/git"},
                        {"pattern": "/private/fixture-invented-app"},
                    ]
                }
            },
            "socket": {"path": "/fixture/invented-private-socket", "token": "invented-private-approval"},
        },
    )
    answers = read_openclaw(home=tmp_path, gateway_running=True)
    assert answers["permissions.agent.sandbox"]["value"] == "some-sessions"
    assert answers["permissions.agent.rule_sets"]["value"][0]["allow"] == 2
    assert answers["permissions.agent.rule_sets"]["value"][0]["rule_shapes"] == [
        {"list": "allow", "tool": "shell", "program": "[other]", "wide": "no", "count": 1},
        {"list": "allow", "tool": "shell", "program": "git", "wide": "no", "count": 1},
    ]
    assert answers["permissions.agent.widest_configured"]["value"] == "runs-other-commands"
    assert answers["connections.remote_control"]["value"] == [
        {
            "channel": "telegram",
            "enabled": "yes",
            "dm_policy": "allowlist",
            "allowed_senders": 1,
            "credential_present": "yes",
        }
    ]
    assert answers["credentials.in_settings"]["value"] == [
        {"kind": "token-shaped-in-settings", "count": 3, "scope": "user"},
    ]
    assert answers["exposure.listening"]["value"] == [{"port": 18791, "bound": "every-interface", "owner": "agent"}]
    assert answers["exposure.listening"]["strength"] == "likely"
    assert "invented-private" not in repr(answers) and "fixture-invented-app" not in repr(answers)
    assert "exposure.listening" not in read_openclaw(home=tmp_path)


@pytest.mark.unhappy
def test_read_openclaw_keeps_malformed_config_and_rules_unknown(tmp_path):
    from vigil.readers.openclaw import read_openclaw

    _settings(
        tmp_path,
        "openclaw.json",
        {
            "agents": {"defaults": {"sandbox": {"mode": True}}},
            "channels": {"telegram": {"enabled": "invented-private-invalid"}},
            "gateway": {"port": False, "bind": "loopback", "auth": {"token": []}},
        },
    )
    _settings(tmp_path, "exec-approvals.json", {"agents": {"fixture": {"allowlist": [{"pattern": True}]}}})
    answers = read_openclaw(home=tmp_path, gateway_running=True)
    for field in (
        "permissions.agent.sandbox",
        "permissions.agent.rule_sets",
        "permissions.agent.widest_configured",
        "connections.remote_control",
        "credentials.in_settings",
        "exposure.listening",
    ):
        assert answers[field]["reason"] == "unreadable"
    assert "invented-private" not in repr(answers)

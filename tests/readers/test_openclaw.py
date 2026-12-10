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
            "group_policy": "disabled",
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


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "text",
    [
        "null",
        "[]",
        '{ "agents":',
        '{"field": 1, "field": 2}',
        '{"deep":' + "[" * 66 + "0" + "]" * 66 + "}",
        " " * (1024 * 1024 + 1),
    ],
)
def test_read_openclaw_rejects_bad_json_without_hiding_other_file(tmp_path, text):
    from vigil.readers.openclaw import read_openclaw

    _settings(tmp_path, "exec-approvals.json", {"agents": {}})
    (tmp_path / ".openclaw" / "openclaw.json").write_text(text, encoding="utf-8")
    answers = read_openclaw(home=tmp_path, gateway_running=True)
    for field in (
        "permissions.agent.sandbox",
        "connections.remote_control",
        "credentials.in_settings",
        "exposure.listening",
    ):
        assert answers[field]["reason"] == "unreadable"
    assert answers["permissions.agent.rule_sets"]["value"] == []


@pytest.mark.unhappy
def test_read_openclaw_records_uninspected_credentials_and_absent_files(tmp_path):
    from vigil.readers.openclaw import read_openclaw

    answers = read_openclaw(home=tmp_path, gateway_running=True)
    assert all(answer["reason"] == "not-looked-at" for answer in answers.values())
    _settings(
        tmp_path,
        "openclaw.json",
        {
            "channels": {
                "telegram": {"enabled": False, "botToken": {"source": "env", "provider": "fixture", "id": "fixture"}}
            },
            "gateway": {"auth": {"token": "", "password": "invented-private-password"}},
        },
    )
    _settings(tmp_path, "exec-approvals.json", {"socket": {"token": False}})
    answers = read_openclaw(home=tmp_path, gateway_running=True)
    assert answers["permissions.agent.sandbox"]["reason"] == "cannot-be-known-from-disk"
    assert answers["exposure.listening"]["reason"] == "not-looked-at"
    assert answers["connections.remote_control"]["value"] == [{"channel": "telegram", "enabled": "no"}]
    assert answers["credentials.in_settings"]["value"] == [
        {"kind": "password-like-in-settings", "count": 1, "scope": "user"}
    ]
    assert answers["credentials.in_settings"]["missing"] == ["not-looked-at", "unreadable"]
    assert "invented-private" not in repr(answers)


@pytest.mark.happy
@pytest.mark.parametrize(
    ("address", "bound"),
    [
        ("::", "every-interface"),
        ("127.0.0.1", "this-machine-only"),
        ("192.0.2.1", "network-address"),
    ],
)
def test_read_openclaw_reports_custom_address_scope_without_address(tmp_path, address, bound):
    from vigil.readers.openclaw import read_openclaw

    _settings(tmp_path, "openclaw.json", {"gateway": {"port": 18789, "bind": "custom", "customBindHost": address}})
    answer = read_openclaw(home=tmp_path, gateway_running=True)["exposure.listening"]
    assert answer["value"] == [{"port": 18789, "bound": bound, "owner": "agent"}]
    assert address not in repr(answer)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "field",
    [
        {"gateway": {"port": 18789, "bind": "custom", "customBindHost": []}},
        {"gateway": {"port": 18789, "bind": "custom", "customBindHost": "invented-private-address"}},
        {"gateway": {"port": 18789, "bind": "loopback", "auth": {"mode": "invented-private-mode"}}},
    ],
)
def test_read_openclaw_invalid_gateway_scope_is_unreadable(tmp_path, field):
    from vigil.readers.openclaw import read_openclaw

    _settings(tmp_path, "openclaw.json", field)
    assert read_openclaw(home=tmp_path, gateway_running=True)["exposure.listening"]["reason"] == "unreadable"


@pytest.mark.unhappy
@pytest.mark.parametrize("value", [None, 3, True])
def test_read_openclaw_rejects_non_array_approval_lists(tmp_path, value):
    from vigil.readers.openclaw import read_openclaw

    _settings(tmp_path, "exec-approvals.json", {"agents": {"fixture": {"allowlist": value}}})
    answers = read_openclaw(home=tmp_path)
    for field in ("rule_sets", "widest_configured"):
        assert answers[f"permissions.agent.{field}"]["reason"] == "unreadable"


@pytest.mark.unhappy
def test_read_openclaw_rejects_bad_telegram_senders_and_preserves_other_answers(tmp_path):
    from vigil.readers.openclaw import read_openclaw

    _settings(
        tmp_path,
        "openclaw.json",
        {
            "agents": {"defaults": {"sandbox": {"mode": "all"}}},
            "channels": {"telegram": {"enabled": True, "allowFrom": [True]}},
        },
    )
    answers = read_openclaw(home=tmp_path)
    assert answers["permissions.agent.sandbox"]["value"] == "on"
    assert answers["connections.remote_control"]["reason"] == "unreadable"


@pytest.mark.unhappy
def test_read_openclaw_rejects_wrong_object_type_only_for_affected_answers(tmp_path):
    from vigil.readers.openclaw import read_openclaw

    _settings(
        tmp_path,
        "openclaw.json",
        {
            "agents": False,
            "channels": {"telegram": {"enabled": False}},
        },
    )
    answers = read_openclaw(home=tmp_path)
    assert answers["permissions.agent.sandbox"]["reason"] == "unreadable"
    assert answers["connections.remote_control"]["value"][0]["enabled"] == "no"


@pytest.mark.happy
def test_read_openclaw_answers_pass_record_writer_without_leaking_settings(tmp_path):
    from tests.record.test_record_write import _agent, _lines, _machine, _scan_fields
    from vigil.readers.openclaw import read_openclaw
    from vigil.record import write_record

    _settings(
        tmp_path,
        "openclaw.json",
        {
            "agents": {"defaults": {"sandbox": {"mode": "off"}}},
            "channels": {"telegram": {"enabled": True, "dmPolicy": "pairing", "botToken": "invented-private-token"}},
            "gateway": {"port": 18789, "bind": "loopback"},
        },
    )
    _settings(
        tmp_path, "exec-approvals.json", {"agents": {"fixture": {"allowlist": [{"pattern": "/fixture/bin/git"}]}}}
    )
    uid, entry, fields = _agent(1)
    fields["run.instances"] = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    fields.update(read_openclaw(home=tmp_path, gateway_running=True))
    path = write_record(_machine((uid, entry, fields)), _scan_fields(), {uid: fields}, tmp_path)
    scan, line = _lines(path)
    assert scan["item_refused"] == []
    assert line["connections"]["remote_control"]["value"][0]["channel"] == "telegram"
    assert "invented-private-token" not in repr(line)


# --- Owner's ruling (2026-12-09): gateway auth mode, configured listeners and Telegram group policy.
@pytest.mark.happy
def test_read_openclaw_reads_the_gateway_auth_configured_listener_and_group_policy(tmp_path):
    from vigil.readers.openclaw import read_openclaw

    config = {
        "gateway": {"port": 18791, "bind": "lan", "auth": {"mode": "none"}},
        "channels": {"telegram": {"enabled": True, "dmPolicy": "pairing", "groupPolicy": "open"}},
    }
    _settings(tmp_path, "openclaw.json", config)
    answers = read_openclaw(home=tmp_path)
    assert answers["exposure.gateway_auth"]["value"] == "none"
    assert answers["exposure.configured"]["value"] == [{"port": 18791, "bound": "every-interface"}]
    assert answers["connections.remote_control"]["value"][0]["group_policy"] == "open"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("gateway", "auth", "configured"),
    [
        ({}, "cannot-be-known-from-disk", "not-looked-at"),
        ({"port": 18791, "bind": "lan", "auth": {"mode": "secret-handshake"}}, "unreadable", None),
        ({"port": "x", "bind": "lan", "auth": {"mode": "token"}}, None, "unreadable"),
    ],
)
def test_read_openclaw_leaves_gateway_facts_unknown_when_absent_or_malformed(tmp_path, gateway, auth, configured):
    from vigil.readers.openclaw import read_openclaw

    _settings(tmp_path, "openclaw.json", {"gateway": gateway})
    answers = read_openclaw(home=tmp_path)
    if auth is not None:
        assert answers["exposure.gateway_auth"]["reason"] == auth
    if configured is not None:
        assert answers["exposure.configured"]["reason"] == configured

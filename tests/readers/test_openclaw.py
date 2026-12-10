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


# --- P1 (Codex's review of #117 and #120; reviewer's addendum 2026-12-10): OpenClaw's effective exec policy is the
# stricter of two layers, tools.exec.* in openclaw.json and the approvals file (defaults, then agents.<id>); an omitted
# approvals value falls back to tools.exec. The widest agent's effective value is the starting mode.
def _exec(tmp_path, tools=None, approvals=None):
    from vigil.readers.openclaw import read_openclaw

    if tools is not None:
        _settings(tmp_path, "openclaw.json", {"tools": {"exec": tools}})
    if approvals is not None:
        _settings(tmp_path, "exec-approvals.json", approvals)
    return read_openclaw(home=tmp_path)["permissions.agent.starting_mode"]


@pytest.mark.happy
@pytest.mark.parametrize(
    ("tools", "approvals", "mode"),
    [
        ({"security": "full"}, {"defaults": {"security": "full"}}, "bypass"),
        ({"security": "full"}, {"defaults": {"security": "allowlist"}}, "manual"),  # stricter wins
        ({"mode": "full"}, {"agents": {}}, "bypass"),  # omitted approvals value falls back to tools.exec
        ({"mode": "auto"}, None, "auto"),
        ({"mode": "ask"}, None, "manual"),
        ({"security": "deny"}, None, "manual"),  # deny: nothing runs; the rules (none apply) decide
        (None, {"defaults": {"security": "allowlist"}}, "manual"),
    ],
)
def test_read_openclaw_takes_the_stricter_of_the_two_exec_layers(tmp_path, tools, approvals, mode):
    answer = _exec(tmp_path, tools, approvals)
    assert answer["value"] == mode and answer["strength"] == "likely"


@pytest.mark.unhappy
def test_read_openclaw_reports_the_widest_agent_not_the_defaults(tmp_path):
    """Codex's case: tools.exec full, approvals default allowlist, one agent full: that agent can run anything."""
    approvals = {"defaults": {"security": "allowlist"}, "agents": {"main": {"security": "full", "ask": "off"}}}
    assert _exec(tmp_path, {"security": "full"}, approvals)["value"] == "bypass"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("tools", "approvals", "reason"),
    [
        (None, {"agents": {}}, "undocumented-by-vendor"),  # neither layer set: the docs give no default
        ({"security": "invented"}, None, "cannot-be-known-from-disk"),
        ({"security": 7}, None, "unreadable"),
        (None, {"defaults": [], "agents": {}}, "unreadable"),
        (None, {"agents": {"main": {"security": "invented"}}}, "cannot-be-known-from-disk"),
    ],
)
def test_read_openclaw_leaves_an_unestablished_exec_policy_unknown(tmp_path, tools, approvals, reason):
    """Never narrower than the record supports: unset, unknown or malformed in either layer is unknown."""
    assert _exec(tmp_path, tools, approvals) == {"value": None, "strength": "unknown", "reason": reason}


@pytest.mark.unhappy
def test_read_openclaw_leaves_the_exec_policy_unknown_when_a_layer_cannot_be_read(tmp_path):
    from vigil.readers.openclaw import read_openclaw

    (tmp_path / ".openclaw").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".openclaw" / "openclaw.json").write_text("{", encoding="utf-8")
    _settings(tmp_path, "exec-approvals.json", {"defaults": {"security": "allowlist"}})
    assert read_openclaw(home=tmp_path)["permissions.agent.starting_mode"]["reason"] == "unreadable"

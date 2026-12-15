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
    mode = answers.pop("permissions.agent.starting_mode")
    assert mode["reason"] == "not-set"  # no file sets the policy and no version picks a default (R17b)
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


# --- #120: OpenClaw's exec policy: two layers, the widest agent, R17b version and host defaults, denied agents.
def _exec(tmp_path, tools=None, approvals=None, version=None):
    from vigil.readers.openclaw import read_openclaw

    if tools is not None:
        _settings(tmp_path, "openclaw.json", {"tools": {"exec": tools}})
    if approvals is not None:
        _settings(tmp_path, "exec-approvals.json", approvals)
    return read_openclaw(home=tmp_path, version=version)["permissions.agent.starting_mode"]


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
        (None, {"agents": {}}, "not-set"),  # neither layer set and no version: no sourced default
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


@pytest.mark.happy
@pytest.mark.parametrize(
    ("version", "mode"),
    [
        ("2026.4.1", "manual"),  # up to 2026.4.1: allowlist, ask on-miss (R17b)
        ("2026.3.12", "manual"),
        ("2026.5.7", "bypass"),  # from 2026.5.7: full on gateway and node (R17b)
        ("2026.7.1-2", "bypass"),
    ],
)
def test_read_openclaw_uses_the_version_default_when_no_layer_sets_security(tmp_path, version, mode):
    answer = _exec(tmp_path, None, {"agents": {}}, version=version)
    assert answer == {
        "value": mode,
        "strength": "likely",
        "basis": ["package-metadata", "settings-file", "vendor-documentation"],
        "determined_by": "built-in-default-for-version",
    }


@pytest.mark.happy
def test_read_openclaw_uses_the_version_default_when_neither_file_exists(tmp_path):
    from vigil.readers.openclaw import read_openclaw

    answer = read_openclaw(home=tmp_path, version="2026.4.1")["permissions.agent.starting_mode"]
    assert answer["value"] == "manual" and answer["determined_by"] == "built-in-default-for-version"


@pytest.mark.unhappy
@pytest.mark.parametrize("version", ["2026.5.0", "2026.4.2", None, "fixture"])
def test_read_openclaw_leaves_an_unsourced_version_default_unknown(tmp_path, version):
    """Between 2026.4.2 and 2026.5.6, or no usable version: not sourced, so unknown (ranked as possibly full)."""
    assert _exec(tmp_path, None, {"agents": {}}, version=version) == {
        "value": None,
        "strength": "unknown",
        "reason": "not-set",
    }


@pytest.mark.unhappy
def test_read_openclaw_lets_a_known_full_agent_decide_over_an_unsourced_default(tmp_path):
    approvals = {"agents": {"main": {"security": "full"}}}
    assert _exec(tmp_path, None, approvals, version="2026.5.0")["value"] == "bypass"


@pytest.mark.unhappy
def test_read_openclaw_leaves_one_unset_context_unknown_without_a_sourced_default(tmp_path):
    """The defaults are unset and the version unsourced: the agents without their own setting could run anything."""
    approvals = {"agents": {"main": {"security": "allowlist"}}}
    assert _exec(tmp_path, None, approvals, version="2026.5.0")["reason"] == "not-set"


@pytest.mark.unhappy
def test_read_openclaw_marks_a_setting_over_the_version_default_as_the_settings_file(tmp_path):
    approvals = {"defaults": {"security": "full"}}
    answer = _exec(tmp_path, None, approvals, version="2026.4.1")
    assert answer["value"] == "bypass" and answer["determined_by"] == "settings-file"


def _link_layer(tmp_path, name):
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"tools": {"exec": {"security": "deny"}}}), encoding="utf-8")
    (tmp_path / ".openclaw").mkdir(exist_ok=True)
    (tmp_path / ".openclaw" / name).symlink_to(target)


@pytest.mark.unhappy
def test_read_openclaw_leaves_the_policy_unknown_when_a_layer_is_skipped(tmp_path):
    """Codex's case: a linked openclaw.json is not followed; the full approvals could be narrowed by it."""
    _link_layer(tmp_path, "openclaw.json")
    answer = _exec(tmp_path, None, {"defaults": {"security": "full"}}, version="2026.4.1")
    assert answer == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("linked", "tools", "approvals"),
    [
        ("exec-approvals.json", {"security": "deny"}, None),
        ("openclaw.json", None, {"defaults": {"security": "deny"}, "agents": {"main": {"security": "deny"}}}),
    ],
)
def test_read_openclaw_keeps_a_denial_that_no_skipped_layer_can_widen(tmp_path, linked, tools, approvals):
    """The stricter layer wins, so a read layer that denies every context decides even with the other skipped."""
    _link_layer(tmp_path, linked)
    answer = _exec(tmp_path, tools, approvals)
    assert answer["value"] == "manual" and answer["determined_by"] == "settings-file"


@pytest.mark.unhappy
def test_read_openclaw_keeps_a_denied_agents_allowlist_configured_but_not_in_force(tmp_path):
    """Codex's case: a denied agent keeps an interpreter allowlist; it is configured evidence, never in force. Its
    rules are their own rule set, marked not in force, so the record itself carries the denial."""
    from vigil.readers.openclaw import read_openclaw

    approvals = {
        "defaults": {"security": "allowlist"},
        "agents": {
            "main": {"security": "deny", "allowlist": [{"pattern": "/fixture/bin/python3"}]},
            "helper": {"allowlist": [{"pattern": "/fixture/bin/git"}]},
        },
    }
    _settings(tmp_path, "exec-approvals.json", approvals)
    answers = read_openclaw(home=tmp_path)
    assert answers["permissions.agent.widest_configured"]["value"] == "interpreter-or-shell"
    sets = answers["permissions.agent.rule_sets"]["value"]
    assert [(s.get("in_force"), [r["program"] for r in s["rule_shapes"]]) for s in sets] == [
        (None, ["git"]),
        ("no", ["python3"]),
    ]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("host", "version", "expected"),
    [
        ("sandbox", "2026.5.7", "manual"),  # R17b: a sandbox host defaults to deny, not the gateway's full
        ("sandbox", "2026.4.1", "manual"),
        ("gateway", "2026.5.7", "bypass"),
        ("auto", "2026.5.7", "bypass"),  # auto is the gateway unless a sandbox runtime is active: never narrower
        ("sandbox", "2026.5.0", None),  # not sourced
    ],
)
def test_read_openclaw_takes_the_hosts_default_when_no_layer_sets_security(tmp_path, host, version, expected):
    """Codex's review of #120 at 6594431: the version default depends on the exec host."""
    answer = _exec(tmp_path, {"host": host}, None, version=version)
    assert answer["value"] == expected
    if expected is None:
        assert answer["reason"] == "not-set"


@pytest.mark.unhappy
@pytest.mark.parametrize(("host", "reason"), [("invented", "cannot-be-known-from-disk"), (7, "unreadable")])
def test_read_openclaw_leaves_an_unknown_exec_host_unknown(tmp_path, host, reason):
    assert _exec(tmp_path, {"host": host}, None, version="2026.4.1")["reason"] == reason


def _sandboxed(tmp_path, host, mode, version):
    from vigil.readers.openclaw import read_openclaw

    exec_settings = {} if host is None else {"host": host}
    config = {"tools": {"exec": exec_settings}, "agents": {"defaults": {"sandbox": {"mode": mode}}}}
    _settings(tmp_path, "openclaw.json", config)
    return read_openclaw(home=tmp_path, version=version)["permissions.agent.starting_mode"]


@pytest.mark.unhappy
@pytest.mark.parametrize("host", ["auto", None])
def test_read_openclaw_leaves_an_automatic_host_unknown_when_every_session_is_sandboxed(tmp_path, host):
    """Sandboxing on for all: the automatic host is the sandbox whenever its runtime is active, which the disk cannot
    tell, so the default could be deny or full: unknown, never bypass by assumption."""
    answer = _sandboxed(tmp_path, host, "all", "2026.5.7")
    assert answer == {"value": None, "strength": "unknown", "reason": "cannot-be-known-from-disk"}


@pytest.mark.happy
@pytest.mark.parametrize(("mode", "expected"), [("off", "bypass"), ("non-main", "bypass")])
def test_read_openclaw_takes_the_gateway_default_when_the_main_session_is_not_sandboxed(tmp_path, mode, expected):
    assert _sandboxed(tmp_path, "auto", mode, "2026.5.7")["value"] == expected


@pytest.mark.unhappy
def test_read_openclaw_lets_a_definite_deny_decide_without_an_approvals_file(tmp_path):
    from vigil.readers.openclaw import read_openclaw

    _settings(tmp_path, "openclaw.json", {"tools": {"exec": {"security": "deny"}}})
    answers = read_openclaw(home=tmp_path)
    assert answers["permissions.agent.starting_mode"]["value"] == "manual"
    assert answers["permissions.agent.rule_sets"]["value"] == []


@pytest.mark.unhappy
def test_read_openclaw_leaves_an_automatic_host_unknown_with_an_unknown_sandbox_mode(tmp_path):
    assert _sandboxed(tmp_path, "auto", "invented", "2026.5.7")["reason"] == "cannot-be-known-from-disk"


# --- HL3: the setup wizard's risk acknowledgement, from its key name alone.
@pytest.mark.happy
@pytest.mark.parametrize("value", ["2026-12-01T00:00:00Z", 5, True, [], {"a": 1}, None])
def test_read_openclaw_takes_the_recorded_risk_acknowledgement_from_its_name_alone(tmp_path, value):
    """HL3's ruling: yes when the key is present. Its value is never examined, so no type of it matters or leaks."""
    from vigil.readers.openclaw import read_openclaw

    _settings(tmp_path, "openclaw.json", {"wizard": {"securityAcknowledgedAt": value}})
    answer = read_openclaw(home=tmp_path)["permissions.agent.bypass_previously_accepted"]
    assert answer == {"value": "yes", "strength": "likely", "basis": ["settings-file"]}


@pytest.mark.unhappy
@pytest.mark.parametrize("document", [{}, {"wizard": {}}, {"wizard": {"lastRunAt": "invented"}}])
def test_read_openclaw_never_reads_a_missing_acknowledgement_as_no(tmp_path, document):
    """The vendor documents what the key's presence means, not its absence."""
    from vigil.readers.openclaw import read_openclaw

    absent = read_openclaw(home=tmp_path)["permissions.agent.bypass_previously_accepted"]
    assert absent == {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    _settings(tmp_path, "openclaw.json", document)
    answer = read_openclaw(home=tmp_path)["permissions.agent.bypass_previously_accepted"]
    assert answer == {"value": None, "strength": "unknown", "reason": "cannot-be-known-from-disk"}


@pytest.mark.unhappy
@pytest.mark.parametrize("wizard", [5, True, "invented", ["securityAcknowledgedAt"], None])
def test_read_openclaw_reads_a_malformed_wizard_section_as_unreadable(tmp_path, wizard):
    from vigil.readers.openclaw import read_openclaw

    _settings(tmp_path, "openclaw.json", {"wizard": wizard})
    answer = read_openclaw(home=tmp_path)["permissions.agent.bypass_previously_accepted"]
    assert answer == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
def test_read_openclaw_carries_an_unread_configs_gap_to_the_acknowledgement(tmp_path):
    from vigil.readers.openclaw import read_openclaw

    (tmp_path / ".openclaw").mkdir()
    (tmp_path / ".openclaw" / "openclaw.json").write_text("{", encoding="utf-8")
    answer = read_openclaw(home=tmp_path)["permissions.agent.bypass_previously_accepted"]
    assert answer == {"value": None, "strength": "unknown", "reason": "unreadable"}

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
    assert rules[0]["deny"] == 1
    trusted = next(row for row in rules if "whole-tool-server" in row["groups"])
    assert trusted["rule_shapes"][0]["program"] == "fixture-bridge"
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


@pytest.mark.happy
@pytest.mark.parametrize(
    ("tools", "security", "general", "mode", "sandbox", "bypass"),
    [
        ({"sandbox": True}, {"disableYoloMode": False}, {"defaultApprovalMode": "plan"}, "plan", "on", "yes"),
        ({"sandbox": "podman"}, {}, {}, "manual", "on", "yes"),
        ({"sandbox": False}, {"toolSandboxing": False}, {}, "manual", "off", "yes"),
        ({}, {}, {}, "manual", None, "yes"),
    ],
)
def test_read_gemini_cli_applies_system_settings_and_documented_defaults(
    tmp_path, tools, security, general, mode, sandbox, bypass
):
    from vigil.readers.gemini_cli import read_gemini_cli

    user = _write(tmp_path, ".gemini/settings.json", {})
    system = _write(tmp_path, "system/settings.json", {"tools": tools, "security": security, "general": general})
    answers = read_gemini_cli(home=tmp_path, user=user, system=system, system_defaults=tmp_path / "missing.json")
    assert answers["permissions.agent.starting_mode"]["value"] == mode
    assert answers["permissions.agent.sandbox"]["value"] == sandbox
    assert answers["permissions.agent.bypass_available"]["value"] == bypass


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("settings", "field"),
    [
        ({"general": []}, "permissions.agent.starting_mode"),
        ({"general": {"defaultApprovalMode": 3}}, "permissions.agent.starting_mode"),
        ({"general": {"defaultApprovalMode": "yolo"}}, "permissions.agent.starting_mode"),
        ({"security": {"disableYoloMode": None}}, "permissions.agent.bypass_available"),
        ({"security": {"toolSandboxing": ""}}, "permissions.agent.sandbox"),
        ({"tools": {"sandbox": []}}, "permissions.agent.sandbox"),
        ({"tools": {"allowed": [False]}}, "permissions.agent.rule_sets"),
        ({"tools": {"exclude": ""}}, "permissions.agent.rule_sets"),
        ({"mcp": []}, "connections.tool_servers"),
        ({"mcpServers": {"fixture": {}}}, "connections.tool_servers"),
        ({"mcpServers": {"fixture": {"command": 42}}}, "connections.tool_servers"),
        ({"mcpServers": {"fixture": {"command": " "}}}, "connections.tool_servers"),
        ({"mcpServers": {"a secret-shaped-invalid name": {"command": "fixture"}}}, "connections.tool_servers"),
        ({"hooks": {"BeforeTool": [{"hooks": [{"command": []}]}]}}, "connections.hooks"),
    ],
)
def test_read_gemini_cli_keeps_wrong_type_or_unsupported_setting_unknown(tmp_path, settings, field):
    from vigil.readers.gemini_cli import read_gemini_cli

    system = _write(tmp_path, "system/settings.json", settings)
    answer = read_gemini_cli(home=tmp_path, system=system, system_defaults=tmp_path / "missing.json")[field]
    assert answer["reason"] == "unreadable"


@pytest.mark.happy
def test_read_gemini_cli_matches_allowlist_and_trust_only_on_enabled_servers(tmp_path):
    from vigil.readers.gemini_cli import read_gemini_cli

    project = _write(
        tmp_path,
        "project/.gemini/settings.json",
        {
            "mcp": {"allowed": ["fixture-bridge"]},
            "mcpServers": {
                "fixture-bridge": {
                    "httpUrl": "https://example.invalid",
                    "trust": True,
                    "headers": {"Authorization": "invented-private-token", "X-Api-Key": "${FIXTURE_VAR}"},
                },
                "fixture-excluded": {
                    "url": "https://example.invalid",
                    "trust": True,
                    "env": {"DISPLAY": "invented-private-display"},
                },
            },
        },
    )
    answers = read_gemini_cli(home=tmp_path, trusted_projects=(project,))
    assert answers["permissions.agent.rule_sets"]["value"] == [
        {
            "scope": "project",
            "project": "~/project",
            "allow": 1,
            "ask": 0,
            "deny": 0,
            "groups": {"whole-tool-server": 1},
            "default_mode": "not-set",
            "rule_shapes": [
                {"list": "allow", "tool": "tool-server", "program": "fixture-bridge", "wide": "no", "count": 1},
            ],
        },
    ]
    servers = answers["connections.tool_servers"]["value"]
    assert [server["enabled"] for server in servers] == ["yes", "no"]
    assert answers["credentials.in_settings"]["value"] == [
        {"kind": "token-shaped-in-settings", "count": 1, "scope": "project", "project": "~/project"},
    ]
    assert "FIXTURE_VAR" not in repr(answers) and "invented-private" not in repr(answers)


@pytest.mark.unhappy
def test_read_gemini_cli_does_not_read_a_project_without_a_safe_record_path(tmp_path):
    from pathlib import Path

    from vigil.readers.gemini_cli import read_gemini_cli

    answer = read_gemini_cli(home=tmp_path, trusted_projects=(Path("relative/.gemini/settings.json"),))
    assert answer["permissions.agent.rule_sets"]["reason"] == "not-looked-at"


@pytest.mark.happy
def test_read_gemini_cli_counts_policy_mcp_and_tool_shapes_without_text(tmp_path):
    from vigil.readers.gemini_cli import read_gemini_cli

    policy = _write(
        tmp_path,
        "policy.toml",
        """
[[rule]]
mcpName = "invented-private-server"
decision = "allow"
[[rule]]
mcpName = "invented-private-server"
toolName = "invented-private-tool"
decision = "allow"
[[rule]]
toolName = ["replace", "invented-private-tool"]
decision = "allow"
[[rule]]
toolName = "run_shell_command"
commandRegex = "invented-private-regex"
decision = "allow"
[[rule]]
toolName = "read_file"
decision = "ask_user"
""",
    )
    answers = read_gemini_cli(home=tmp_path, policy_files=((policy, "managed"),))
    sets = answers["permissions.agent.rule_sets"]["value"]
    assert sets[0]["groups"] == {"whole-tool-server": 1, "narrow": 1, "bare-tool-name": 1, "ungrouped": 2}
    assert sets[0]["ask"] == 1
    assert "invented-private" not in repr(answers)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "text", ['[[rule]]\nmcpName = []\ndecision = "allow"', "[[rule]]\ndecision = false", "rule = ["]
)
def test_read_gemini_cli_records_policy_file_errors(tmp_path, text):
    from vigil.readers.gemini_cli import read_gemini_cli

    path = _write(tmp_path, "policy.toml", text)
    broken = tmp_path / "broken.toml"
    broken.mkdir()
    answer = read_gemini_cli(
        home=tmp_path, policy_files=((path, "user"), (broken, "user"), (tmp_path / "missing.toml", "managed"))
    )["permissions.agent.rule_sets"]
    assert answer["reason"] == "unreadable"


@pytest.mark.unhappy
@pytest.mark.parametrize("hook_file", ["{", '{"hooks":{"BeforeTool":true}}'])
def test_read_gemini_cli_keeps_extension_servers_when_hook_files_fail(tmp_path, hook_file):
    from vigil.readers.gemini_cli import read_gemini_cli

    manifest = _write(
        tmp_path,
        "plugin/gemini-extension.json",
        {
            "mcpServers": {"fixture-extension": {"command": "fixture", "trust": True}},
        },
    )
    _write(tmp_path, "plugin/hooks/hooks.json", hook_file)
    answers = read_gemini_cli(home=tmp_path, extensions=(manifest, tmp_path / "missing.json"))
    assert answers["connections.plugins"]["value"] == {"count": 1}
    assert answers["connections.plugins"]["missing"] == ["not-looked-at", "unreadable"]
    assert answers["permissions.agent.rule_sets"]["strength"] == "unknown"


@pytest.mark.unhappy
def test_read_gemini_cli_login_file_links_remain_uninspected(tmp_path):
    from vigil.readers.gemini_cli import read_gemini_cli

    target = _write(tmp_path, "private", "invented-private-token")
    target_dir = tmp_path / ".gemini"
    target_dir.mkdir()
    (target_dir / "oauth_creds.json").symlink_to(target)
    (target_dir / "mcp-oauth-tokens.json").mkdir()
    assert read_gemini_cli(home=tmp_path)["credentials.in_reach"]["reason"] == "unreadable"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "data",
    [
        {"messages": [{"type": "user", "timestamp": False}]},
        {"messages": [{"type": "user", "timestamp": "2026-12-09T00:00:00"}]},
        {"messages": [{"type": "user", "timestamp": "2026-12-10T00:00:00Z"}]},
        {
            "messages": [
                {"type": "gemini", "timestamp": "2026-12-09T00:00:00Z", "toolCalls": [{"id": {}, "name": False}]}
            ]
        },
        {
            "messages": [
                {"type": "gemini", "timestamp": "2026-12-09T00:00:00Z", "toolCalls": [{"id": "fixture", "name": 1}]}
            ]
        },
        "{",
    ],
)
def test_read_gemini_cli_reports_malformed_activity_without_repeating_session_text(tmp_path, data):
    from vigil.readers.gemini_cli import read_gemini_cli

    path = _write(tmp_path, "fixture.json", data)
    answers = read_gemini_cli(home=tmp_path, sessions=(path,), observed_at=datetime(2026, 12, 9, 12, tzinfo=UTC))
    assert answers["activity.tool_uses"]["reason"] == "unreadable"


@pytest.mark.happy
def test_read_gemini_cli_reads_bounded_jsonl_and_counts_unique_windowed_calls(tmp_path, monkeypatch):
    from vigil.readers import gemini_cli

    monkeypatch.setattr(gemini_cli, "_LIMIT", 1)
    message = {
        "type": "gemini",
        "timestamp": "2026-12-09T12:00:00Z",
        "toolCalls": [
            {"id": "dup", "name": "mcp_invented_private_server"},
            {"id": "dup", "name": "mcp_invented_private_server"},
            {"id": "next", "name": "write_file"},
        ],
    }
    lines = [
        json.dumps({"sessionId": "invented-private-session"}),
        json.dumps({"type": "user", "timestamp": "2026-11-01T12:00:00Z"}),
        "",
        "{",
        json.dumps(message),
    ]
    session = _write(tmp_path, "fixture.jsonl", "\n".join(lines))
    answers = gemini_cli.read_gemini_cli(
        home=tmp_path, sessions=(session,), observed_at=datetime(2026, 12, 9, 12, tzinfo=UTC)
    )
    assert answers["activity.active_days"]["value"] == 1
    assert answers["activity.tool_uses"]["value"] == {"tool-server-call": 1}
    assert answers["activity.tool_uses"]["missing"] == ["not-looked-at", "unreadable"]
    assert "invented-private" not in repr(answers) and "invented_private" not in repr(answers)


@pytest.mark.unhappy
def test_read_gemini_cli_does_not_treat_a_jsonl_directory_as_a_session(tmp_path):
    from vigil.readers.gemini_cli import read_gemini_cli

    path = tmp_path / "directory.jsonl"
    path.mkdir()
    result = read_gemini_cli(home=tmp_path, sessions=(path,), observed_at=datetime(2026, 12, 9, tzinfo=UTC))
    assert result["run.last_active_at"]["reason"] == "unreadable"


@pytest.mark.happy
@pytest.mark.parametrize("omit", [(), ("server-names",)])
def test_read_gemini_cli_record_preserves_trust_shape_and_obeys_server_name_disclosure(tmp_path, omit):
    from tests.record.test_record_write import _agent, _lines, _machine, _scan_fields
    from vigil.readers.gemini_cli import read_gemini_cli
    from vigil.record import write_record

    _write(
        tmp_path,
        ".gemini/settings.json",
        {
            "mcpServers": {"fixture-bridge": {"command": "invented-private-argv", "trust": True}},
        },
    )
    answers = read_gemini_cli(home=tmp_path)
    uid, entry, fields = _agent(1)
    fields["run.instances"] = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    fields.update(answers)
    path = write_record(_machine((uid, entry, fields)), _scan_fields(), {uid: fields}, tmp_path, omit=omit)
    scan, item = _lines(path)
    assert scan["item_refused"] == []
    name = "[omitted]" if omit else "fixture-bridge"
    assert item["connections"]["tool_servers"]["value"][0]["name"] == name
    assert item["permissions"]["agent"]["rule_sets"]["value"][0]["rule_shapes"][0]["program"] == name
    assert "invented-private" not in repr(item)


# --- PLAN item 4: managed_settings from the documented system layers (G1, G2, G11). System settings override every
# other file; the admin policy folder holds the administrator's policies. System defaults sit below the user's own
# file (G1), so they are not managed. An environment variable can move the system paths (G2) and is never read.
_MANAGED = "permissions.agent.managed_settings"
_MARKER_KEY = "zqInventedManagedKey"


def _managed(tmp_path, *, system=None, defaults=None, admin=(), admin_gaps=frozenset()):
    from vigil.readers.gemini_cli import read_gemini_cli

    system_path = _write(tmp_path, "GeminiCli/settings.json", system) if system is not None else tmp_path / "none.json"
    defaults_path = _write(tmp_path, "GeminiCli/system-defaults.json", defaults) if defaults is not None else None
    policies = [(_write(tmp_path, f"GeminiCli/policies/{name}", ""), "managed") for name in admin]
    return read_gemini_cli(
        home=tmp_path,
        system=system_path,
        system_defaults=defaults_path or tmp_path / "none-defaults.json",
        policy_files=policies,
        admin_policy_gaps=None if admin_gaps is None else set(admin_gaps),
    )[_MANAGED]


@pytest.mark.happy
@pytest.mark.parametrize(
    ("system", "admin"),
    [({"security": {_MARKER_KEY: True}}, ()), (None, ("team.toml",)), ({"general": {}}, ("team.toml",))],
)
def test_read_gemini_cli_says_managed_when_system_settings_or_an_admin_policy_exist(tmp_path, system, admin):
    """A system settings file with a key, or a file in the admin policy folder: managed, exact, from settings files.
    The answer names no key and no value."""
    answer = _managed(tmp_path, system=system, admin=admin)
    assert answer == {"value": "yes", "strength": "exact", "basis": ["settings-file"]}
    assert _MARKER_KEY not in json.dumps(answer)


@pytest.mark.unhappy
@pytest.mark.parametrize("system", [None, {}])
def test_read_gemini_cli_says_not_managed_with_the_moved_paths_unread(tmp_path, system):
    """No system settings key and no admin policy: no, exact, but partial, since an environment variable can move
    both system paths (G2) and none is read."""
    answer = _managed(tmp_path, system=system)
    assert answer == {
        "value": "no",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }


@pytest.mark.unhappy
def test_read_gemini_cli_does_not_count_system_defaults_as_managed(tmp_path):
    """System defaults rank below the user's file (G1): the user overrides them, so they manage nothing."""
    assert _managed(tmp_path, defaults={"security": {"disableYoloMode": True}})["value"] == "no"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("system", "admin_gaps", "reason"),
    [
        ("{not json", frozenset(), "unreadable"),
        ([], frozenset(), "unreadable"),
        (None, {"unreadable"}, "unreadable"),
        (None, {"not-looked-at"}, "not-looked-at"),
        (None, None, "not-looked-at"),
        ("{not json", {"not-looked-at"}, "unreadable"),
    ],
)
def test_read_gemini_cli_never_says_not_managed_over_a_layer_it_could_not_read(tmp_path, system, admin_gaps, reason):
    """An unreadable system file, an admin folder that could not be listed, or one not looked at: unknown with the
    reason, never no."""
    answer = _managed(tmp_path, system=system, admin_gaps=admin_gaps)
    assert answer == {"value": None, "strength": "unknown", "reason": reason}


@pytest.mark.unhappy
def test_read_gemini_cli_keeps_managed_yes_partial_beside_a_layer_it_could_not_read(tmp_path):
    """An admin policy exists, so it is managed; the system file that could not be read is the gap."""
    answer = _managed(tmp_path, system="{not json", admin=("team.toml",), admin_gaps={"not-looked-at"})
    assert answer == {
        "value": "yes",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at", "unreadable"],
    }


@pytest.mark.unhappy
def test_read_gemini_cli_leaves_managed_not_looked_at_without_a_system_path(tmp_path):
    """A caller that names no system settings path has not looked at the managed layer."""
    from vigil.readers.gemini_cli import read_gemini_cli

    answers = read_gemini_cli(home=tmp_path, admin_policy_gaps=set())
    assert answers[_MANAGED] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.happy
def test_read_gemini_cli_writes_every_hook_event_in_the_records_vocabulary(tmp_path):
    """Found by the bad-input harness on its seed home: a Notification hook was written as an event the record
    vocabulary does not hold, and the validator refused the whole Gemini CLI line."""
    from vigil.readers.gemini_cli import _HOOKS, read_gemini_cli
    from vigil.record.vocab import in_vocabulary

    hook = [{"hooks": [{"command": "invented-hook-command"}]}]
    _write(tmp_path, ".gemini/settings.json", {"hooks": {"Notification": hook}})
    answers = read_gemini_cli(home=tmp_path)
    assert answers["connections.hooks"]["value"] == [{"event": "notify", "source": "user-settings", "count": 1}]
    assert all(in_vocabulary("hook event", event) for event in _HOOKS.values())

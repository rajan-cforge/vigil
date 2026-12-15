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
        API_KEY = "invented-fixture-value"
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
        {"name": "invented_fixture", "scope": "user", "source": "user-config", "transport": "stdio", "enabled": "no"},
        {
            "name": "invented_remote",
            "scope": "project",
            "source": "project-config",
            "transport": "streamable-http",
            "enabled": "yes",
        },
    ]
    assert answers["credentials.in_settings"]["value"] == [
        {"kind": "token-shaped-in-settings", "count": 2, "scope": "user"},
    ]
    for detail in ("invented-fixture", "fixture-project", "api_key"):
        assert detail not in repr(answers).lower()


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
    assert absent["permissions.agent.sandbox"]["basis"] == ["vendor-documentation"]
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


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("contents", "reason"),
    [
        ("projects = {}", "not-looked-at"),
        ("projects = false", "unreadable"),
        ("[projects.invalid]\ntrust_level = false", "unreadable"),
    ],
)
def test_read_codex_does_not_count_malformed_or_opaque_project_trust(tmp_path, contents, reason):
    user = _file(tmp_path, "user", contents)
    answer = read_codex(_agent(), **_settings(tmp_path, user=user))["permissions.agent.trusted_projects"]
    assert answer["reason"] == reason


@pytest.mark.unhappy
def test_read_codex_marks_wrong_config_shapes_without_losing_other_arrays(tmp_path):
    user = _file(
        tmp_path,
        "user",
        """
        [mcp_servers.first]
        command = "fixture"
        oauth = {client_secret = "fixture"}
        [mcp_servers.second]
        command = "fixture"
        oauth.client_secret = []
        [projects.valid]
        trust_level = "trusted"
        [projects.invalid]
        trust_level = []
    """,
    )
    managed = _file(tmp_path, "managed", "oversized = " + "1" * 524289)
    answers = read_codex(_agent(), **_settings(tmp_path, user=user, managed=managed))
    assert answers["permissions.agent.managed_settings"]["reason"] == "unreadable"
    assert answers["permissions.agent.trusted_projects"]["value"] == 1
    assert answers["permissions.agent.trusted_projects"]["missing"] == ["unreadable"]
    assert answers["credentials.in_settings"]["reason"] == "unreadable"
    assert len(answers["connections.tool_servers"]["value"]) == 2


@pytest.mark.happy
def test_read_codex_prefers_modern_profiles_and_keeps_project_numbers(tmp_path):
    system = _file(tmp_path, "system", 'default_permissions = ":read-only"')
    user = _file(tmp_path, "user", 'sandbox_mode = "danger-full-access"')
    project = _file(
        tmp_path,
        "project",
        """
        [mcp_servers.fixture]
        command = "fixture"
        env.DISPLAY = "fixture"
        http_headers.Authorization = "fixture"
    """,
    )
    settings = _settings(tmp_path, system=system, user=user, trusted_projects=(tmp_path / "absent", project))
    answers = read_codex(_agent(), **settings)
    assert answers["permissions.agent.sandbox"]["value"] == "read-only"
    credentials = answers["credentials.in_settings"]
    assert credentials["value"] == [
        {"kind": "token-shaped-in-settings", "count": 1, "scope": "project", "project": "p2"},
    ]
    assert "cannot-be-known-from-disk" in credentials["missing"]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "body",
    [
        '{"type":"session_meta","type":"session_meta","payload":{"originator":"codex-tui"}}',
        '{"type":"session_meta","payload":{"originator":"codex-tui"}}\n{"type":"session_meta"}',
    ],
)
def test_read_codex_rejects_ambiguous_session_metadata(tmp_path, body):
    path = _file(tmp_path, "session.jsonl", body)
    answers = read_codex(_agent(), sessions=(path,))
    assert answers["run.ever_used"]["reason"] == "unreadable"


@pytest.mark.unhappy
def test_read_codex_session_gaps_preserve_attributed_evidence(tmp_path, monkeypatch):
    from vigil.readers.codex import _sessions

    path = _file(
        tmp_path,
        "session.jsonl",
        '{"type":"session_meta","payload":{"originator":"codex-tui"}}\n'
        '{"type":"turn_context","payload":null}\n'
        '{"type":"turn_context","payload":{"sandbox_policy":{"type":"workspace-write"}}}\n'
        '{"type":"fixture-other","payload":{}}',
    )
    answers = read_codex(_agent(), sessions=(tmp_path / "absent", path))
    assert answers["permissions.agent.sandbox"]["value"] == "workspace-write"
    assert answers["permissions.agent.sandbox"]["missing"] == ["unreadable"]
    user = _file(tmp_path, "user", 'sandbox_mode = "workspace-write"')
    monkeypatch.setattr(_sessions, "_LIMIT", 64)
    skipped = read_codex(_agent(), **_settings(tmp_path, user=user), sessions=(path,))
    assert skipped["permissions.agent.sandbox"]["value"] == "workspace-write"
    assert skipped["permissions.agent.sandbox"]["missing"] == [
        "held-in-vendor-account",
        "not-looked-at",
        "unreadable",
    ]


@pytest.mark.happy
def test_read_codex_answers_use_record_strength_basis_and_coverage(tmp_path):
    managed = _file(
        tmp_path,
        "legacy",
        """
        [mcp_servers]
        [mcp_servers.fixture]
        command = "fixture"
        [mcp_servers.fixture.oauth]
        client_secret = "fixture"
    """,
    )
    answers = read_codex(_agent(), **_settings(tmp_path, legacy_managed=managed, trusted_projects=None))
    assert answers["permissions.agent.shared_settings_with"] == {
        "value": ["chatgpt-desktop"],
        "strength": "exact",
        "basis": ["registry"],
        "coverage": "complete",
    }
    assert answers["permissions.agent.projects"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    servers = answers["connections.tool_servers"]
    assert servers == {
        "value": [{"name": "fixture", "scope": "managed", "source": "managed", "transport": "stdio", "enabled": "yes"}],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account", "not-looked-at"],
    }
    assert answers["credentials.in_settings"] == {
        "value": [{"kind": "token-shaped-in-settings", "count": 1, "scope": "managed"}],
        "strength": "likely",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account", "not-looked-at"],
    }


@pytest.mark.unhappy
@pytest.mark.parametrize("table", ["env", "http_headers", "oauth"])
@pytest.mark.parametrize(("raw", "reason"), [("{}", "not-looked-at"), ("false", "unreadable")])
def test_read_codex_marks_opaque_and_invalid_inline_credential_tables(tmp_path, table, raw, reason):
    cfg = _file(tmp_path, "config", f'[mcp_servers.fixture]\ncommand = "fixture"\n{table} = {raw}\n')
    result = read_codex(_agent(), **_settings(tmp_path, user=cfg))
    assert result["credentials.in_settings"]["reason"] == reason
    assert result["connections.tool_servers"]["missing"] == ["held-in-vendor-account"]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "body",
    [
        "mcp_servers = {}",
        'mcp_servers.bad = false\n[mcp_servers.good]\ncommand = "fixture"',
        '[mcp_servers.bad]\ncommand = 42\n[mcp_servers.good]\ncommand = "fixture"',
    ],
)
def test_read_codex_invalid_server_does_not_poison_other_declarations(tmp_path, body):
    cfg = _file(tmp_path, "config", body)
    servers = read_codex(_agent(), **_settings(tmp_path, user=cfg))["connections.tool_servers"]
    if body.endswith("}"):
        assert servers["reason"] == "not-looked-at"
    else:
        assert servers["value"][0]["name"] == "good"
        assert servers["missing"] == ["held-in-vendor-account", "unreadable"]


@pytest.mark.unhappy
def test_read_codex_absent_unattributed_and_unsafe_sessions_cannot_prove_use(tmp_path, monkeypatch):
    import os

    unseen = read_codex(_agent())["run.ever_used"]
    assert unseen == {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    missing = read_codex(_agent(), sessions=(tmp_path / "absent",))["run.ever_used"]
    assert missing["value"] is None
    foreign = _session(tmp_path, "fixture-other", "read-only")
    only_turn = _file(
        tmp_path, "only-turn", '{"type":"turn_context","payload":{"sandbox_policy":{"type":"read-only"}}}'
    )
    for path in (foreign, only_turn):
        answer = read_codex(_agent(), sessions=(path,))["run.ever_used"]
        assert answer["reason"] == "shared-with-another-agent"

    link = tmp_path / "linked-session"
    link.symlink_to(foreign)
    actual_open = os.open

    def guarded_open(path, flags):
        assert flags == os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        return actual_open(path, flags)

    monkeypatch.setattr(os, "open", guarded_open)
    for path in (link, tmp_path, Path("relative")):
        answer = read_codex(_agent(), sessions=(path,))["run.ever_used"]
        assert answer == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.happy
def test_read_codex_transcript_keeps_only_static_matches_at_exact_byte_cap(tmp_path, monkeypatch):
    import os

    from vigil.readers.codex import _sessions

    path = _session(tmp_path, "codex-tui", "read-only")
    size = path.stat().st_size
    fdopen = os.fdopen
    json_stream = _sessions._SessionStream

    def guarded_fdopen(fd, mode, *, buffering):
        assert buffering == 0
        return fdopen(fd, mode, buffering=buffering)

    def guarded_stream(source, *, max_bytes):
        assert max_bytes == size
        return json_stream(source, max_bytes=max_bytes)

    with monkeypatch.context() as patch:
        patch.setattr(_sessions, "_LIMIT", size)
        patch.setattr(_sessions, "_SessionStream", guarded_stream)
        patch.setattr(os, "fdopen", guarded_fdopen)
        result = read_codex(_agent(), sessions=(path,))
    assert result["permissions.agent.sandbox"] == {"value": "read-only", "strength": "exact", "basis": ["transcript"]}


@pytest.mark.happy
@pytest.mark.parametrize("policy", ["on-request", "never", "on-failure"])
def test_read_codex_session_selection_keeps_only_allowlisted_policy_metadata(policy):
    from io import BytesIO

    from vigil.readers.codex import _sessions

    row = {"type": "turn_context", "payload": {"approval_policy": policy, "unknown": "invented-value"}}
    stream = _sessions.JsonStream(BytesIO(json.dumps(row).encode()), chunk_size=1)
    assert _sessions._record(stream) == {"type": "turn_context", "approval_policy": policy}


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "body",
    [
        '[[mcp_servers]]\nfixture.command = "invented"\nfixture.oauth.client_secret = "invented"',
        '[[mcp_servers.fixture]]\ncommand = "invented"\noauth.client_secret = "invented"',
    ],
)
def test_read_codex_rejects_wrong_array_type_without_counting_its_members(tmp_path, body):
    cfg = _file(tmp_path, "config", body)
    answers = read_codex(_agent(), **_settings(tmp_path, user=cfg))
    for key in ("connections.tool_servers", "credentials.in_settings"):
        assert answers[key] == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "body",
    [
        '[[projects]]\nfixture.trust_level = "trusted"',
        '[[projects.fixture]]\ntrust_level = "trusted"',
    ],
)
def test_read_codex_rejects_project_arrays_as_trust_evidence(tmp_path, body):
    cfg = _file(tmp_path, "config", body)
    answers = read_codex(_agent(), **_settings(tmp_path, user=cfg))
    assert answers["permissions.agent.trusted_projects"] == {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
    }


@pytest.mark.happy
def test_read_codex_counts_credential_key_parts_without_disclosing_names(tmp_path):
    config = _file(
        tmp_path,
        "fixture.toml",
        """
        [mcp_servers.fixture]
        command = "invented-command"
        [mcp_servers.fixture.env]
        OPENAI_API_KEY = "invented-one"
        GITHUB_TOKEN = "invented-two"
        AWS_SECRET_ACCESS_KEY = "invented-three"
        DATABASE_PASSWORD = "invented-four"
        local_PaSs = "invented-five"
        DISPLAY = "invented-six"
        KEYSTONE = "invented-seven"
        [mcp_servers.fixture.http_headers]
        AUTHORIZATION = "invented-eight"
        "X-Credential" = "invented-nine"
        Accept = "invented-ten"
    """,
    )
    answers = read_codex(_agent(), **_settings(tmp_path, user=config))
    credentials = answers["credentials.in_settings"]
    assert credentials["value"] == [{"kind": "token-shaped-in-settings", "count": 7, "scope": "user"}]
    assert "cannot-be-known-from-disk" in credentials["missing"]
    report = repr(answers).lower()
    assert "invented" not in report
    assert all(name not in report for name in ("openai_api_key", "github_token", "authorization", "x-credential"))


@pytest.mark.happy
@pytest.mark.parametrize(
    ("policy", "sandbox", "mode"),
    [
        ("on-request", "read-only", "manual"),
        ("on-request", "workspace-write", "auto"),
        ("never", "workspace-write", "dont-ask"),
        ("never", "danger-full-access", "bypass"),
    ],
)
def test_read_codex_maps_config_approval_and_sandbox_to_starting_mode(tmp_path, policy, sandbox, mode):
    cfg = _file(tmp_path, "fixture", f'approval_policy = "{policy}"\nsandbox_mode = "{sandbox}"')
    answers = read_codex(_agent(), **_settings(tmp_path, user=cfg))
    starting = answers["permissions.agent.starting_mode"]
    assert starting["value"] == mode
    assert starting["strength"] == "likely"
    assert starting["basis"] == ["settings-file"]
    assert starting["determined_by"] == "settings-file"
    assert "not-looked-at" in starting["missing"]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("policy", "reason"),
    [
        ("true", "unreadable"),
        ("[]", "unreadable"),
        ('"on-failure"', "cannot-be-known-from-disk"),
        ("{ granular = { sandbox_approval = true } }", "not-looked-at"),
    ],
)
def test_read_codex_marks_unclassified_starting_policy(tmp_path, policy, reason):
    cfg = _file(tmp_path, "fixture", f'approval_policy = {policy}\nsandbox_mode = "read-only"')
    starting = read_codex(_agent(), **_settings(tmp_path, user=cfg))["permissions.agent.starting_mode"]
    assert starting == {"value": None, "strength": "unknown", "reason": reason}


@pytest.mark.happy
@pytest.mark.parametrize(
    ("originator", "source", "agent_id", "strength"),
    [
        ("codex-tui", "vscode", "codex-cli", "exact"),
        ("codex_exec", "exec", "codex-cli", "exact"),
        ("codex_cli_rs", "cli", "codex-cli", "exact"),
        ("Codex Desktop", "vscode", "chatgpt-desktop", "likely"),
        ("codex_work_desktop", "vscode", "chatgpt-desktop", "likely"),
    ],
)
def test_read_codex_attributes_starting_mode_by_session_originator(tmp_path, originator, source, agent_id, strength):
    path = _file(
        tmp_path,
        "session",
        "\n".join(
            json.dumps(record)
            for record in (
                {"type": "session_meta", "payload": {"originator": originator, "source": source}},
                {
                    "type": "turn_context",
                    "payload": {"approval_policy": "never", "sandbox_policy": {"type": "read-only"}},
                },
            )
        ),
    )
    answer = read_codex(_agent(agent_id), sessions=(path,))["permissions.agent.starting_mode"]
    assert answer == {"value": "dont-ask", "strength": strength, "basis": ["transcript"]}
    assert originator not in repr(answer)


@pytest.mark.unhappy
@pytest.mark.parametrize("originator", ["codex_vscode", "codex_cli_rs", "invented-originator"])
def test_read_codex_does_not_infer_cli_starting_mode_from_shared_ide_evidence(tmp_path, originator):
    path = _session(tmp_path, originator, "workspace-write")
    result = read_codex(_agent(), sessions=(path,))
    assert result["permissions.agent.starting_mode"]["reason"] == "shared-with-another-agent"


@pytest.mark.unhappy
def test_read_codex_recovers_lines_and_records_incomplete_live_tail(tmp_path):
    first = {"type": "session_meta", "payload": {"originator": "codex-tui"}}
    turn = {
        "type": "turn_context",
        "payload": {"approval_policy": "on-request", "sandbox_policy": {"type": "workspace-write"}},
    }
    truncated = '{"type":"turn_context","payload":'
    path = _file(tmp_path, "session", "\n".join([json.dumps(first), truncated, json.dumps(turn), truncated]))
    answer = read_codex(_agent(), sessions=(path,))["permissions.agent.starting_mode"]
    assert answer == {
        "value": "auto",
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    clean = _file(tmp_path, "live", "\n".join([json.dumps(first), json.dumps(turn), truncated]))
    answer = read_codex(_agent(), sessions=(clean,))["permissions.agent.starting_mode"]
    assert answer == {
        "value": "auto",
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }


@pytest.mark.unhappy
def test_read_codex_mixed_turns_report_the_widest_observed_mode(tmp_path):
    path = _session(tmp_path, "codex-tui", "read-only")
    with path.open("a", encoding="utf-8") as stream:
        stream.write(
            json.dumps(
                {
                    "type": "turn_context",
                    "payload": {"approval_policy": "on-request", "sandbox_policy": {"type": "workspace-write"}},
                }
            )
            + "\n"
        )
    result = read_codex(_agent(), sessions=(path,))
    assert result["permissions.agent.starting_mode"] == {
        "value": "auto",
        "strength": "likely",
        "basis": ["transcript"],
    }


@pytest.mark.happy
def test_read_codex_classifies_camel_case_credential_names(tmp_path):
    cfg = _file(
        tmp_path,
        "config",
        """
        [mcp_servers.fixture]
        command = "invented"
        [mcp_servers.fixture.env]
        apiKey = "invented"
        APIKey = "invented"
        databasePassword = "invented"
        accessToken = "invented"
        monkey = "invented"
    """,
    )
    result = read_codex(_agent(), **_settings(tmp_path, user=cfg))
    assert result["credentials.in_settings"]["value"] == [
        {"kind": "token-shaped-in-settings", "count": 4, "scope": "user"},
    ]
    assert "apiKey" not in repr(result)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        ({"approval_policy": "on-failure"}, "cannot-be-known-from-disk"),
        ({"approval_policy": {"granular": {"sandbox_approval": True}}}, "not-looked-at"),
        ({"approval_policy": True}, "unreadable"),
    ],
)
def test_read_codex_keeps_gaps_for_unclassifiable_turns(tmp_path, payload, reason):
    meta = {"type": "session_meta", "payload": {"originator": "codex-tui", "source": {"unknown": "invented"}}}
    turn = {"type": "turn_context", "payload": {"sandbox_policy": {"type": "read-only"}, **payload}}
    session = _file(tmp_path, "session", json.dumps(meta) + "\n" + json.dumps(turn))
    starting = read_codex(_agent(), sessions=(session,))["permissions.agent.starting_mode"]
    assert starting == {"value": None, "strength": "unknown", "reason": reason}


@pytest.mark.unhappy
def test_read_codex_marks_starting_mode_unreadable_with_malformed_config_sandbox(tmp_path):
    config = _file(tmp_path, "fixture", 'approval_policy = "never"\nsandbox_mode = []')
    starting = read_codex(_agent(), **_settings(tmp_path, user=config))["permissions.agent.starting_mode"]
    assert starting == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.happy
def test_read_codex_uses_config_when_the_session_list_is_empty(tmp_path):
    config = _file(tmp_path, "fixture", 'approval_policy = "never"\nsandbox_mode = "read-only"')
    starting = read_codex(_agent(), **_settings(tmp_path, user=config), sessions=())["permissions.agent.starting_mode"]
    assert starting["value"] == "dont-ask"
    assert starting["basis"] == ["settings-file"]


@pytest.mark.unhappy
def test_read_codex_bounds_read_even_if_session_grows_after_stat(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from vigil.readers.codex import _sessions

    config = _file(tmp_path, "fixture", 'approval_policy = "never"\nsandbox_mode = "read-only"')
    session = _file(tmp_path, "session", '{"type":"session_meta","payload":' + " " * 128)
    fstat = _sessions.os.fstat

    def stale_size(fd):
        return SimpleNamespace(st_size=0, st_mode=fstat(fd).st_mode)

    monkeypatch.setattr(_sessions, "_LIMIT", 64)
    monkeypatch.setattr(_sessions.os, "fstat", stale_size)
    starting = read_codex(_agent(), **_settings(tmp_path, user=config), sessions=(session,))[
        "permissions.agent.starting_mode"
    ]
    assert starting["value"] == "dont-ask"
    assert "unreadable" in starting["missing"]


@pytest.mark.happy
@pytest.mark.parametrize("from_session", [False, True])
@pytest.mark.parametrize(
    ("policy", "sandbox", "value", "basis"),
    [
        ("on-request", "danger-full-access", "bypass", "vendor-documentation"),
        ("untrusted", "workspace-write", "manual", None),
    ],
)
def test_read_codex_applies_reviewed_full_access_and_untrusted_modes(
    tmp_path, from_session, policy, sandbox, value, basis
):
    if from_session:
        meta = {"type": "session_meta", "payload": {"originator": "codex-tui"}}
        turn = {
            "type": "turn_context",
            "payload": {"approval_policy": policy, "sandbox_policy": {"type": sandbox}},
        }
        path = _file(tmp_path, "session", json.dumps(meta) + "\n" + json.dumps(turn))
        result = read_codex(_agent(), sessions=(path,))
    else:
        path = _file(tmp_path, "fixture", f'approval_policy = "{policy}"\nsandbox_mode = "{sandbox}"')
        result = read_codex(_agent(), **_settings(tmp_path, user=path))
    answer = result["permissions.agent.starting_mode"]
    assert answer["value"] == value
    assert answer["basis"] == [basis or ("transcript" if from_session else "settings-file")]
    assert answer["strength"] == ("exact" if basis is None and from_session else "likely")


@pytest.mark.happy
def test_read_codex_writes_real_tool_server_names_unless_disclosure_is_omitted(tmp_path):
    from tests.record.test_record_write import _agent as record_agent
    from tests.record.test_record_write import _machine, _scan_fields
    from vigil.record import write_record

    config = _file(
        tmp_path,
        "config",
        'mcp_servers."fixture-Hyphen".command = "synthetic-program"\n'
        '[mcp_servers]\nfixture_under.command = "synthetic-other"\n',
    )
    answer = read_codex(_agent(), **_settings(tmp_path, user=config))["connections.tool_servers"]
    assert [server["name"] for server in answer["value"]] == ["fixture-Hyphen", "fixture_under"]
    assert "synthetic-" not in repr(answer)
    for omit in (None, ("server-names",)):
        uid, _, fields = agent = record_agent(1)
        fields["connections.tool_servers"] = answer
        output = tmp_path / ("redacted" if omit else "default")
        output.mkdir()
        options = {"omit": omit} if omit else {}
        path = write_record(_machine(agent), _scan_fields(), {uid: fields}, output, **options)
        records = [json.loads(line) for line in path.read_text().splitlines()]
        servers = records[1]["connections"]["tool_servers"]["value"]
        assert [server["name"] for server in servers] == (
            ["[omitted]", "[omitted]"] if omit else ["fixture-Hyphen", "fixture_under"]
        )


@pytest.mark.unhappy
@pytest.mark.parametrize("bad_name", ["fixture space", "fixture.secret", "ghp_fixture", "x" * 125])
def test_read_codex_excludes_invalid_or_secret_shaped_server_names(tmp_path, bad_name):
    config = _file(
        tmp_path,
        "config",
        f'[mcp_servers.{json.dumps(bad_name)}]\ncommand="fixture"\n[mcp_servers.good]\ncommand="fixture"\n',
    )
    answer = read_codex(_agent(), **_settings(tmp_path, user=config))["connections.tool_servers"]
    assert [server["name"] for server in answer["value"]] == ["good"]
    assert answer["missing"] == ["held-in-vendor-account", "unreadable"]
    assert bad_name not in repr(answer)


@pytest.mark.happy
def test_read_codex_keeps_long_descriptive_tool_server_names(tmp_path):
    name = "fixture-shared-developer-documentation-server"
    config = _file(tmp_path, "config", f'[mcp_servers.{name}]\ncommand = "fixture"\n')
    answer = read_codex(_agent(), **_settings(tmp_path, user=config))["connections.tool_servers"]
    assert [server["name"] for server in answer["value"]] == [name]


@pytest.mark.happy
@pytest.mark.parametrize("agent_id", ["codex-cli", "chatgpt-desktop"])
def test_read_codex_reports_rules_for_both_agents(tmp_path, agent_id):
    user = _file(tmp_path, "config.toml", "")
    rules = tmp_path / "rules"
    rules.mkdir()
    _file(
        rules,
        "default.rules",
        """# synthetic policy
prefix_rule(
    pattern = [["bash", "zsh"], "-c"],
    justification = "invented-private-annotation",
)
prefix_rule(pattern = ['git', 'invented-private-argument'], decision = 'prompt')
prefix_rule(pattern = ["curl"], decision = "forbidden")
""",
    )
    answers = read_codex(_agent(agent_id), **_settings(tmp_path, user=user))
    inventory = answers["permissions.agent.rule_sets"]
    assert inventory["value"] == [
        {
            "scope": "user",
            "allow": 1,
            "ask": 1,
            "deny": 1,
            "groups": {"unrestricted-shell": 1},
            "default_mode": "not-set",
        }
    ]
    assert answers["permissions.agent.widest_configured"]["value"] == "unrestricted-shell"
    assert "invented-private" not in repr(answers)
    assert inventory["coverage"] == "partial"
    assert "not-looked-at" in inventory["missing"]


@pytest.mark.happy
@pytest.mark.parametrize("agent_id", ["codex-cli", "chatgpt-desktop"])
def test_read_codex_uses_fx10_worst_case_defaults(tmp_path, agent_id):
    empty = _file(tmp_path, "empty.toml", "")
    answers = read_codex(_agent(agent_id), **_settings(tmp_path, user=empty, profile=None))
    sandbox = answers["permissions.agent.sandbox"]
    assert sandbox["value"] == "workspace-write"
    assert sandbox["strength"] == "likely"
    assert sandbox["basis"] == ["vendor-documentation"]
    starting = answers["permissions.agent.starting_mode"]
    assert starting["value"] == "auto"
    assert starting["basis"] == ["vendor-documentation"]
    assert starting["determined_by"] == "built-in-default-for-version"
    assert starting["coverage"] == "partial"
    configured = _file(tmp_path, "configured.toml", 'sandbox_mode = "read-only"')
    starting = read_codex(_agent(), **_settings(tmp_path, user=configured))["permissions.agent.starting_mode"]
    assert starting["value"] == "manual"
    assert starting["basis"] == ["vendor-documentation"]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('prefix_rule(pattern = ["bash"], decision = true)', "unreadable"),
        ("prefix_rule(pattern = [", "unreadable"),
        ('prefix_rule(pattern = [[["bash"]]])', "unreadable"),
        ('load("invented-private-module", "invented-private-function")', "not-looked-at"),
    ],
)
def test_read_codex_marks_unparsed_rule_files_without_disclosing_contents(tmp_path, text, reason):
    rules = tmp_path / "rules"
    rules.mkdir()
    _file(rules, "default.rules", text)
    answers = read_codex(_agent(), **_settings(tmp_path))
    for field in ("rule_sets", "widest_configured"):
        assert answers[f"permissions.agent.{field}"]["reason"] == reason
    assert "invented-private" not in repr(answers)


@pytest.mark.unhappy
@pytest.mark.parametrize(("profile", "reason"), [('"fixture-profile"', "not-looked-at"), ("false", "unreadable")])
def test_read_codex_does_not_apply_fx10_over_an_unscanned_or_invalid_profile(tmp_path, profile, reason):
    user = _file(tmp_path, "config.toml", f"profile = {profile}")
    answers = read_codex(_agent(), **_settings(tmp_path, user=user, profile=None))
    assert answers["permissions.agent.sandbox"]["reason"] == reason
    assert answers["permissions.agent.starting_mode"]["reason"] == reason
    assert "fixture-profile" not in repr(answers)


@pytest.mark.happy
def test_read_codex_counts_project_rules_and_checks_literal_examples(tmp_path):
    project = tmp_path / "fixture-project"
    project.mkdir()
    rules = project / "rules"
    rules.mkdir()
    _file(rules, "ignore.txt", "not a rule file")
    _file(
        rules,
        "project.rules",
        'prefix_rule(pattern=["git", ["show", "log"]], match=["git show", ["git", "log"]], '
        'not_match=["git", "git status"])',
    )
    answers = read_codex(_agent(), **_settings(tmp_path, trusted_projects=(project / "config.toml",)), home=tmp_path)
    assert answers["permissions.agent.rule_sets"]["value"] == [
        {
            "scope": "project",
            "project": "~/fixture-project",
            "allow": 1,
            "ask": 0,
            "deny": 0,
            "groups": {"narrow": 1},
            "default_mode": "not-set",
        }
    ]
    assert answers["permissions.agent.widest_configured"]["value"] == "narrow-rules-only"
    assert str(tmp_path) not in repr(answers)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('prefix_rule(pattern = [], decision = "allow")', "unreadable"),
        ("prefix_rule(pattern = [[]])", "unreadable"),
        ('prefix_rule(pattern = ["git"], decision = "fixture")', "unreadable"),
        ('prefix_rule(pattern = ["git"], different = "fixture")', "not-looked-at"),
        ('prefix_rule(pattern = ["git"], pattern = ["git"])', "unreadable"),
        ('prefix_rule(pattern = ["git"] decision = "allow")', "unreadable"),
        ('prefix_rule(pattern = ["git"])prefix_rule(pattern = ["curl"])', "unreadable"),
        ('prefix_rule(pattern = ["git"], justification = "")', "unreadable"),
        ('prefix_rule(pattern = ["git"], match = ["curl"])', "unreadable"),
        ('prefix_rule(pattern = ["git"], match = [""])', "not-looked-at"),
        ('prefix_rule(pattern = ["git"], match = [\'git "two words"\'])', "not-looked-at"),
        (r'prefix_rule(pattern = ["fixture\q"])', "unreadable"),
        (r'prefix_rule(pattern = ["fixture\xff"])', "unreadable"),
        (r'prefix_rule(pattern = ["fixture\uD800"])', "unreadable"),
        (r'prefix_rule(pattern = ["fixture\U00110000"])', "unreadable"),
        ('prefix_rule(pattern = ["git"})', "unreadable"),
        ("prefix_rule(pattern=" + "[" * 40 + "]" * 40 + ")", "unreadable"),
        ("prefix_rule(pattern = [" + '["git", "bash"],' * 8 + "])", "not-looked-at"),
        ("prefix_rule(pattern = [" + '"git",' * 33 + "])", "not-looked-at"),
    ],
)
def test_read_codex_records_bad_rule_shapes_alongside_good_files(tmp_path, text, reason):
    rules = tmp_path / "rules"
    rules.mkdir()
    _file(rules, "good.rules", 'prefix_rule(pattern=["git"])')
    _file(rules, "bad.rules", text)
    answer = read_codex(_agent(), **_settings(tmp_path))["permissions.agent.rule_sets"]
    expected = {"runs-other-commands": 1}
    if reason == "not-looked-at":
        expected["ungrouped"] = 1
    assert answer["value"][0]["allow"] == sum(expected.values())
    assert answer["value"][0]["groups"] == expected
    assert reason in answer["missing"]


@pytest.mark.unhappy
def test_read_codex_leaves_widest_unknown_if_only_a_prompt_rule_was_read(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    _file(rules, "default.rules", 'prefix_rule(pattern=["git"], decision="prompt")')
    answers = read_codex(_agent(), **_settings(tmp_path))
    assert answers["permissions.agent.rule_sets"]["value"][0]["ask"] == 1
    assert answers["permissions.agent.widest_configured"]["reason"] == "not-looked-at"


@pytest.mark.happy
def test_read_codex_rule_answers_pass_the_record_writer(tmp_path):
    from tests.record.test_record_write import _agent as example_agent
    from tests.record.test_record_write import _lines, _machine, _scan_fields
    from vigil.record import write_record

    rules = tmp_path / "rules"
    rules.mkdir()
    _file(rules, "default.rules", 'prefix_rule(pattern=["bash", "-c"], justification="invented-private-rule-value")')
    answers = read_codex(_agent(), **_settings(tmp_path))
    uid, entry, fields = example_agent(1)
    fields["run.instances"] = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    for field in ("rule_sets", "widest_configured"):
        path = f"permissions.agent.{field}"
        fields[path] = answers[path]
    path = write_record(_machine((uid, entry, fields)), _scan_fields(), {uid: fields}, tmp_path)
    scan, record = _lines(path)
    assert scan["item_refused"] == []
    assert record["permissions"]["agent"]["widest_configured"]["value"] == "unrestricted-shell"
    assert "invented-private-rule-value" not in repr(record)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "case",
    [
        "symlink-folder",
        "symlink-file",
        "non-folder",
        "non-file",
        "invalid-utf8",
        "nul",
        "oversized",
        "growth",
        "entry-cap",
        "listing-failure",
    ],
)
def test_read_codex_records_rule_io_gaps_without_reading_other_files(tmp_path, monkeypatch, case):
    from types import SimpleNamespace

    from vigil.readers.codex import _rules as module

    rules = tmp_path / "rules"
    target = tmp_path / "never-read"
    target.write_text("invented-private-location", encoding="utf-8")
    reason = "unreadable"
    if case == "symlink-folder":
        rules.symlink_to(tmp_path / "nonexistent")
    elif case == "non-folder":
        rules.write_text("", encoding="utf-8")
    else:
        rules.mkdir()
        path = rules / "fixture.rules"
        if case == "symlink-file":
            path.symlink_to(target)
        elif case == "non-file":
            path.mkdir()
        elif case == "invalid-utf8":
            path.write_bytes(b"\xff")
        elif case == "nul":
            path.write_bytes(b"\0")
        elif case in ("oversized", "growth"):
            path.write_bytes(b" " * 9)
            monkeypatch.setattr(module, "_MAX_BYTES", 8)
            if case == "growth":
                fstat = module.os.fstat
                monkeypatch.setattr(
                    module.os, "fstat", lambda fd: SimpleNamespace(st_mode=fstat(fd).st_mode, st_size=0)
                )
        elif case == "entry-cap":
            path.write_text("", encoding="utf-8")
            monkeypatch.setattr(module, "_MAX_ENTRIES", 0)
            reason = "not-looked-at"
        else:

            def fail(_fd):
                raise PermissionError("invented-private-location")

            monkeypatch.setattr(module.os, "scandir", fail)
    answer = read_codex(_agent(), **_settings(tmp_path))["permissions.agent.rule_sets"]
    assert answer == {"value": None, "strength": "unknown", "reason": reason}


@pytest.mark.happy
@pytest.mark.parametrize(
    ("agent_id", "originator", "strength"),
    [
        ("codex-cli", "codex-tui", "exact"),
        ("chatgpt-desktop", "codex_work_desktop", "likely"),
    ],
)
def test_read_codex_reports_attributed_session_activity_and_credential_use(tmp_path, agent_id, originator, strength):
    from datetime import UTC, datetime

    def line(time, kind, payload):
        return json.dumps({"timestamp": time, "type": kind, "payload": payload})

    def call(time, name, uid, arguments):
        return line(
            time,
            "response_item",
            {
                "type": "function_call",
                "name": name,
                "call_id": uid,
                "arguments": json.dumps(arguments),
            },
        )

    current = "2026-12-05T10:10:00Z"
    prior = "2026-11-29T03:44:00Z"
    uid = "invented-private-call-id"
    rows = [
        line(prior, "session_meta", {"originator": originator}),
        call("2026-11-28T23:59:59Z", "exec_command", "old", {"cmd": "ssh invented-private-peer"}),
        call(prior, "exec_command", uid, {"cmd": "aws invented-private-command"}),
        call(prior, "exec_command", uid, {"cmd": "aws invented-private-command"}),
        call(current, "exec_command", "latest", {"cmd": "aws invented-private-command"}),
        call(current, "mcp__invented_private_server__tool", "mcp", {"token": "invented-private-credential"}),
        line(
            "2026-12-05T11:45:12.123Z",
            "response_item",
            {
                "type": "message",
                "role": "assistant",
                "content": ["invented-private-transcript"],
            },
        ),
    ]
    session = _file(tmp_path, "invented-private-path.jsonl", "\n".join(rows))
    answers = read_codex(_agent(agent_id), sessions=(session,), observed_at=datetime(2026, 12, 5, 12, tzinfo=UTC))
    assert answers["activity.active_days"]["value"] == 2
    assert answers["activity.tool_uses"]["value"] == {"shell": 2, "tool-server-call": 1}
    assert answers["activity.tool_uses"]["strength"] == strength
    assert answers["run.last_active_at"]["value"] == "2026-12-05T11:45:12Z"
    assert answers["credentials.used"]["value"] == [
        {
            "kind": "aws-long-lived-key",
            "count": 2,
            "how": "default-use",
            "first_used_at": prior,
            "last_used_at": current,
        }
    ]
    assert answers["credentials.used"]["window_days"] == 7
    assert answers["credentials.used"]["strength"] == "likely"
    assert "invented-private" not in repr(answers) and "invented_private" not in repr(answers)

    from tests.record.test_record_write import _agent as example_agent
    from tests.record.test_record_write import _lines, _machine, _scan_fields
    from vigil.record import write_record

    uid, entry, fields = example_agent(1)
    for name in ("activity.active_days", "activity.tool_uses", "run.last_active_at", "credentials.used"):
        fields[name] = answers[name]
    output = write_record(_machine((uid, entry, fields)), _scan_fields(), {uid: fields}, tmp_path)
    scan, item = _lines(output)
    assert scan["item_refused"] == []
    assert item["run"]["last_active_at"]["value"] == "2026-12-05T11:45:12Z"
    assert "invented-private" not in repr(item) and "invented_private" not in repr(item)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("originator", "reason"), [("codex-tui", "unreadable"), ("unrecognised", "shared-with-another-agent")]
)
def test_read_codex_session_activity_reports_attribution_or_input_gaps(tmp_path, originator, reason):
    from datetime import UTC, datetime

    rows = [
        {"type": "session_meta", "payload": {"originator": originator}},
        {
            "timestamp": 17 if originator == "codex-tui" else "2026-12-05T10:10:00Z",
            "type": "response_item",
            "payload": {"type": "message", "role": "user"},
        },
    ]
    session = _file(tmp_path, "fixture.jsonl", "\n".join(map(json.dumps, rows)))
    answers = read_codex(_agent(), sessions=(session,), observed_at=datetime(2026, 12, 5, 12, tzinfo=UTC))
    for field in ("activity.active_days", "activity.tool_uses", "run.last_active_at", "credentials.used"):
        assert answers[field]["reason"] == reason


@pytest.mark.unhappy
def test_read_codex_session_activity_preserves_caller_listing_gaps():
    from datetime import UTC, datetime

    answers = read_codex(
        _agent(), sessions=(), observed_at=datetime(2026, 12, 5, tzinfo=UTC), session_missing=("unreadable",)
    )
    for field in ("activity.active_days", "activity.tool_uses", "run.last_active_at", "credentials.used"):
        assert answers[field] == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.happy
@pytest.mark.parametrize(
    ("agent_id", "originator", "confidence"),
    [
        ("codex-cli", "codex-tui", "exact"),
        ("chatgpt-desktop", "codex_work_desktop", "likely"),
    ],
)
def test_read_codex_session_counts_named_credential_paths_and_safe_activity_only(
    tmp_path, agent_id, originator, confidence
):
    from datetime import UTC, datetime

    timestamp = "2026-12-05T10:10:00Z"
    meta = {"type": "session_meta", "payload": {"originator": originator}}
    events = [
        {"type": "message", "role": "developer", "content": "invented-private-system-message"},
        {"type": "web_search_call", "id": "invented-private-item"},
        {"type": "web_search_call", "id": "invented-private-item"},
        {"type": "web_search_call"},
        {
            "type": "custom_tool_call",
            "call_id": "first",
            "name": "read_file",
            "arguments": json.dumps({"path": "~/.ssh/invented-private-key", "ignored": "invented-private-value"}),
        },
        {
            "type": "function_call",
            "call_id": "second",
            "name": "read_file",
            "arguments": json.dumps({"file_path": "/example/invented-private-path"}),
        },
    ]
    rows = [meta, *({"timestamp": timestamp, "type": "response_item", "payload": event} for event in events)]
    rows.append({"timestamp": timestamp, "type": "event_msg", "payload": {"type": "user_message"}})
    session = _file(tmp_path, "fixture.jsonl", "\n".join(map(json.dumps, rows)))
    answers = read_codex(_agent(agent_id), sessions=(session,), observed_at=datetime(2026, 12, 5, 12, tzinfo=UTC))
    assert answers["activity.tool_uses"]["value"] == {"web-search": 2, "file-read": 2}
    used = answers["credentials.used"]
    assert used["strength"] == confidence and used["value"][0]["kind"] == "ssh-private-key"
    assert used["value"][0]["how"] == "named-in-command"
    assert "invented-private" not in repr(answers)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "arguments",
    [
        None,
        {"cmd": "ignored"},
        "{}",
        '{"cmd":"true","command":"false"}',
        '{"cmd":"true"}{}',
        '{"cmd":null}',
        "x" * (64 * 1024 + 1),
    ],
)
def test_read_codex_session_preserves_activity_when_arguments_were_unreadable(tmp_path, arguments):
    from datetime import UTC, datetime

    rows = [
        {"type": "session_meta", "payload": {"originator": "codex-tui"}},
        {
            "timestamp": "2026-12-05T10:10:00Z",
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "name": "exec_command",
                "call_id": "fixture",
                "arguments": arguments,
            },
        },
    ]
    session = _file(tmp_path, "fixture.jsonl", "\n".join(map(json.dumps, rows)))
    answers = read_codex(_agent(), sessions=(session,), observed_at=datetime(2026, 12, 5, 12, tzinfo=UTC))
    assert answers["activity.tool_uses"]["value"] == {"shell": 1}
    assert answers["credentials.used"]["reason"] == "unreadable"


@pytest.mark.unhappy
def test_read_codex_session_keeps_activity_gaps_for_future_capped_and_conflicting_records(tmp_path, monkeypatch):
    from datetime import UTC, datetime

    from vigil.readers.codex import _activity

    monkeypatch.setattr(_activity, "_MAX_CALLS", 1)
    meta = {"type": "session_meta", "payload": {"originator": "codex-tui"}}
    rows = [meta]
    for call_id, name, hour in [
        ("first", "read_file", 10),
        ("first", "apply_patch", 11),
        ("second", "exec_command", 11),
        (None, "apply_patch", 11),
        ("future", "apply_patch", 13),
    ]:
        payload = {"type": "function_call", "name": name, "arguments": '{"path":"/tmp/fixture"}'}
        if call_id is not None:
            payload["call_id"] = call_id
        rows.append({"timestamp": f"2026-12-05T{hour}:00:00Z", "type": "response_item", "payload": payload})
    session = _file(tmp_path, "fixture.jsonl", "\n".join(map(json.dumps, rows)))
    answers = read_codex(_agent(), sessions=(session,), observed_at=datetime(2026, 12, 5, 12, tzinfo=UTC))
    assert answers["activity.tool_uses"]["value"] == {"file-read": 1}
    assert answers["activity.tool_uses"]["missing"] == ["not-looked-at", "unreadable"]
    assert answers["run.last_active_at"]["value"] == "2026-12-05T11:00:00Z"
    assert answers["credentials.used"]["reason"] == "unreadable"


@pytest.mark.happy
@pytest.mark.parametrize("agent_id", ["codex-cli", "chatgpt-desktop"])
@pytest.mark.parametrize("create_folder", [False, True])
def test_read_codex_reports_observed_absence_of_rule_files(tmp_path, agent_id, create_folder):
    from vigil.record import install_widest_in_force

    if create_folder:
        rules = tmp_path / "rules"
        rules.mkdir()
        _file(rules, "ignore.txt", "invented-private-non-rule")
    answers = read_codex(_agent(agent_id), **_settings(tmp_path))
    inventory = answers["permissions.agent.rule_sets"]
    assert inventory["value"] == []
    assert inventory["coverage"] == "partial"
    assert inventory["missing"] == ["not-looked-at"]
    assert answers["permissions.agent.widest_configured"]["value"] == "no-allow-rules"
    widest = install_widest_in_force(
        inventory, agent_id=agent_id, starting_mode=answers["permissions.agent.starting_mode"]
    )
    assert widest["value"] == "auto-mode"
    assert "invented-private" not in repr(answers)


@pytest.mark.unhappy
def test_read_codex_keeps_rule_sets_unknown_when_no_locations_were_supplied():
    answers = read_codex(_agent())
    for field in ("rule_sets", "widest_configured"):
        assert answers[f"permissions.agent.{field}"]["reason"] == "not-looked-at"


@pytest.mark.happy
def test_read_codex_synthetic_exec_custom_call_classifies_shell_and_credential_hints(tmp_path):
    from datetime import UTC, datetime

    timestamp = "2026-12-07T10:00:00Z"
    javascript = """
// await tools.exec_command({cmd: "ssh invented-private-comment"});
const message = 'tools.exec_command({cmd: "gh invented-private-string"})';
await tools.exec_command({timeout: 100, cmd: "aws invented-private-argument"});
await tools.exec_command({cmd: `kubectl invented-private-template`});
"""
    rows = [
        {"type": "session_meta", "payload": {"originator": "codex-tui"}},
        {
            "timestamp": timestamp,
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "name": "exec",
                "call_id": "fixture",
                "input": javascript,
                "arguments": '{"cmd":"ssh invented-private-wrong-field"}',
            },
        },
        {
            "timestamp": timestamp,
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "name": "wait",
                "call_id": "fixture-wait",
                "arguments": "{}",
            },
        },
    ]
    session = _file(tmp_path, "fixture.jsonl", "\n".join(map(json.dumps, rows)))
    answers = read_codex(_agent(), sessions=(session,), observed_at=datetime(2026, 12, 7, 12, tzinfo=UTC))
    assert answers["activity.tool_uses"]["value"] == {"shell": 1, "other": 1}
    used = answers["credentials.used"]
    assert {item["kind"] for item in used["value"]} == {"aws-long-lived-key", "kube-context"}
    assert used["strength"] == "likely"
    assert "invented-private" not in repr(answers)


@pytest.mark.happy
@pytest.mark.parametrize("has_cli_session", [False, True])
def test_read_codex_reports_likely_zero_for_desktop_without_attributed_sessions(tmp_path, has_cli_session):
    from datetime import UTC, datetime

    sessions = (_session(tmp_path, "codex-tui", "read-only"),) if has_cli_session else ()
    args = {"sessions": sessions, "observed_at": datetime(2026, 12, 7, 12, tzinfo=UTC)}
    answers = read_codex(_agent("chatgpt-desktop"), **args)
    for field, value in (("activity.active_days", 0), ("activity.tool_uses", {})):
        assert answers[field] == {
            "value": value,
            "strength": "likely",
            "basis": ["transcript"],
            "coverage": "partial",
            "missing": ["not-looked-at"],
        }
    assert answers["run.last_active_at"]["reason"] == "not-looked-at"
    assert answers["credentials.used"] == {
        "value": [],
        "strength": "likely",
        "basis": ["transcript"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
        "window_days": 7,
    }
    incomplete = read_codex(_agent("chatgpt-desktop"), **args, session_missing=("not-looked-at",))
    assert incomplete["activity.active_days"]["strength"] == "unknown"
    assert incomplete["credentials.used"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("source", "reason"),
    [
        (None, "unreadable"),
        ("tools.exec_command({", "not-looked-at"),
        ('tools.exec_command({cmd: "aws" + suffix})', "not-looked-at"),
        ("tools.exec_command({cmd: x})", "not-looked-at"),
        ('tools.exec_command({cmd: "aws", cmd: "gh"})', "not-looked-at"),
        ('tools.exec_command({"another-key": "foo", cmd: "aws"})', "not-looked-at"),
        (r'tools.exec_command({cmd: "\x61ws"})', "not-looked-at"),
        ('tools.exec_command({cmd: "aws", cache: true', "not-looked-at"),
        ("tools.exec_command({cmd: `aws ${variable}`})", "not-looked-at"),
    ],
)
def test_read_codex_synthetic_exec_custom_call_records_gaps_for_opaque_inputs(tmp_path, source, reason):
    from datetime import UTC, datetime

    rows = [
        {"type": "session_meta", "payload": {"originator": "codex-tui"}},
        {
            "timestamp": "2026-12-07T10:00:00Z",
            "type": "response_item",
            "payload": {"type": "custom_tool_call", "name": "exec", "call_id": "fixture", "input": source},
        },
    ]
    session = _file(tmp_path, "fixture.jsonl", "\n".join(map(json.dumps, rows)))
    answers = read_codex(_agent(), sessions=(session,), observed_at=datetime(2026, 12, 7, 12, tzinfo=UTC))
    assert answers["activity.tool_uses"]["value"] == {"shell": 1}
    assert answers["credentials.used"]["reason"] == reason


@pytest.mark.happy
def test_read_codex_accepts_rule_argv_with_spaces_slashes_colons_and_dots(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    _file(
        rules,
        "fixture.rules",
        """
# Comment preceding a literal rule.
prefix_rule(pattern=["git", "commit", "-m", "invented message with spaces"])
prefix_rule(pattern=["/fixture/tools/python3.11", "-m", "pip", "https://example.invalid/simple"])
prefix_rule(pattern=["git", "show", "main:fixture/read.me"])
""",
    )
    answer = read_codex(_agent(), **_settings(tmp_path))["permissions.agent.rule_sets"]
    assert answer["value"][0]["allow"] == 3
    assert answer["value"][0]["groups"] == {"narrow": 3}
    assert "invented message" not in repr(answer) and "example.invalid" not in repr(answer)


@pytest.mark.happy
def test_read_codex_decodes_starlark_escapes_in_shell_rule_words(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    _file(
        rules,
        "fixture.rules",
        r"""
prefix_rule(pattern=["/fixture/bin/z\x73h", "-l\143"])
prefix_rule(pattern=["/fixture/bin/zsh", "-lc", "echo \"invented-private-shell-script\""])
""",
    )
    answer = read_codex(_agent(), **_settings(tmp_path))["permissions.agent.rule_sets"]
    assert answer["value"][0]["allow"] == 2
    assert answer["value"][0]["groups"] == {"unrestricted-shell": 1, "narrow": 1}
    assert "invented-private" not in repr(answer)


@pytest.mark.unhappy
def test_read_codex_recovers_at_the_next_top_level_rule_after_unsupported_construct(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    _file(
        rules,
        "fixture.rules",
        """
prefix_rule(pattern=["git", "log"])
prefix_rule(
    pattern=["git"],
    unsupported=helper(prefix_rule(pattern=["bash"])),
)
prefix_rule(pattern=["curl"], unsupported=helper(), decision="forbidden")
# Never recover to a prefix_rule name inside a comment.
prefix_rule(pattern=["bash", "-c"])
""",
    )
    answer = read_codex(_agent(), **_settings(tmp_path))["permissions.agent.rule_sets"]
    assert answer["value"][0]["allow"] == 3
    assert answer["value"][0]["deny"] == 1
    assert answer["value"][0]["groups"] == {"narrow": 1, "ungrouped": 1, "unrestricted-shell": 1}
    assert answer["missing"] == ["not-looked-at"]


@pytest.mark.happy
def test_read_codex_recognizes_raw_triple_quoted_and_continued_rule_words(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    _file(
        rules,
        "strings.rules",
        r'''
prefix_rule(pattern=[r"/fixture/space in folder/zsh", "-lc"], justification=r"an \"invented\" \n note")
prefix_rule(pattern=["""/fixture/bin/zs\
h""", "-\u006c\U00000063"])
prefix_rule(pattern=["git"], match=[["git", "two words"]])
''',
    )
    answer = read_codex(_agent(), **_settings(tmp_path))["permissions.agent.rule_sets"]
    assert answer["value"][0]["allow"] == 3
    assert answer["value"][0]["groups"] == {"unrestricted-shell": 2, "runs-other-commands": 1}
    assert "invented" not in repr(answer)


@pytest.mark.happy
@pytest.mark.parametrize("agent_id", ["codex-cli", "chatgpt-desktop"])
@pytest.mark.parametrize(("setting", "value"), [("true", "allowed"), ("false", "blocked"), (None, "blocked")])
def test_read_codex_reports_workspace_sandbox_network_access(tmp_path, agent_id, setting, value):
    settings = tmp_path / ".codex"
    settings.mkdir()
    text = 'sandbox_mode = "workspace-write"\n[sandbox_workspace_write]\n'
    if setting is not None:
        text += f"network_access = {setting}\n"
    text += 'invented_private_field = "invented-private-value"\n'
    user = _file(settings, "config.toml", text)
    answer = read_codex(_agent(agent_id), **_settings(tmp_path, user=user))["permissions.agent.sandbox_network"]
    assert answer["value"] == value
    assert answer["strength"] == "likely"
    assert answer["basis"] == ["vendor-documentation" if setting is None else "settings-file"]
    assert answer["coverage"] == "partial"
    if setting is not None:
        assert answer["evidence"] == [{"file": "~/.codex/config.toml", "line": 3}]
    assert "invented-private" not in repr(answer)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('sandbox_workspace_write.network_access = "invented-private-value"', "unreadable"),
        ("sandbox_workspace_write.network_access = 1", "unreadable"),
        ("sandbox_workspace_write = false", "unreadable"),
        ("sandbox_workspace_write = {network_access = true}", "not-looked-at"),
        ('sandbox_mode = "read-only"\nsandbox_workspace_write.network_access = true', "cannot-be-known-from-disk"),
    ],
)
def test_read_codex_records_wrong_type_uninspected_or_inapplicable_network_settings(tmp_path, text, reason):
    user = _file(tmp_path, "config.toml", text)
    answer = read_codex(_agent(), **_settings(tmp_path, user=user))["permissions.agent.sandbox_network"]
    assert answer == {"value": None, "strength": "unknown", "reason": reason}


@pytest.mark.happy
def test_read_codex_uses_network_layer_precedence_and_marks_unreadable_overrides(tmp_path):
    user = _file(tmp_path, "user", "sandbox_workspace_write.network_access = false")
    project = _file(tmp_path, "project", "sandbox_workspace_write.network_access = true")
    branches = _settings(tmp_path, user=user, trusted_projects=(project,))
    assert read_codex(_agent(), **branches)["permissions.agent.sandbox_network"]["value"] == "allowed"
    project.write_text("sandbox_workspace_write = [", encoding="utf-8")
    assert read_codex(_agent(), **branches)["permissions.agent.sandbox_network"]["reason"] == "unreadable"


@pytest.mark.unhappy
def test_read_codex_does_not_infer_blocked_network_over_an_unreadable_lower_layer(tmp_path):
    user = _file(tmp_path, "user", 'default_permissions = ":workspace"')
    system = _file(tmp_path, "system", "sandbox_workspace_write = [")
    result = read_codex(_agent(), **_settings(tmp_path, user=user, system=system))
    assert result["permissions.agent.sandbox"]["value"] == "workspace-write"
    assert result["permissions.agent.sandbox_network"]["reason"] == "unreadable"


@pytest.mark.happy
@pytest.mark.parametrize("agent_id", ["codex-cli", "chatgpt-desktop"])
def test_read_codex_matches_discovered_projects_only_to_fingerprinted_trust_keys(tmp_path, agent_id):
    home = tmp_path
    trusted = home / "trusted-fixture"
    untrusted = home / "untrusted-fixture"
    unlisted = home / "unlisted-fixture"
    for folder in (trusted, untrusted, unlisted):
        (folder / ".codex" / "rules").mkdir(parents=True)
        _file(folder / ".codex" / "rules", "default.rules", 'prefix_rule(pattern=["git", "show"])')
    _file(
        trusted / ".codex",
        "config.toml",
        '[mcp_servers.trusted_bridge]\ncommand = "invented-private-value"\n',
    )
    _file(untrusted / ".codex", "config.toml", 'sandbox_mode = "danger-full-access"')
    _file(unlisted / ".codex", "config.toml", "bad = [")
    user = _file(
        home,
        "user.toml",
        (
            f'[projects.{json.dumps(str(trusted))}]\ntrust_level = "trusted"\n'
            f'[projects.{json.dumps(str(untrusted))}]\ntrust_level = "untrusted"\n'
        ),
    )
    answer = read_codex(
        _agent(agent_id),
        **_settings(home, user=user, trusted_projects=None),
        project_dirs=(trusted, untrusted, unlisted, trusted),
        home=home,
    )
    assert answer["permissions.agent.projects"]["value"] == {"known": 1, "read": 1}
    rules = answer["permissions.agent.rule_sets"]
    assert [row["project"] for row in rules["value"]] == ["~/trusted-fixture"]
    assert [item["name"] for item in answer["connections.tool_servers"]["value"]] == ["trusted_bridge"]
    assert answer["permissions.agent.sandbox"]["value"] == "workspace-write"
    assert "invented-private" not in repr(answer)
    assert str(home) not in repr(answer)


@pytest.mark.unhappy
@pytest.mark.parametrize("trust", ["broken = [", "projects = {}", "[projects.fixture]\ntrust_level = false"])
def test_read_codex_does_not_open_discovered_projects_when_trust_is_unreadable(tmp_path, trust):
    project = tmp_path / "fixture"
    (project / ".codex" / "rules").mkdir(parents=True)
    _file(project / ".codex" / "rules", "default.rules", 'prefix_rule(pattern=["bash", "-c"])')
    config = _file(tmp_path, "user.toml", trust)
    answer = read_codex(_agent(), **_settings(tmp_path, user=config, trusted_projects=None), project_dirs=(project,))
    assert answer["permissions.agent.projects"]["strength"] == "unknown"
    assert answer["permissions.agent.rule_sets"]["value"] == []


@pytest.mark.unhappy
@pytest.mark.parametrize("case", ["linked", "error", "unlisted", "unsafe"])
def test_read_codex_records_skipped_trusted_candidates(tmp_path, monkeypatch, case):
    from pathlib import Path

    project = tmp_path / "project"
    project.mkdir()
    user = _file(tmp_path, "user.toml", f'[projects.{json.dumps(str(project))}]\ntrust_level = "trusted"')
    candidates = (project,)
    if case == "linked":
        other = tmp_path / "other"
        other.mkdir()
        _file(other, "config.toml", 'sandbox_mode = "danger-full-access"')
        (project / ".codex").symlink_to(other, target_is_directory=True)
    elif case == "error":
        resolve = Path.resolve

        def inaccessible(path, *args, **kwargs):
            if path == project / ".codex":
                raise PermissionError
            return resolve(path, *args, **kwargs)

        monkeypatch.setattr(Path, "resolve", inaccessible)
    elif case == "unlisted":
        candidates = ()
    else:
        candidates = (Path("relative-project"),)
    answers = read_codex(
        _agent(), **_settings(tmp_path, user=user, trusted_projects=None), home=tmp_path, project_dirs=candidates
    )
    project_answer = answers["permissions.agent.projects"]
    assert project_answer["reason"] == ("unreadable" if case == "error" else "not-looked-at")
    assert answers["permissions.agent.sandbox"]["value"] == "workspace-write"


@pytest.mark.unhappy
def test_read_codex_leaves_unrenderable_legacy_project_rule_paths_out(tmp_path):
    path = tmp_path / "-Users-fixture-project" / ".codex" / "config.toml"
    answers = read_codex(_agent(), **_settings(tmp_path, trusted_projects=(path,)), home=tmp_path)
    assert answers["permissions.agent.rule_sets"]["value"] == []
    assert answers["permissions.agent.rule_sets"]["missing"] == ["not-looked-at"]


@pytest.mark.happy
def test_read_codex_project_rule_names_follow_record_disclosure(tmp_path):
    from tests.record.test_record_write import _agent as example_agent
    from tests.record.test_record_write import _lines, _machine, _scan_fields
    from vigil.record import write_record

    project = tmp_path / "example-project"
    (project / ".codex" / "rules").mkdir(parents=True)
    _file(project / ".codex" / "rules", "default.rules", 'prefix_rule(pattern=["git", "show"])')
    user = _file(tmp_path, "user.toml", f'[projects.{json.dumps(str(project))}]\ntrust_level = "trusted"')
    answers = read_codex(_agent(), **_settings(tmp_path, user=user), project_dirs=(project,), home=tmp_path)
    uid, entry, fields = example_agent(1)
    fields["run.instances"] = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    for key in ("rule_sets", "widest_configured"):
        field = f"permissions.agent.{key}"
        fields[field] = answers[field]
    out = write_record(_machine((uid, entry, fields)), _scan_fields(), {uid: fields}, tmp_path, omit=("project-paths",))
    scan, item = _lines(out)
    assert scan["item_refused"] == []
    assert item["permissions"]["agent"]["rule_sets"]["value"][0]["project"] == "[omitted]"
    assert "example-project" not in repr(item)


@pytest.mark.unhappy
def test_read_codex_session_passes_a_line_that_fails_at_its_first_byte(tmp_path, monkeypatch):
    """Found by the bad-input harness: a session line that is a bare number failed before any byte was read and was
    never skipped, so the session reader looped on it for ever and the scan did not return."""
    from vigil.readers.codex import _sessions

    session = tmp_path / "rollout-fixture.jsonl"
    session.write_bytes(b"1\n2\n\x00\x01\n-3\n")
    calls = []
    real = _sessions._record

    def counted(stream, row):
        calls.append(stream.line)
        if len(calls) > 50:
            raise RuntimeError("the session reader is not moving past a bad line")
        return real(stream, row)

    monkeypatch.setattr(_sessions, "_record", counted)
    evidence = _sessions._read(session, "codex-cli")
    assert calls == [1, 2, 3, 4] and evidence.gaps == {"unreadable"} and not evidence.used

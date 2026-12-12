"""Claude Desktop reader (claims D1, D4; OBS-D1 to D11 in research-plan-remaining.md, observed on the owner's Mac,
names only). Fixtures are invented; no real file is read."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vigil.readers.claude_desktop import default_claude_desktop_dir, read_claude_desktop

UNKNOWN_HELD = {"value": None, "strength": "unknown", "reason": "held-in-vendor-account"}


def _app(tmp_path: Path, config: object | None = None) -> Path:
    app = tmp_path / "Library" / "Application Support" / "Claude"
    app.mkdir(parents=True)
    if config is not None:
        text = config if isinstance(config, str) else json.dumps(config)
        (app / "claude_desktop_config.json").write_text(text, encoding="utf-8")
    return app


def _session(app: Path, name: str, mode: object) -> Path:
    folder = app / "claude-code-sessions" / "account" / "org"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"local_{name}.json"
    path.write_text(json.dumps({"model": "invented", "permissionMode": mode, "cwd": "~/work"}), encoding="utf-8")
    return path


CONFIG = {
    "mcpServers": {
        "notes": {"command": "node", "args": ["server.js"], "env": {"NOTES_API_KEY": "invented", "NOTES_URL": "x"}},
        "files": {"command": "npx", "env": {"FILES_TOKEN": "invented"}},
    },
    "preferences": {
        "bypassPermissionsGateByAccount": {"account-a": False, "account-b": True},
        "ccRemoteControlDefaultEnabled": True,
        "remoteControlStayReachable": False,
        "coworkBrowserToolsEnabled": True,
    },
    "coworkUserFilesPath": "~/Documents",
}


@pytest.mark.happy
def test_default_claude_desktop_dir_is_the_documented_folder(tmp_path: Path) -> None:
    """Claims D1: ~/Library/Application Support/Claude."""
    assert default_claude_desktop_dir(tmp_path) == tmp_path / "Library" / "Application Support" / "Claude"


@pytest.mark.unhappy
def test_default_claude_desktop_dir_refuses_a_home_that_is_not_a_path() -> None:
    with pytest.raises(TypeError):
        default_claude_desktop_dir("~")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_claude_desktop_reads_servers_credentials_gate_relay_and_the_widest_session_mode(tmp_path: Path) -> None:
    """Servers by real name, partial (remote connectors are in the account, D4); credential-named env names counted;
    the bypass gate and remote control from preferences; the widest Code-session mode."""
    app = _app(tmp_path, CONFIG)
    sessions = [_session(app, "a", "acceptEdits"), _session(app, "b", "bypassPermissions"), _session(app, "c", "plan")]
    answers = read_claude_desktop(app, sessions=sessions)
    servers = answers["connections.tool_servers"]
    assert [s["name"] for s in servers["value"]] == ["notes", "files"]
    assert servers["value"][0] == {
        "name": "notes",
        "scope": "user",
        "source": "user-config",
        "transport": "stdio",
        "enabled": "yes",
    }
    assert servers["coverage"] == "partial" and servers["missing"] == ["held-in-vendor-account"]
    assert answers["credentials.in_settings"]["value"] == [
        {"kind": "token-shaped-in-settings", "count": 2, "scope": "user"}
    ]
    assert answers["permissions.agent.bypass_available"]["value"] == "yes"
    assert answers["connections.remote_control"] == {
        "value": [{"channel": "vendor-relay", "enabled": "yes"}],
        "strength": "likely",
        "basis": ["preferences-file"],
        "coverage": "complete",
    }
    assert "connections.remote_relay" not in answers  # the registry's vendor fact (owner, 2026-12-10)
    assert answers["connections.account_connectors"] == UNKNOWN_HELD
    assert answers["permissions.agent.starting_mode"]["value"] == "bypass"
    assert answers["permissions.agent.starting_mode"]["strength"] == "likely"
    text = json.dumps(answers)
    assert "invented" not in text and "server.js" not in text and "NOTES_URL" not in text and "~/work" not in text


@pytest.mark.happy
def test_read_claude_desktop_reports_no_relay_and_no_bypass_when_every_switch_is_off(tmp_path: Path) -> None:
    config = {
        "mcpServers": {},
        "preferences": {
            "bypassPermissionsGateByAccount": {"account-a": False},
            "ccRemoteControlDefaultEnabled": False,
            "remoteControlStayReachable": False,
        },
    }
    answers = read_claude_desktop(_app(tmp_path, config), sessions=[])
    assert answers["permissions.agent.bypass_available"]["value"] == "no"
    assert answers["connections.remote_control"]["value"] == [{"channel": "vendor-relay", "enabled": "no"}]
    assert answers["credentials.in_settings"]["value"] == []
    assert answers["connections.tool_servers"]["value"] == []


@pytest.mark.unhappy
def test_read_claude_desktop_without_a_config_or_sessions_says_what_it_could_not_tell(tmp_path: Path) -> None:
    """No config file: no servers configured here (still partial for the account), switches unknown; no session
    read: the mode cannot be known from the disk."""
    answers = read_claude_desktop(_app(tmp_path), sessions=[])
    assert answers["connections.tool_servers"]["value"] == []
    assert answers["permissions.agent.bypass_available"]["strength"] == "unknown"
    assert answers["connections.remote_control"] == {
        "value": None,
        "strength": "unknown",
        "reason": "cannot-be-known-from-disk",
    }
    assert answers["permissions.agent.starting_mode"] == {
        "value": None,
        "strength": "unknown",
        "reason": "cannot-be-known-from-disk",
    }


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "raw", ["{", "[]", '{"mcpServers": 7}', '{"preferences": {"remoteControlStayReachable": "x"}}']
)
def test_read_claude_desktop_marks_a_config_it_cannot_read_and_never_raises(tmp_path: Path, raw: str) -> None:
    answers = read_claude_desktop(_app(tmp_path, raw), sessions=None)
    for field in ("connections.tool_servers", "credentials.in_settings", "connections.remote_control"):
        assert answers[field]["strength"] == "unknown" and answers[field]["reason"] == "unreadable", field
    assert "connections.remote_relay" not in answers
    assert answers["permissions.agent.starting_mode"]["reason"] == "not-looked-at"


@pytest.mark.unhappy
def test_read_claude_desktop_leaves_out_a_server_name_it_cannot_carry(tmp_path: Path) -> None:
    """The #85 name rule: a secret-shaped name is left out with an unreadable gap and appears nowhere."""
    bad = "ghp_" + "a1B2c3D4" * 5
    app = _app(tmp_path, {"mcpServers": {bad: {"command": "node"}, "notes": {"command": "node"}}})
    servers = read_claude_desktop(app, sessions=[])["connections.tool_servers"]
    assert [s["name"] for s in servers["value"]] == ["notes"] and "unreadable" in servers["missing"]
    assert bad not in json.dumps(servers)


@pytest.mark.unhappy
def test_read_claude_desktop_keeps_session_gaps_and_an_unrecognised_mode_as_the_widest_case(tmp_path: Path) -> None:
    """An unreadable session file is a gap; a mode the reader does not know is 'other', which could be wider."""
    app = _app(tmp_path, CONFIG)
    good = _session(app, "a", "acceptEdits")
    broken = good.parent / "local_b.json"
    broken.write_text("{", encoding="utf-8")
    odd = _session(app, "c", "someNewMode")
    answers = read_claude_desktop(app, sessions=[good, broken, odd])
    mode = answers["permissions.agent.starting_mode"]
    assert mode["value"] == "other" and "unreadable" in mode["missing"]


@pytest.mark.happy
def test_read_claude_desktop_answers_pass_the_record_validator(tmp_path: Path) -> None:
    """Every answer, placed on an agent line, passes validate_line (the writer would refuse the line otherwise)."""
    from tests.record import spec
    from vigil.record import validate_line

    app = _app(tmp_path, CONFIG)
    answers = read_claude_desktop(app, sessions=[_session(app, "a", "auto")])
    line = spec.example(1)
    del line["run"]["instances"]
    for path, answer in answers.items():
        node = line
        *parents, last = path.split(".")
        for key in parents:
            node = node.setdefault(key, {})
        node[last] = answer
    assert validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
def test_read_claude_desktop_marks_a_disabled_server_and_skips_a_session_without_a_mode(tmp_path: Path) -> None:
    """A disabled server is enabled 'no'; a session file with no permissionMode adds nothing."""
    app = _app(tmp_path, {"mcpServers": {"notes": {"command": "node", "disabled": True}}})
    quiet = app / "claude-code-sessions" / "account" / "org"
    quiet.mkdir(parents=True)
    (quiet / "local_q.json").write_text(json.dumps({"model": "invented"}), encoding="utf-8")
    answers = read_claude_desktop(app, sessions=[quiet / "local_q.json", _session(app, "a", "plan")])
    assert answers["connections.tool_servers"]["value"][0]["enabled"] == "no"
    assert answers["permissions.agent.starting_mode"]["value"] == "plan"


@pytest.mark.unhappy
def test_read_claude_desktop_with_no_folder_looks_at_nothing() -> None:
    """With no application folder given, every settings answer is not looked at, never none."""
    answers = read_claude_desktop(None, sessions=None)
    for field in ("connections.tool_servers", "credentials.in_settings", "permissions.agent.bypass_available"):
        assert answers[field] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}, field


# --- Owner's ruling (2026-12-09): browser mode, network domains, the two switches and remote folder counts.
@pytest.mark.happy
def test_read_claude_desktop_reads_the_ruled_switches_counts_and_the_widest_browser_mode(tmp_path: Path) -> None:
    config = {
        "mcpServers": {},
        "preferences": {
            "coworkBrowserToolsEnabled": True,
            "coworkScheduledTasksEnabled": False,
            "ccdScheduledTasksEnabled": True,
            "remoteControlPinnedFolders": ["~/a", "~/b", "~/c"],
            "remoteChatFolderGrants": {"org-a": {"folders": ["~/x", "~/y"]}, "org-b": {"folders": ["~/z"]}},
        },
    }
    app = _app(tmp_path, config)
    folder = app / "claude-code-sessions" / "account" / "org"
    folder.mkdir(parents=True)
    for name, chrome, domains in (("a", "ask", 3), ("b", "skip_all_permission_checks", 23), ("c", "auto", 7)):
        session = {
            "permissionMode": "auto",
            "chromePermissionMode": chrome,
            "egressAllowedDomains": [f"d{i}.example" for i in range(domains)],
        }
        (folder / f"local_{name}.json").write_text(json.dumps(session), encoding="utf-8")
    answers = read_claude_desktop(app, sessions=sorted(folder.iterdir()))
    assert answers["connections.browser_tools"]["value"] == "yes"
    assert answers["connections.scheduled_tasks"]["value"] == "yes"
    assert answers["connections.remote_folders"]["value"] == {"pinned": 3, "granted": 3}
    assert answers["permissions.agent.browser_mode"]["value"] == "skip-approvals"
    assert answers["permissions.agent.network_domains"]["value"] == 23
    text = json.dumps(answers)
    assert "example" not in text and "~/a" not in text and "org-a" not in text


@pytest.mark.unhappy
def test_read_claude_desktop_leaves_the_ruled_facts_unknown_when_absent(tmp_path: Path) -> None:
    """No switch, folder list or session field: each is unknown with a reason, never 'no' or zero."""
    answers = read_claude_desktop(_app(tmp_path, {"mcpServers": {}}), sessions=[])
    for field in (
        "connections.browser_tools",
        "connections.scheduled_tasks",
        "connections.remote_folders",
        "permissions.agent.browser_mode",
        "permissions.agent.network_domains",
    ):
        assert answers[field]["strength"] == "unknown", field


@pytest.mark.unhappy
def test_read_claude_desktop_skips_preferences_and_grant_keys_it_does_not_read(tmp_path: Path) -> None:
    """Other preference keys and other keys inside a folder grant are skipped unread; the counts stand."""
    config = {
        "preferences": {
            "someOtherPreference": {"nested": ["invented"]},
            "remoteControlPinnedFolders": [],
            "remoteChatFolderGrants": {"org-a": {"label": "invented", "folders": ["~/x"]}},
        }
    }
    answers = read_claude_desktop(_app(tmp_path, config), sessions=[])
    assert answers["connections.remote_folders"]["value"] == {"pinned": 0, "granted": 1}
    assert "invented" not in json.dumps(answers)


# --- Codex's review of #125 at 20b56ea: the observed words exactly (OBS-D12, OBS-D13); malformed values unreadable.
def _one_session(tmp_path: Path, session: dict) -> dict:
    app = _app(tmp_path, {"mcpServers": {}})
    folder = app / "claude-code-sessions" / "account" / "org"
    folder.mkdir(parents=True)
    (folder / "local_a.json").write_text(json.dumps(session), encoding="utf-8")
    return read_claude_desktop(app, sessions=[folder / "local_a.json"])


@pytest.mark.happy
@pytest.mark.parametrize(
    ("raw", "mode"),
    [
        ("follow_a_plan", "manual"),  # OBS-D12: Manually approve (the plan is approved first)
        ("skip_all_permission_checks", "skip-approvals"),  # OBS-D12: Skip all approvals
        ("invented_auto_skip", "other"),  # never a substring guess: an unobserved word is other
        ("ask", "other"),
    ],
)
def test_read_claude_desktop_maps_only_the_observed_browser_modes(tmp_path: Path, raw: str, mode: str) -> None:
    answer = _one_session(tmp_path, {"chromePermissionMode": raw})["permissions.agent.browser_mode"]
    assert answer["value"] == mode and answer["strength"] == "likely"
    assert "invented" not in json.dumps(answer)


@pytest.mark.happy
@pytest.mark.parametrize(("raw", "mode"), [("default", "manual"), ("acceptEdits", "accept-edits"), ("auto", "auto")])
def test_read_claude_desktop_maps_the_observed_session_modes_as_claude_code_does(
    tmp_path: Path, raw: str, mode: str
) -> None:
    """OBS-D13: Claude Code's own mode names, through the Claude Code reader's mapping."""
    from vigil.readers.claude_code import _DEFAULT_MODE_MAP

    assert _DEFAULT_MODE_MAP[raw] == mode
    assert _one_session(tmp_path, {"permissionMode": raw})["permissions.agent.starting_mode"]["value"] == mode


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("session", "field"),
    [
        ({"chromePermissionMode": True}, "permissions.agent.browser_mode"),
        ({"permissionMode": 3}, "permissions.agent.starting_mode"),
        ({"egressAllowedDomains": [True, {}]}, "permissions.agent.network_domains"),
        ({"egressAllowedDomains": ["d.example", None]}, "permissions.agent.network_domains"),
        ({"egressAllowedDomains": "d.example"}, "permissions.agent.network_domains"),
    ],
)
def test_read_claude_desktop_reads_a_malformed_session_value_as_unreadable(
    tmp_path: Path, session: dict, field: str
) -> None:
    """Codex's case: a wrong type is never a count or a silent absence."""
    assert _one_session(tmp_path, session)[field] == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
def test_read_claude_desktop_keeps_a_malformed_value_as_a_gap_beside_good_sessions(tmp_path: Path) -> None:
    app = _app(tmp_path, {"mcpServers": {}})
    folder = app / "claude-code-sessions" / "account" / "org"
    folder.mkdir(parents=True)
    (folder / "local_a.json").write_text(json.dumps({"egressAllowedDomains": ["d.example"]}), encoding="utf-8")
    (folder / "local_b.json").write_text(json.dumps({"egressAllowedDomains": [7]}), encoding="utf-8")
    answer = read_claude_desktop(app, sessions=sorted(folder.iterdir()))["permissions.agent.network_domains"]
    assert answer["value"] == 1 and answer["missing"] == ["unreadable"]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "preferences",
    [
        {"remoteControlPinnedFolders": [1], "remoteChatFolderGrants": {}},
        {"remoteControlPinnedFolders": [], "remoteChatFolderGrants": {"org-a": {"folders": [{}]}}},
    ],
)
def test_read_claude_desktop_reads_a_non_text_folder_entry_as_unreadable(tmp_path: Path, preferences: dict) -> None:
    answers = read_claude_desktop(_app(tmp_path, {"preferences": preferences}), sessions=[])
    assert answers["connections.remote_folders"] == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
def test_read_claude_desktop_carries_the_session_listings_gaps(tmp_path: Path) -> None:
    """Sessions the caller could not list leave the session answers partial, or unknown with that reason."""
    app = _app(tmp_path, {"mcpServers": {}})
    answers = read_claude_desktop(app, sessions=[], session_gaps={"not-looked-at"})
    assert answers["permissions.agent.starting_mode"]["reason"] == "not-looked-at"
    folder = app / "claude-code-sessions"
    folder.mkdir()
    (folder / "local_a.json").write_text(json.dumps({"permissionMode": "auto"}), encoding="utf-8")
    answers = read_claude_desktop(app, sessions=[folder / "local_a.json"], session_gaps={"not-looked-at"})
    assert answers["permissions.agent.starting_mode"]["missing"] == ["not-looked-at"]


# --- PLAN item 3 (OBS-D17, OBS-D22): activity from each session's createdAt and lastActivityAt, in milliseconds.
NOW = datetime(2026, 12, 10, 19, 0, 0, tzinfo=UTC)
_DAY_MS = 86_400_000
_NOW_MS = 1796929200000
"""NOW in milliseconds since the epoch."""
_HELD = ["held-in-vendor-account"]
_SHARED = {"value": None, "strength": "unknown", "reason": "shared-with-another-agent"}


def _timed(tmp_path: Path, sessions: list[dict], gaps: set[str] | frozenset[str] = frozenset()) -> dict:
    app = _app(tmp_path, {"mcpServers": {}})
    folder = app / "local-agent-mode-sessions" / "account"
    folder.mkdir(parents=True)
    paths = []
    for index, session in enumerate(sessions):
        path = folder / f"local_{index}.json"
        path.write_text(session if isinstance(session, str) else json.dumps(session), encoding="utf-8")
        paths.append(path)
    return read_claude_desktop(app, sessions=paths, session_gaps=gaps, observed_at=NOW)


@pytest.mark.happy
def test_read_claude_desktop_dates_activity_from_each_sessions_created_and_last_activity_times(tmp_path: Path) -> None:
    """Both times of each session are active dates; the latest is the last-active time. Desktop's chats are held in
    the account, so the answers are partial; tool uses and credentials stay with Claude Code (cliSessionId)."""
    answers = _timed(
        tmp_path,
        [
            {"createdAt": _NOW_MS - 3 * _DAY_MS, "lastActivityAt": _NOW_MS - 1_000, "cliSessionId": "invented"},
            {"createdAt": _NOW_MS - 20 * _DAY_MS, "lastActivityAt": _NOW_MS - 19 * _DAY_MS},
        ],
    )
    partial = {"strength": "likely", "basis": ["transcript"], "coverage": "partial", "missing": _HELD}
    assert answers["activity.active_days"] == {"value": 2, **partial}
    assert answers["run.last_active_at"] == {"value": "2026-12-10T18:59:59Z", **partial}
    assert answers["run.ever_used"] == {"value": "yes", "strength": "likely", "basis": ["transcript"]}
    assert answers["activity.tool_uses"] == _SHARED and answers["credentials.used"] == _SHARED
    assert "invented" not in json.dumps(answers)


@pytest.mark.unhappy
def test_read_claude_desktop_with_no_session_leaves_use_to_the_account(tmp_path: Path) -> None:
    """No session file: no active day here, and whether the app was used is held in the account, never no."""
    answers = _timed(tmp_path, [])
    assert answers["activity.active_days"] == {
        "value": 0,
        "strength": "likely",
        "basis": ["transcript"],
        "coverage": "partial",
        "missing": _HELD,
    }
    for field in ("run.ever_used", "run.last_active_at"):
        assert answers[field] == {"value": None, "strength": "unknown", "reason": "held-in-vendor-account"}, field


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "session",
    [
        {"createdAt": "2026-12-10T00:00:00Z"},
        {"lastActivityAt": 1796929200},  # seconds, not milliseconds: 1970, refused
        {"lastActivityAt": 1.5},
        "{",
    ],
)
def test_read_claude_desktop_reads_a_session_time_it_cannot_date_as_an_unreadable_gap(
    tmp_path: Path, session: object
) -> None:
    good = {"createdAt": _NOW_MS - _DAY_MS, "lastActivityAt": _NOW_MS - _DAY_MS}
    answers = _timed(tmp_path, [good, session])
    assert answers["activity.active_days"]["value"] == 1
    assert answers["activity.active_days"]["missing"] == ["held-in-vendor-account", "unreadable"]
    assert answers["run.last_active_at"]["missing"] == ["held-in-vendor-account", "unreadable"]


@pytest.mark.unhappy
def test_read_claude_desktop_says_why_it_has_no_activity_when_no_session_could_be_read(tmp_path: Path) -> None:
    """Sessions that could not be listed or read leave the activity unknown with that reason, never zero."""
    unreadable = {"value": None, "strength": "unknown", "reason": "unreadable"}
    answers = _timed(tmp_path, ["{"])
    for field in ("activity.active_days", "run.last_active_at", "run.ever_used"):
        assert answers[field] == unreadable, field
    answers = _timed(tmp_path / "second", [], {"not-looked-at"})
    assert answers["activity.active_days"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.unhappy
def test_read_claude_desktop_keeps_the_unreadable_reason_when_no_local_time_dates(tmp_path: Path) -> None:
    """A readable session whose times are all bad: used, but the last-active time is unknown because a local time
    could not be read, not because it is held in the account."""
    answers = _timed(tmp_path, [{"createdAt": True, "lastActivityAt": [_NOW_MS]}])
    assert answers["run.ever_used"]["value"] == "yes"
    assert answers["run.last_active_at"] == {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert answers["activity.active_days"]["missing"] == ["held-in-vendor-account", "unreadable"]


@pytest.mark.unhappy
def test_read_claude_desktop_counts_a_session_with_no_time_as_used(tmp_path: Path) -> None:
    """A session file with neither time is still a session: used, with no date to add."""
    answers = _timed(tmp_path, [{"permissionMode": "auto"}])
    assert answers["run.ever_used"]["value"] == "yes"
    assert answers["activity.active_days"]["value"] == 0
    assert answers["run.last_active_at"] == {"value": None, "strength": "unknown", "reason": "held-in-vendor-account"}


@pytest.mark.unhappy
def test_read_claude_desktop_without_a_clock_or_a_session_list_answers_no_activity(tmp_path: Path) -> None:
    """Without the scan's clock there is no window, so no activity answer; with no session list, not looked at."""
    assert "activity.active_days" not in read_claude_desktop(_app(tmp_path), sessions=[])
    answers = read_claude_desktop(None, sessions=None, observed_at=NOW)
    assert answers["run.ever_used"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.happy
def test_read_claude_desktop_activity_answers_pass_the_record_validator(tmp_path: Path) -> None:
    from tests.record import spec
    from vigil.record import validate_line

    answers = _timed(tmp_path, [{"createdAt": _NOW_MS - _DAY_MS, "lastActivityAt": _NOW_MS - 5}])
    line = spec.example(1)
    del line["run"]["instances"]
    line["run"].pop("last_active_on", None)
    for path, answer in answers.items():
        node = line
        *parents, last = path.split(".")
        for key in parents:
            node = node.setdefault(key, {})
        node[last] = answer
    assert validate_line(json.dumps(line)) == []

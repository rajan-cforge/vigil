"""Findings in the machine report, ranked by the fixed severity table (docs/record-format.md, "Finding severity").

In force is what the record says is in force (install-wide or per session). Unread launch flags never raise a rank:
each agent gets one Not checked row for them instead (owner, 2026-12-05). An unknown input never lowers a rank: the
finding takes the worst case and says "unconfirmed" with the reason; when every input is unknown it is a Not checked
row. Fixtures are the record format's worked examples, changed in place.
"""

from __future__ import annotations

import pytest

from tests.record import spec
from vigil.record import RecordFile
from vigil.report import findings, model

KEY = {"kind": "aws-long-lived-key", "count": 1, "protection": "plain-file"}
UNKNOWN = {"value": None, "strength": "unknown", "reason": "unreadable"}


def _agent(in_force: object = "interpreter-or-shell", credentials: object = (KEY,)) -> dict:
    item = spec.example(1)
    item["run"]["instances"] = {"value": None, "strength": "unknown", "reason": "no-reader"}
    agent = item["permissions"]["agent"]
    agent["widest_in_force"] = (
        in_force
        if isinstance(in_force, dict)
        else {
            "value": in_force,
            "strength": "likely",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["not-looked-at"],
        }
    )
    agent["bypass_previously_accepted"] = {"value": "no", "strength": "exact", "basis": ["settings-file"]}
    agent["managed_settings"] = {"value": "yes", "strength": "exact", "basis": ["settings-file"]}
    agent["sandbox"] = {"value": "on", "strength": "exact", "basis": ["settings-file"]}
    item["credentials"]["in_settings"] = {"value": [], "strength": "exact", "basis": ["settings-file"]}
    item["credentials"]["in_reach"] = (
        credentials
        if isinstance(credentials, dict)
        else {"value": list(credentials), "strength": "exact", "basis": ["file-metadata"], "coverage": "complete"}
    )
    item["exposure"]["listening"] = {
        "value": [],
        "strength": "exact",
        "basis": ["socket-table"],
        "coverage": "complete",
    }
    return item


def _found(*items: dict) -> list[dict]:
    return findings.machine_findings(items)


def _ranked(found: list[dict], rank: str) -> list[dict]:
    return [finding for finding in found if finding["rank"] == rank]


@pytest.mark.happy
def test_machine_findings_ranks_a_wide_permission_with_a_long_lived_key_critical() -> None:
    """Any interpreter without asking and a cloud key in reach: Critical, confirmed; every agent also gets its
    launch-flag row, and nothing else is raised for the flags."""
    found = _found(_agent())
    critical = _ranked(found, "critical")
    assert len(critical) == 1 and critical[0]["unconfirmed"] == ""
    assert critical[0]["agent"] == spec.example(1)["ai_agent"]["name"]
    mine = [f["title"] for f in _ranked(found, "not-checked") if f["agent"] == critical[0]["agent"]]
    assert mine == ["Launch flags were not read"]
    assert critical[0]["fix"] == "Fix not yet sourced"


@pytest.mark.happy
def test_machine_findings_ranks_a_wide_permission_with_no_long_lived_key_high() -> None:
    """A complete list with only protected credentials: High. A no-reader gap (web sessions, env files) does not
    make it unconfirmed."""
    keychain = {"kind": "github-cli-login", "count": 1, "protection": "system-keychain"}
    gapped = {
        "value": [keychain],
        "strength": "exact",
        "basis": ["file-metadata"],
        "coverage": "partial",
        "missing": ["no-reader"],
    }
    found = _found(_agent("bypass-mode", gapped))
    assert not _ranked(found, "critical")
    high = _ranked(found, "high")
    assert len(high) == 1 and high[0]["unconfirmed"] == ""


@pytest.mark.unhappy
def test_machine_findings_takes_the_worst_case_when_one_input_is_unknown() -> None:
    """A wide permission with credentials unknown, or credentials known with the permission unknown: Critical,
    marked unconfirmed with the reason."""
    for item in (_agent("unrestricted-shell", UNKNOWN), _agent(UNKNOWN)):
        critical = _ranked(_found(item), "critical")
        assert len(critical) == 1 and critical[0]["unconfirmed"] == "unconfirmed: could not be read"


@pytest.mark.unhappy
def test_machine_findings_names_a_question_whose_every_input_is_unknown_as_not_checked() -> None:
    """Permission and credentials both unknown: a Not checked row with the reasons, never a rank and never safe."""
    found = _found(_agent(UNKNOWN, UNKNOWN))
    assert not _ranked(found, "critical") and not _ranked(found, "high")
    rows = [f for f in _ranked(found, "not-checked") if f["title"] == "Permissions and credentials were not checked"]
    assert len(rows) == 1 and "could not be read" in rows[0]["so_what"]


@pytest.mark.unhappy
def test_machine_findings_treats_an_ssh_key_of_unknown_protection_as_the_worst_case() -> None:
    """An SSH key whose passphrase could not be checked counts as one without: Critical, unconfirmed."""
    key = {"kind": "ssh-private-key", "count": 1, "protection": UNKNOWN}
    critical = _ranked(_found(_agent("interpreter-or-shell", (key,))), "critical")
    assert len(critical) == 1 and critical[0]["unconfirmed"].startswith("unconfirmed:")


@pytest.mark.happy
def test_machine_findings_ranks_a_port_open_to_the_network_critical() -> None:
    """A port on every interface or on a network address is Critical; one on this Mac only is not a finding."""
    item = _agent("narrow-rules-only", ())
    item["exposure"]["listening"]["value"] = [
        {"port": 41000, "bound": "every-interface", "owner": "agent"},
        {"port": 41001, "bound": "network-address", "owner": "tool-server"},
        {"port": 41002, "bound": "this-machine-only", "owner": "agent"},
    ]
    critical = _ranked(_found(item), "critical")
    assert sorted(f["title"] for f in critical) == [
        "Port 41000 is open to the network",
        "Port 41001 is open to the network",
    ]


@pytest.mark.unhappy
def test_machine_findings_names_listening_ports_it_could_not_read() -> None:
    """Unknown listening ports are a Not checked row with the reason."""
    item = _agent("narrow-rules-only", ())
    item["exposure"]["listening"] = UNKNOWN
    titles = [f["title"] for f in _ranked(_found(item), "not-checked")]
    assert "Listening ports were not checked" in titles


@pytest.mark.happy
def test_machine_findings_ranks_the_high_medium_and_low_rows_of_the_table() -> None:
    """Bypass accepted before, a token in settings, a file rule on the home folder: High. Commands that run others,
    sandbox off, no managed policy: Medium. Narrow rules only with protected credentials: Low."""
    item = _agent("file-rule-on-home-or-credential-location", ())
    item["permissions"]["agent"]["bypass_previously_accepted"]["value"] = "yes"
    item["credentials"]["in_settings"]["value"] = [{"kind": "token-shaped-in-settings", "count": 1, "scope": "user"}]
    titles = {f["title"] for f in _ranked(_found(item), "high")}
    assert len(titles) == 3
    item = _agent("runs-other-commands", ())
    item["permissions"]["agent"]["sandbox"]["value"] = "off"
    item["permissions"]["agent"]["managed_settings"]["value"] = "no"
    assert len(_ranked(_found(item), "medium")) == 3
    keychain = {"kind": "github-cli-login", "count": 1, "protection": "system-keychain"}
    assert len(_ranked(_found(_agent("narrow-rules-only", (keychain,))), "low")) == 1


@pytest.mark.happy
def test_machine_findings_show_evidence_by_file_and_line_or_say_it_is_not_in_the_record() -> None:
    """Evidence is file, line and shape; an answer with none says so, never a blank."""
    item = _agent()
    item["permissions"]["agent"]["widest_in_force"]["evidence"] = [
        {"file": "~/.claude/settings.json", "line": 4, "shape": "Bash(python3 *)"}
    ]
    critical = _ranked(_found(item), "critical")[0]
    assert critical["evidence"] == ["~/.claude/settings.json:4 (Bash(python3 *))"]
    assert _ranked(_found(_agent()), "critical")[0]["evidence"] == ["Not in this record"]


@pytest.mark.happy
def test_machine_findings_are_in_rank_order_and_say_privacy_grants_are_not_checked() -> None:
    """Critical first, Not checked last; privacy grants read 'not checked in this version' (design ruling 4)."""
    found = _found(_agent(), _agent("narrow-rules-only", ()))
    order = [findings.RANKS.index(f["rank"]) for f in found]
    assert order == sorted(order)
    assert any(f["title"] == "Privacy grants are not checked in this version" for f in found)


@pytest.mark.unhappy
@pytest.mark.parametrize("value", [7, "x", [1], {"value": [None, 3]}, None])
def test_machine_findings_never_raise_on_hostile_shapes(value: object) -> None:
    """Answers of any shape give findings or Not checked rows, every value text."""
    item = _agent()
    for path in (("credentials", "in_reach"), ("exposure", "listening"), ("credentials", "in_settings")):
        item[path[0]][path[1]] = value
    item["permissions"]["agent"]["widest_in_force"] = value
    for finding in _found(item):
        assert all(isinstance(v, str) or isinstance(v, list) for v in finding.values())


@pytest.mark.happy
def test_machine_view_carries_the_findings() -> None:
    """The view the page reads has the findings."""
    view = model.machine_view(RecordFile(scan=spec.example(7), items=(_agent(),)))
    assert view["findings"] == findings.machine_findings([_agent()])


# --- The review of dee8a89: more long-lived kinds; the worst case when in force is unknown and credentials maybe.
@pytest.mark.unhappy
@pytest.mark.parametrize("kind", ["github-cli-login", "netrc-entry", "package-registry-token"])
def test_machine_findings_count_a_login_or_registry_token_as_long_lived(kind: str) -> None:
    """A GitHub CLI login, a netrc entry or an npm or PyPI token in a plain file is long-lived: bypass with only that
    is Critical. In the system keychain it is protected (Low in the table), so it is not."""
    plain = {"kind": kind, "count": 1, "protection": "plain-file"}
    critical = _ranked(_found(_agent("bypass-mode", (plain,))), "critical")
    assert len(critical) == 1 and critical[0]["unconfirmed"] == ""
    kept = {"kind": kind, "count": 1, "protection": "system-keychain"}
    assert not _ranked(_found(_agent("bypass-mode", (kept,))), "critical")


@pytest.mark.unhappy
@pytest.mark.parametrize("kind", ["docker-login", "kube-context"])
def test_machine_findings_rank_a_docker_login_or_kube_context_critical_unconfirmed(kind: str) -> None:
    """These may hold a long-lived secret: Critical, marked unconfirmed with the reason."""
    entry = {"kind": kind, "count": 1, "protection": "plain-file"}
    critical = _ranked(_found(_agent("bypass-mode", (entry,))), "critical")
    assert len(critical) == 1 and "may hold a long-lived secret" in critical[0]["unconfirmed"]


@pytest.mark.happy
def test_machine_findings_leave_an_aws_sso_profile_out() -> None:
    """An AWS SSO profile's credentials are short-lived: with only that, bypass is High."""
    sso = {
        "kind": "aws-sso-profile",
        "count": 1,
        "protection": {"value": None, "strength": "unknown", "reason": "cannot-be-known-from-disk"},
    }
    found = _found(_agent("bypass-mode", (sso,)))
    assert not _ranked(found, "critical") and len(_ranked(found, "high")) == 1


@pytest.mark.unhappy
def test_machine_findings_take_the_worst_case_when_in_force_is_unknown_and_credentials_maybe() -> None:
    """In force unknown and a credential list with an unread part: both worst cases, Critical, unconfirmed."""
    gapped = {
        "value": [],
        "strength": "exact",
        "basis": ["file-metadata"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    critical = _ranked(_found(_agent(UNKNOWN, gapped)), "critical")
    assert len(critical) == 1 and critical[0]["unconfirmed"].startswith("unconfirmed: could not be read")


# --- Owner's ruling, 2026-12-05: auto mode.
def _auto(uid: str, credentials: object = (KEY,)) -> dict:
    item = _agent("auto-mode", credentials)
    item["ai_agent"]["uid"] = uid
    return item


@pytest.mark.happy
@pytest.mark.parametrize("uid", ["claude-code", "antigravity-cli", "example-coder"])
def test_machine_findings_rank_auto_mode_as_any_command_without_asking(uid: str) -> None:
    """Claude Code's classifier (R5) and Antigravity CLI's auto (no row on its limits): Critical with a long-lived
    credential in reach, High without."""
    critical = _ranked(_found(_auto(uid)), "critical")
    assert len(critical) == 1 and critical[0]["unconfirmed"] == ""
    keychain = {"kind": "github-cli-login", "count": 1, "protection": "system-keychain"}
    found = _found(_auto(uid, (keychain,)))
    assert not _ranked(found, "critical") and len(_ranked(found, "high")) == 1


@pytest.mark.unhappy
@pytest.mark.parametrize("uid", ["codex-cli", "chatgpt-desktop"])
def test_machine_findings_rank_codex_auto_mode_critical_unconfirmed_while_network_access_is_not_read(uid: str) -> None:
    """Codex in auto (on-request with workspace-write) is High, Critical if the sandbox allows network access; the
    record does not carry that yet, so it is Critical, unconfirmed, with the reason."""
    critical = _ranked(_found(_auto(uid, ())), "critical")
    assert len(critical) == 1
    assert critical[0]["unconfirmed"] == "unconfirmed: whether the sandbox allows network access is not read"


@pytest.mark.happy
def test_machine_view_words_auto_mode() -> None:
    """The report's words for auto-mode are the ruling's."""
    assert model.WIDEST_WORDS["auto-mode"] == "Acts without asking; a vendor classifier or sandbox decides"


# --- Codex in auto ranks on permissions.agent.sandbox_network (owner's ruling, 2026-12-05; field 2026-12-06).
@pytest.mark.happy
@pytest.mark.parametrize(("network", "rank"), [("blocked", "high"), ("allowed", "critical")])
def test_machine_findings_rank_codex_auto_mode_on_its_sandbox_network(network: str, rank: str) -> None:
    """Blocked: High. Allowed: Critical. Both confirmed."""
    item = _auto("codex-cli", ())
    item["permissions"]["agent"]["sandbox_network"] = {
        "value": network,
        "strength": "likely",
        "basis": ["settings-file"],
    }
    found = _ranked(_found(item), rank)
    assert len(found) == 1 and found[0]["unconfirmed"] == ""
    assert not _ranked(_found(item), "critical" if rank == "high" else "high")


@pytest.mark.unhappy
def test_machine_findings_rank_codex_auto_mode_critical_unconfirmed_when_its_sandbox_network_is_unknown() -> None:
    """An unknown sandbox network keeps the worst case, with the answer's own reason."""
    item = _auto("chatgpt-desktop", ())
    item["permissions"]["agent"]["sandbox_network"] = UNKNOWN
    critical = _ranked(_found(item), "critical")
    assert len(critical) == 1 and critical[0]["unconfirmed"] == "unconfirmed: could not be read"


# --- P1 (gate scan, 2026-12-07): with no session and no install-wide answer, the starting mode decides before the
# configured rules. An unknown mode never lowers a rank (Grok Build: its run mode is undocumented).
def _mode_only(starting: dict, credentials: object = (KEY,)) -> dict:
    item = _agent("no-allow-rules", credentials)
    agent = item["permissions"]["agent"]
    del agent["widest_in_force"]
    agent["widest_configured"] = {
        "value": "no-allow-rules",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    agent["starting_mode"] = starting
    return item


@pytest.mark.unhappy
def test_machine_findings_never_lower_a_rank_for_an_unknown_starting_mode() -> None:
    """Grok Build's mode is unknown (undocumented-by-vendor) and its rules allow nothing: with a long-lived key in
    reach it is Critical, unconfirmed, never Low."""
    mode = {"value": None, "strength": "unknown", "reason": "undocumented-by-vendor"}
    found = _found(_mode_only(mode))
    critical = _ranked(found, "critical")
    assert len(critical) == 1 and critical[0]["unconfirmed"] == "unconfirmed: not documented by the vendor"
    assert not _ranked(found, "low")


@pytest.mark.unhappy
@pytest.mark.parametrize(("mode", "words"), [("auto", "Acts without asking"), ("bypass", "Anything, in bypass mode")])
def test_machine_view_takes_a_whole_install_auto_or_bypass_mode_over_the_rules(mode: str, words: str) -> None:
    """A single-mode product in auto or bypass is shown so, whatever its rules allow."""
    item = _mode_only(
        {"value": mode, "strength": "likely", "basis": ["settings-file"], "determined_by": "settings-file"}
    )
    view = model.machine_view(RecordFile(scan=spec.example(7), items=(item,)))
    assert view["agents"][0]["without_asking"].startswith(words)


# --- Owner's ruling (2026-12-09): an OpenClaw gateway with no authentication on a non-local listener is Critical; a
# Telegram channel whose group policy is open is High.
def _claw(auth: str, bound: str, group: str | None = None) -> dict:
    item = _agent("narrow-rules-only", ())
    item["exposure"]["gateway_auth"] = {"value": auth, "strength": "likely", "basis": ["settings-file"]}
    item["exposure"]["configured"] = {
        "value": [{"port": 18791, "bound": bound}],
        "strength": "likely",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    entry = {"channel": "telegram", "enabled": "yes"} | ({"group_policy": group} if group else {})
    item["connections"]["remote_control"] = {
        "value": [entry],
        "strength": "likely",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    return item


@pytest.mark.happy
@pytest.mark.parametrize("bound", ["every-interface", "network-address"])
def test_machine_findings_rank_an_unauthenticated_gateway_on_the_network_critical(bound: str) -> None:
    critical = [f for f in _ranked(_found(_claw("none", bound)), "critical") if "gateway" in f["title"]]
    assert len(critical) == 1 and critical[0]["unconfirmed"] == ""


@pytest.mark.unhappy
@pytest.mark.parametrize(("auth", "bound"), [("token", "every-interface"), ("none", "this-machine-only")])
def test_machine_findings_do_not_rank_a_gateway_with_auth_or_on_this_mac_only(auth: str, bound: str) -> None:
    assert not [f for f in _found(_claw(auth, bound)) if "gateway" in f["title"]]


@pytest.mark.happy
def test_machine_findings_rank_an_open_telegram_group_policy_high() -> None:
    high = [f for f in _ranked(_found(_claw("token", "this-machine-only", "open")), "high") if "group" in f["title"]]
    assert len(high) == 1
    assert not [f for f in _found(_claw("token", "this-machine-only", "allowlist")) if "group" in f["title"]]


# --- Codex's note on #125: the configured listener, not an unrelated live socket; an open policy on a disabled channel
# is stated as conditional.
@pytest.mark.unhappy
def test_machine_findings_do_not_match_gateway_auth_to_an_unrelated_live_socket() -> None:
    item = _claw("none", "this-machine-only")
    item["exposure"]["listening"] = {
        "value": [{"port": 5432, "bound": "every-interface"}],
        "strength": "exact",
        "basis": ["socket-table"],
        "coverage": "complete",
    }
    assert not [f for f in _found(item) if "gateway" in f["title"]]


@pytest.mark.happy
def test_machine_findings_say_the_unauthenticated_gateway_is_configured_not_running() -> None:
    (finding,) = [f for f in _found(_claw("none", "every-interface")) if "gateway" in f["title"]]
    assert "configured" in finding["title"] and "runs" in finding["so_what"]


@pytest.mark.unhappy
def test_machine_findings_state_an_open_policy_on_a_disabled_channel_conditionally() -> None:
    item = _claw("token", "this-machine-only", "open")
    item["connections"]["remote_control"]["value"][0]["enabled"] = "no"
    (finding,) = [f for f in _found(item) if "group" in f["title"]]
    assert finding["so_what"].startswith("If the channel is turned on")

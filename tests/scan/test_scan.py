"""write_scan on a fixture machine: discovery, run-state and the Claude Code reader, written through write_record.

Every location is the caller's: a home, application and Homebrew folders in a temporary folder, a managed-settings
path that does not exist, project folders, and process and launchd snapshots given as data. The real snapshot
functions are made to fail if anything calls them.
"""

from __future__ import annotations

import json
import plistlib
import uuid
from pathlib import Path

import pytest

from vigil import runstate, scan
from vigil.discovery import Roots
from vigil.record import VOCABULARIES, validate_line
from vigil.registry import KNOWN_AGENTS, REGISTRY_VERSION
from vigil.runstate import ProcessInfo

HARDWARE_UUID = "0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D"
USER_ID = 502
NOW = 1_796_000_000
SELF_PID = 99
MARKER = "zq-machine-marker"


@pytest.fixture(autouse=True)
def _no_real_machine(monkeypatch: pytest.MonkeyPatch) -> None:
    """The scan takes its snapshots from the caller; calling the real ones fails the test."""

    def refused() -> None:
        raise AssertionError("write_scan read the real machine")

    monkeypatch.setattr(runstate, "snapshot_processes", refused)
    monkeypatch.setattr(runstate, "snapshot_launchd_pids", refused)
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID("3f6c1d0e-0000-4000-8000-000000000001"))


def _plant(tmp_path: Path, allow: list[str] | None = None, mode: str | None = None) -> tuple[dict, Path]:
    """Return a machine mapping with Claude Code installed under a fixture home, and the path of its program."""
    home = tmp_path / f"home-{MARKER}"
    program = home / ".local" / "share" / "claude" / "versions" / "2.1.3"
    program.parent.mkdir(parents=True)
    program.write_bytes(b"\x00")
    permissions: dict[str, object] = {"allow": allow if allow is not None else ["Bash(git status)"]}
    if mode is not None:
        permissions["defaultMode"] = mode
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({"permissions": permissions}), encoding="utf-8")
    (tmp_path / "Applications").mkdir()
    machine = {
        "hardware_uuid": HARDWARE_UUID,
        "user_id": USER_ID,
        "now": NOW,
        "self_pid": SELF_PID,
        "os_version": "27.1",
        "arch": "arm64",
        "tool_version": "0.1.0",
        "roots": Roots(home=home, applications=(tmp_path / "Applications",), brew=tmp_path / "brew"),
        "project_dirs": [],
        "claude_code_managed_settings": tmp_path / "no-managed" / "managed-settings.json",
        "processes": (
            ProcessInfo(1, 0, 0, None),
            ProcessInfo(SELF_PID, 1, USER_ID, "/usr/bin/python3"),
            ProcessInfo(500, 1, USER_ID, str(program)),
        ),
        "launchd_pids": {},
    }
    return machine, program


def _scan(tmp_path: Path, machine: dict, **options: object) -> list[dict]:
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    path = scan.write_scan(machine, out, **options)
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _item(lines: list[dict], uid: str) -> dict:
    found = [line for line in lines[1:] if line["ai_agent"]["uid"] == uid]
    assert len(found) == 1, [line["ai_agent"]["uid"] for line in lines[1:]]
    return found[0]


# --- write_scan: what it writes, and the headline answers end to end.
@pytest.mark.happy
def test_write_scan_writes_one_valid_line_for_each_agent_found(tmp_path: Path) -> None:
    """Claude Code is found, running and read; every line passes validate_line and nothing is refused."""
    machine, _program = _plant(tmp_path)
    lines = _scan(tmp_path, machine)
    assert lines[0]["record_type"] == "scan" and lines[0]["item_refused"] == []
    item = _item(lines, "claude-code")
    assert item["run"]["running"]["value"] == "yes"
    for line in lines:
        assert validate_line(json.dumps(line)) == []


@pytest.mark.happy
@pytest.mark.parametrize(
    ("allow", "mode", "widest", "default_mode"),
    [
        (["Bash(*)"], None, "unrestricted-shell", "not-set"),
        (["Read(~/.ssh/**)"], None, "file-rule-on-home-or-credential-location", "not-set"),
        (["Bash(git status)"], "bypassPermissions", "narrow-rules-only", "bypass"),
        ([], None, "no-allow-rules", "not-set"),
    ],
    ids=["any-shell-command", "credential-folder", "bypass-mode", "no-allow-rules"],
)
def test_write_scan_carries_the_headline_answers_from_the_settings(
    tmp_path: Path, allow: list[str], mode: str | None, widest: str, default_mode: str
) -> None:
    """A planted rule or mode reaches the written line: widest_configured and the user rule set's mode."""
    machine, _program = _plant(tmp_path, allow, mode)
    agent = _item(_scan(tmp_path, machine), "claude-code")["permissions"]["agent"]
    assert agent["widest_configured"]["value"] == widest
    user_set = [entry for entry in agent["rule_sets"]["value"] if entry["scope"] == "user"]
    assert user_set[0]["default_mode"] == default_mode


@pytest.mark.happy
def test_write_scan_names_the_registry_version_and_the_machine_facts(tmp_path: Path) -> None:
    """The scan record carries the registry version, the tool version, macOS, its version and architecture."""
    machine, _program = _plant(tmp_path)
    first = _scan(tmp_path, machine)[0]
    assert first["scan"]["registry_version"] == REGISTRY_VERSION
    assert first["scan"]["tool_version"] == "0.1.0"
    assert (first["machine"]["os"], first["machine"]["os_version"], first["machine"]["arch"]) == (
        "macOS",
        "27.1",
        "arm64",
    )
    readers = {"install-identity", "processes", "agent-settings", "transcripts", "credentials-in-reach"}
    readers |= {"machine-identity", "unlisted-sweep", "listening-sockets"}
    assert set(first["scan_coverage"]["readers"]) == readers
    states = {name: reader for name, reader in first["scan_coverage"]["readers"].items() if name != "machine-identity"}
    assert all(reader == {"state": "ran"} for reader in states.values())


@pytest.mark.happy
def test_write_scan_lists_what_it_looked_for_and_did_not_find(tmp_path: Path) -> None:
    """not_installed holds every registry entry discovery found absent, as a checked fact."""
    machine, _program = _plant(tmp_path)
    first = _scan(tmp_path, machine)[0]
    absent = first["not_installed"]
    assert "claude-code" not in absent["value"] and "cursor" in absent["value"]
    assert absent["value"] == sorted(absent["value"])
    # Discovery looks for browser extensions now, but not yet for every package kind: those entries are not looked
    # at, so the list is partial and they are not in it.
    assert absent["coverage"] == "partial" and absent["missing"] == ["not-looked-at"]
    assert "claude-in-chrome" in absent["value"] and "ollama" not in absent["value"]


@pytest.mark.happy
def test_write_scan_passes_the_callers_project_folders_in_their_order(tmp_path: Path) -> None:
    """Projects are numbered in the order the caller gives them."""
    machine, _program = _plant(tmp_path)
    folders = []
    for name, rule in (("zeta", "Bash(*)"), ("alpha", "Bash(git status)")):
        folder = tmp_path / name / ".claude"
        folder.mkdir(parents=True)
        (folder / "settings.json").write_text(json.dumps({"permissions": {"allow": [rule]}}), encoding="utf-8")
        folders.append(tmp_path / name)
    machine["project_dirs"] = folders
    agent = _item(_scan(tmp_path, machine), "claude-code")["permissions"]["agent"]
    p1 = [entry for entry in agent["rule_sets"]["value"] if entry.get("project") == "p1"]
    assert p1[0]["groups"] == {"unrestricted-shell": 1}
    assert agent["projects"]["value"] == {"known": 2, "read": 2}


@pytest.mark.happy
def test_write_scan_does_not_report_itself(tmp_path: Path) -> None:
    """The scan's own process id reaches run-state, so Vigil is never matched as an agent's process."""
    machine, program = _plant(tmp_path)
    machine["processes"] = (ProcessInfo(1, 0, 0, None), ProcessInfo(SELF_PID, 1, USER_ID, str(program), NOW))
    assert _item(_scan(tmp_path, machine), "claude-code")["run"]["running"]["value"] == "no"


# --- Check 2: every gap is recorded.
@pytest.mark.unhappy
def test_write_scan_writes_an_always_written_field_no_reader_supplies_as_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A field the record always carries, and no reader yet produces, is unknown with reason no-reader. Install facts
    (#131) and the vendor relay and account connectors (#130) now all have answers, so the test names two record
    fields no reader writes for Claude Code."""
    unanswered = ("connections.remote_control", "connections.scheduled_tasks")
    monkeypatch.setattr(scan, "ALWAYS_WRITTEN_AGENT", scan.ALWAYS_WRITTEN_AGENT + unanswered)
    machine, _program = _plant(tmp_path)
    item = _item(_scan(tmp_path, machine), "claude-code")
    for path in unanswered:
        node = item
        for key in path.split("."):
            node = node[key]
        assert node == {"value": None, "strength": "unknown", "reason": "no-reader"}, path
    assert item["enabled"]["value"] == "yes" and item["install"]["kind"]["value"] == "native-program"


@pytest.mark.unhappy
def test_write_scan_does_not_read_an_unknown_install_as_not_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An entry whose install could not be settled is left out of not_installed, which is then partial."""
    machine, _program = _plant(tmp_path)
    real = scan.discover

    def one_unknown(entries: object, roots: Roots) -> tuple:
        agents = list(real(entries, roots))
        index = next(i for i, agent in enumerate(agents) if agent.id == "cursor")
        agents[index] = type(agents[index])(
            id="cursor",
            name=agents[index].name,
            known=True,
            installed=type(agents[index].installed)(type(agents[index].installed.state).UNKNOWN, "unreadable"),
        )
        return tuple(agents)

    monkeypatch.setattr(scan, "discover", one_unknown)
    absent = _scan(tmp_path, machine)[0]["not_installed"]
    assert "cursor" not in absent["value"]
    assert absent["coverage"] == "partial" and "unreadable" in absent["missing"]


# --- Check 1: bad input never raises, and never loses the file or an agent.
@pytest.mark.unhappy
@pytest.mark.parametrize("package", ["discover", "compute_run_states", "read_claude_code_rules"])
def test_write_scan_records_a_package_that_raises_and_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, package: str
) -> None:
    """A package that raises is 'failed' with reason unreadable; the scan still writes its file."""

    def broken(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError(f"broken at {MARKER}")

    monkeypatch.setattr(scan, package, broken)
    machine, _program = _plant(tmp_path)
    lines = _scan(tmp_path, machine)
    name = {
        "discover": "install-identity",
        "compute_run_states": "processes",
        "read_claude_code_rules": "agent-settings",
    }
    assert lines[0]["scan_coverage"]["readers"][name[package]] == {"state": "failed", "reason": "unreadable"}
    assert lines[0]["item_refused"] == []
    assert MARKER not in json.dumps(lines)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("os_version", "27.1 (build \u0007)"),
        ("os_version", 27),
        ("arch", "riscv"),
        ("arch", None),
        ("tool_version", ""),
    ],
)
def test_write_scan_leaves_out_a_machine_fact_it_cannot_write(tmp_path: Path, key: str, value: object) -> None:
    """A machine fact of the wrong shape is left out of the scan record rather than losing the file."""
    machine, _program = _plant(tmp_path)
    machine[key] = value
    first = _scan(tmp_path, machine)[0]
    holder = first["scan"] if key == "tool_version" else first["machine"]
    assert key not in holder


def _plant_app(machine: dict, version: object) -> None:
    """Plant Claude Desktop in the fixture application folder with this CFBundleShortVersionString."""
    contents = machine["roots"].applications[0] / "Claude.app" / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "MacOS" / "Claude").write_bytes(b"\x00")
    info = {"CFBundleIdentifier": "com.anthropic.claudefordesktop", "CFBundleExecutable": "Claude"}
    if version is not None:
        info["CFBundleShortVersionString"] = version
    with open(contents / "Info.plist", "wb") as handle:
        plistlib.dump(info, handle, fmt=plistlib.FMT_BINARY)


@pytest.mark.happy
def test_write_scan_writes_the_version_discovery_read(tmp_path: Path) -> None:
    """An app's version from its Info.plist is ai_agent.version on its line."""
    machine, _program = _plant(tmp_path)
    _plant_app(machine, "1.0.5")
    assert _item(_scan(tmp_path, machine), "claude-desktop")["ai_agent"]["version"] == "1.0.5"


@pytest.mark.unhappy
@pytest.mark.parametrize("version", ["1.0.5 (beta)", "v" * 70, "1.0\u0007", "-1.0"])
def test_write_scan_leaves_out_a_version_read_from_disk_that_is_not_version_shaped(
    tmp_path: Path, version: str
) -> None:
    """A version from disk that is not a version string is left out; the agent's line is still written."""
    machine, _program = _plant(tmp_path)
    _plant_app(machine, version)
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    assert "version" not in _item(lines, "claude-desktop")["ai_agent"]


@pytest.mark.unhappy
@pytest.mark.parametrize("snapshot", [None, (), "processes"], ids=["sweep-failed", "empty", "wrong-type"])
def test_write_scan_records_a_process_snapshot_it_cannot_use(tmp_path: Path, snapshot: object) -> None:
    """A failed, empty or malformed process snapshot gives running unknown; the file is still written."""
    machine, _program = _plant(tmp_path)
    machine["processes"] = snapshot
    lines = _scan(tmp_path, machine)
    assert _item(lines, "claude-code")["run"]["running"]["strength"] == "unknown"
    assert lines[0]["item_refused"] == []


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "settings",
    ['{"permissions": {"allow": 7}}', "not json", '{"permissions": {"defaultMode": ["x"]}}', "[" * 50_000],
)
def test_write_scan_records_unreadable_settings_and_writes_the_agent(tmp_path: Path, settings: str) -> None:
    """Malformed settings make the rule sets unknown or partial; the agent is still written."""
    machine, _program = _plant(tmp_path)
    (machine["roots"].home / ".claude" / "settings.json").write_text(settings, encoding="utf-8")
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    assert _item(lines, "claude-code")["permissions"]["agent"]["widest_configured"]["strength"] == "unknown"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("roots", "/"),
        ("project_dirs", "x"),
        ("claude_code_managed_settings", 7),
        ("self_pid", "x"),
        ("launchd_pids", [1]),
    ],
)
def test_write_scan_refuses_or_records_a_caller_input_of_the_wrong_type(
    tmp_path: Path, key: str, value: object
) -> None:
    """A caller input of the wrong type refuses the scan with ScanError, or is recorded as a failed reader."""
    machine, _program = _plant(tmp_path)
    machine[key] = value
    try:
        lines = _scan(tmp_path, machine)
    except scan.ScanError as refused:
        assert str(refused) and MARKER not in str(refused)
        return
    assert lines[0]["item_refused"] == []


# --- Check 3: nothing read from the machine is repeated.
@pytest.mark.unhappy
def test_write_scan_repeats_no_path_name_or_rule_from_the_machine(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Project paths, evidence and rule shapes are on by default (owner, 2026-12-04), so the names are checked with
    the --omit names that leave them out: then the home folder's name, project folder names and rule programs appear
    nowhere. Rule text and credential values appear nowhere at any setting, the defaults included."""
    rule_text, secret = "zq-rule-text-marker", "zq-credential-value-marker"
    machine, _program = _plant(tmp_path, [f"Bash({MARKER} *)", f"Bash(npm run {rule_text})"])
    home = machine["roots"].home
    settings = json.loads((home / ".claude" / "settings.json").read_text(encoding="utf-8"))
    settings["env"] = {"EXAMPLE_API_TOKEN": secret}
    (home / ".claude" / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    (home / ".aws").mkdir()
    (home / ".aws" / "credentials").write_text(
        f"[example]\naws_access_key_id = {'AKIA' + 'EXAMPLE0' * 2}\naws_secret_access_key = {secret}\n",
        encoding="utf-8",
    )
    project = tmp_path / f"project-{MARKER}"
    (project / ".claude").mkdir(parents=True)
    (project / ".claude" / "settings.json").write_text('{"permissions": {"allow": ["Bash(npm *)"]}}', encoding="utf-8")
    machine["project_dirs"] = [project]
    every = list(VOCABULARIES["disclosure.omitted"])
    for index, omit in enumerate(([], ["project-paths", "rule-shapes"], every)):
        out = tmp_path / f"out-{index}"
        out.mkdir()
        path = scan.write_scan(machine, out, omit=omit)
        seen = capsys.readouterr()
        text = path.read_text(encoding="utf-8") + seen.out + seen.err + path.name
        assert rule_text not in text and secret not in text, omit
        if omit:
            assert MARKER not in text, omit


@pytest.mark.unhappy
def test_scan_error_names_what_was_refused_and_nothing_else(tmp_path: Path) -> None:
    """ScanError is raised for a machine mapping the scan cannot use; its message holds no value given."""
    with pytest.raises(scan.ScanError) as refused:
        scan.write_scan({"hardware_uuid": MARKER}, tmp_path)
    assert MARKER not in str(refused.value)


@pytest.mark.happy
def test_scan_error_is_an_exception_that_keeps_its_message() -> None:
    """ScanError is an Exception whose text is the refusal."""
    assert str(scan.ScanError("the machine mapping is incomplete")) == "the machine mapping is incomplete"


@pytest.mark.happy
def test_write_scan_writes_every_registry_entry_it_finds(tmp_path: Path) -> None:
    """Only installed entries get an item line; the registry the scan used is the package's own."""
    machine, _program = _plant(tmp_path)
    lines = _scan(tmp_path, machine)
    written = {line["ai_agent"]["uid"] for line in lines[1:]}
    assert written == {"claude-code"}
    looked_for = written | set(lines[0]["not_installed"]["value"])
    assert looked_for < {entry.slug for entry in KNOWN_AGENTS}
    assert {"openclaw", "ollama"}.isdisjoint(looked_for)


def _discovery_settled(monkeypatch: pytest.MonkeyPatch, installed: set[str]) -> None:
    """Make discovery settle every entry: installed for the ids given, absent for the rest."""
    real = scan.discover

    def settled(entries: object, roots: Roots) -> tuple:
        agents = []
        for agent in real(entries, roots):
            state = type(agent.installed.state)
            value = type(agent.installed)(state.YES if agent.id in installed else state.NO)
            agents.append(type(agent)(id=agent.id, name=agent.name, known=True, installed=value, anchors=agent.anchors))
        return tuple(agents)

    monkeypatch.setattr(scan, "discover", settled)


@pytest.mark.happy
def test_write_scan_not_installed_is_complete_when_every_entry_was_settled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With nothing left unlooked at, not_installed is complete."""
    _discovery_settled(monkeypatch, {"claude-code"})
    machine, _program = _plant(tmp_path)
    absent = _scan(tmp_path, machine)[0]["not_installed"]
    assert absent["coverage"] == "complete" and "missing" not in absent
    assert "claude-in-chrome" in absent["value"]


@pytest.mark.unhappy
def test_write_scan_leaves_enabled_unknown_for_a_kind_whose_ai_can_be_switched_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A browser extension's enabled state is read from the browser; with no reader yet it is unknown, no-reader."""
    _discovery_settled(monkeypatch, {"claude-code", "claude-in-chrome"})
    machine, _program = _plant(tmp_path)
    item = _item(_scan(tmp_path, machine), "claude-in-chrome")
    assert item["enabled"] == {"value": None, "strength": "unknown", "reason": "no-reader"}


@pytest.mark.unhappy
def test_write_scan_turns_a_refused_record_file_into_a_scan_error(tmp_path: Path) -> None:
    """A machine mapping the writer refuses, here a malformed hardware UUID, is a ScanError with no value in it."""
    machine, _program = _plant(tmp_path)
    machine["hardware_uuid"] = MARKER
    with pytest.raises(scan.ScanError) as refused:
        _scan(tmp_path, machine)
    assert str(refused.value) == "the hardware UUID is not in the form macOS prints"
    assert refused.value.__cause__ is None and refused.value.__suppress_context__


# --- Codex's review of fbba9b4.
@pytest.mark.unhappy
@pytest.mark.parametrize("unsupplied", ["absent", None, 7])
def test_write_scan_keeps_user_settings_when_no_managed_path_is_supplied(tmp_path: Path, unsupplied: object) -> None:
    """No managed-settings path: the user's rules still count, and the managed scope is recorded as not looked at."""
    machine, _program = _plant(tmp_path, ["Bash(*)"])
    if unsupplied == "absent":
        del machine["claude_code_managed_settings"]
    else:
        machine["claude_code_managed_settings"] = unsupplied
    lines = _scan(tmp_path, machine)
    agent = _item(lines, "claude-code")["permissions"]["agent"]
    assert agent["widest_configured"]["value"] == "unrestricted-shell"
    for field in ("rule_sets", "widest_configured"):
        assert agent[field]["coverage"] == "partial" and "not-looked-at" in agent[field]["missing"]
    assert lines[0]["scan_coverage"]["readers"]["agent-settings"] == {"state": "ran"}
    assert validate_line(json.dumps(_item(lines, "claude-code"))) == []


@pytest.mark.unhappy
@pytest.mark.parametrize("snapshot", [None, "processes"], ids=["sweep-failed", "wrong-type"])
def test_write_scan_reports_the_processes_reader_failed_when_its_snapshot_is_unusable(
    tmp_path: Path, snapshot: object
) -> None:
    """A process snapshot that failed or is not a list of processes: the reader row says failed, not ran."""
    machine, _program = _plant(tmp_path)
    machine["processes"] = snapshot
    assert _scan(tmp_path, machine)[0]["scan_coverage"]["readers"]["processes"] == {
        "state": "failed",
        "reason": "unreadable",
    }


@pytest.mark.happy
def test_write_scan_writes_the_activity_window_on_an_agent_record(tmp_path: Path) -> None:
    """activity.window_days is always written on an agent record, and is always 7."""
    machine, _program = _plant(tmp_path)
    assert _item(_scan(tmp_path, machine), "claude-code")["activity"]["window_days"] == 7


@pytest.mark.unhappy
def test_write_scan_leaves_unknown_rule_sets_unknown_when_no_managed_path_is_supplied(tmp_path: Path) -> None:
    """Unreadable user settings and no managed path: the rule sets stay unknown, with no coverage added."""
    machine, _program = _plant(tmp_path)
    del machine["claude_code_managed_settings"]
    (machine["roots"].home / ".claude" / "settings.json").write_text("not json", encoding="utf-8")
    agent = _item(_scan(tmp_path, machine), "claude-code")["permissions"]["agent"]
    assert agent["rule_sets"] == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.happy
def test_write_scan_writes_no_activity_window_on_an_ai_app_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """activity is an agent-record block; an AI-enabled app's record has none."""
    _discovery_settled(monkeypatch, {"claude-code", "ollama"})
    machine, _program = _plant(tmp_path)
    item = _item(_scan(tmp_path, machine), "ollama")
    assert item["record_type"] == "ai_app" and "activity" not in item


@pytest.mark.unhappy
def test_write_scan_opens_no_managed_file_when_no_managed_path_is_supplied(tmp_path: Path) -> None:
    """Codex's P2 on 09a8a5c: with no managed path, a managed file planted where a fallback path would point changes
    nothing. A user with no rules stays without unrestricted-shell, and no managed rule set is written."""
    machine, _program = _plant(tmp_path)
    del machine["claude_code_managed_settings"]
    planted = machine["roots"].home / ".vigil-managed-settings-not-supplied" / "managed-settings.json"
    planted.parent.mkdir(parents=True)
    planted.write_text(json.dumps({"permissions": {"allow": ["Bash(*)"]}}), encoding="utf-8")
    agent = _item(_scan(tmp_path, machine), "claude-code")["permissions"]["agent"]
    assert agent["widest_configured"]["value"] != "unrestricted-shell"
    assert all(rule_set["scope"] != "managed" for rule_set in agent["rule_sets"]["value"])


# --- Machine identity in the scan record (owner, 2026-12-04).
@pytest.mark.happy
def test_write_scan_writes_machine_identity_and_its_reader_ran(tmp_path: Path) -> None:
    """Serial number, host name and account name reach the scan record; the machine-identity reader ran."""
    machine, _program = _plant(tmp_path)
    machine.update(serial_number="EXAMPLE0001", host_name="example-mac", account_name="example-user")
    machine.update(computer_name="Example Mac", local_host_name="Example-Mac")
    first = _scan(tmp_path, machine)[0]
    assert first["machine"]["serial_number"] == "EXAMPLE0001" and first["machine"]["host_name"] == "example-mac"
    assert first["machine"]["computer_name"] == "Example Mac" and first["machine"]["local_host_name"] == "Example-Mac"
    assert first["scan"]["account_name"] == "example-user"
    assert first["scan_coverage"]["readers"]["machine-identity"] == {"state": "ran"}


@pytest.mark.unhappy
@pytest.mark.parametrize("missing", ["serial_number", "host_name", "account_name", "computer_name", "local_host_name"])
def test_write_scan_records_machine_identity_it_could_not_read(tmp_path: Path, missing: str) -> None:
    """A piece of identity that could not be read is left out and the machine-identity reader is failed."""
    machine, _program = _plant(tmp_path)
    machine.update(serial_number="EXAMPLE0001", host_name="example-mac", account_name="example-user")
    machine.update(computer_name="Example Mac", local_host_name="Example-Mac")
    machine[missing] = None
    first = _scan(tmp_path, machine)[0]
    assert first["scan_coverage"]["readers"]["machine-identity"] == {"state": "failed", "reason": "unreadable"}


# --- Project folders: found by the scan from Claude Code's project store when the caller gives none (PR #66).
def _record_project(home: Path, project: Path) -> None:
    name = "".join(char if char.isascii() and char.isalnum() else "-" for char in str(project))
    (home / ".claude" / "projects" / name).mkdir(parents=True)


def _with_project(tmp_path: Path, where: Path | None = None) -> tuple[dict, Path]:
    machine, _program = _plant(tmp_path)
    del machine["project_dirs"]
    home = machine["roots"].home
    project = where or home / "work" / "payments"
    (project / ".claude").mkdir(parents=True)
    (project / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash(npm *)"]}}), encoding="utf-8"
    )
    _record_project(home, project)
    return machine, project


@pytest.mark.happy
def test_write_scan_finds_the_project_folders_when_the_caller_gives_none(tmp_path: Path) -> None:
    """A project in Claude Code's store is found, its rules read, and project discovery is recorded as ran."""
    machine, _project = _with_project(tmp_path)
    lines = _scan(tmp_path, machine)
    agent = _item(lines, "claude-code")["permissions"]["agent"]
    assert agent["projects"]["value"] == {"known": 1, "read": 1}
    assert agent["projects"]["coverage"] == "complete"
    assert {entry["scope"] for entry in agent["rule_sets"]["value"]} >= {"project"}
    assert lines[0]["scan_coverage"]["readers"]["project-discovery"] == {"state": "ran"}


@pytest.mark.unhappy
def test_write_scan_keeps_the_gaps_project_discovery_found(tmp_path: Path) -> None:
    """A recorded project outside the home folder is a gap: every answer that reads projects is partial, with it."""
    machine, _project = _with_project(tmp_path)
    _record_project(machine["roots"].home, tmp_path / "elsewhere")
    lines = _scan(tmp_path, machine)
    assert all(validate_line(json.dumps(line)) == [] for line in lines)
    agent = _item(lines, "claude-code")["permissions"]["agent"]
    for field in ("projects", "rule_sets", "widest_configured"):
        assert agent[field]["coverage"] == "partial", field
        assert "cannot-be-known-from-disk" in agent[field]["missing"], field
    assert agent["projects"]["value"] == {"known": 1, "read": 1}


@pytest.mark.unhappy
def test_write_scan_records_project_discovery_that_raises_and_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Discovery that raises is a failed reader; the projects answer says they could not be read, never none."""

    def broken(*_args: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(scan, "discover_claude_projects", broken)
    machine, _project = _with_project(tmp_path)
    lines = _scan(tmp_path, machine)
    assert lines[0]["scan_coverage"]["readers"]["project-discovery"] == {"state": "failed", "reason": "unreadable"}
    projects = _item(lines, "claude-code")["permissions"]["agent"]["projects"]
    assert projects["coverage"] == "partial" and projects["missing"] == ["unreadable"]


# --- Owner's ruling, 2026-12-04: the install-wide widest_in_force, from defaultMode in the order of claims R2.
@pytest.mark.happy
def test_write_scan_writes_the_install_wide_widest_in_force(tmp_path: Path) -> None:
    """A bypass default mode in the user's settings puts bypass in force; launch flags unread leave it likely."""
    machine, _program = _plant(tmp_path, mode="bypassPermissions")
    widest = _item(_scan(tmp_path, machine), "claude-code")["permissions"]["agent"]["widest_in_force"]
    assert widest["value"] == "bypass-mode" and widest["strength"] == "likely"
    assert widest["coverage"] == "partial" and "not-looked-at" in widest["missing"]


@pytest.mark.unhappy
def test_write_scan_writes_widest_in_force_unknown_when_the_settings_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Settings that cannot be read leave the install-wide answer unknown, never narrow."""

    def broken(**_options: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(scan, "read_claude_code_rules", broken)
    machine, _program = _plant(tmp_path)
    widest = _item(_scan(tmp_path, machine), "claude-code")["permissions"]["agent"]["widest_in_force"]
    assert widest == {"value": None, "strength": "unknown", "reason": "unreadable"}


# --- Antigravity's request: the always-written last-active field is run.last_active_at (record format, UTC).
@pytest.mark.happy
def test_write_scan_always_writes_the_last_active_time_not_the_date(tmp_path: Path) -> None:
    """Every agent record carries run.last_active_at; the scan no longer adds the older date-only field itself."""
    assert "run.last_active_at" in scan.ALWAYS_WRITTEN_AGENT
    assert "run.last_active_on" not in scan.ALWAYS_WRITTEN_AGENT
    machine, _program = _plant(tmp_path)
    assert "last_active_at" in _item(_scan(tmp_path, machine), "claude-code")["run"]


@pytest.mark.happy
def test_write_scan_takes_claude_codes_documented_default_mode_when_none_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Claude Code from v2.1.283 starts in auto when no settings file sets a mode (claims R2, R3): the answer is
    auto-mode (owner, 2026-12-05), whatever the rules allow, a Bash(*) rule included. Discovery supplies the version."""
    import dataclasses

    real = scan.discover

    def versioned(*args: object, **kwargs: object) -> tuple:
        found = real(*args, **kwargs)
        return tuple(dataclasses.replace(a, version="2.1.290") if a.id == "claude-code" else a for a in found)

    monkeypatch.setattr(scan, "discover", versioned)
    machine, _program = _plant(tmp_path, ["Bash(*)", "Bash(git status)"])
    agent = _item(_scan(tmp_path, machine), "claude-code")["permissions"]["agent"]
    assert agent["widest_configured"]["value"] == "unrestricted-shell"
    assert agent["widest_in_force"]["value"] == "auto-mode"


@pytest.mark.happy
def test_write_scan_finds_grok_build_by_its_config_file(tmp_path: Path) -> None:
    """A ~/.grok/config.toml alone is a leftover, not an installed CLI (Codex's review of #116): Grok Build is not
    written as installed, and the not-installed list stays partial with a reason, never 'not installed'."""
    machine, _program = _plant(tmp_path)
    grok = machine["roots"].home / ".grok"
    grok.mkdir()
    (grok / "config.toml").write_text("", encoding="utf-8")
    lines = _scan(tmp_path, machine)
    assert "grok-build" not in {line["ai_agent"]["uid"] for line in lines[1:]}
    absent = lines[0]["not_installed"]
    assert "grok-build" not in absent["value"] and absent["coverage"] == "partial" and absent["missing"]


# --- Vendor facts from the registry: the cloud relay and the account's connectors (PLAN item 2).
_AGENT_SLUGS = {entry.slug for entry in KNOWN_AGENTS if entry.tier == "agent"}
_RELAY_YES = {"value": "yes", "strength": "exact", "basis": ["registry", "vendor-documentation"]}
_RELAY_LIKELY = {"value": "yes", "strength": "likely", "basis": ["registry", "vendor-documentation"]}
_UNDOCUMENTED = {"value": None, "strength": "unknown", "reason": "undocumented-by-vendor"}
_HELD = {"value": None, "strength": "unknown", "reason": "held-in-vendor-account"}
EXPECTED_RELAY = {
    "claude-code": _RELAY_YES,
    "claude-in-chrome": _RELAY_YES,
    "codex-cli": _RELAY_YES,
    "chatgpt-desktop": _RELAY_YES,
    "cursor": _RELAY_YES,
    "grok-build": _RELAY_YES,
    "antigravity-cli": _RELAY_LIKELY,  # RL6: the operator is inferred, so likely (owner, 2026-12-10)
    "openclaw": _RELAY_YES,
    "gemini-cli": _UNDOCUMENTED,
    "sculptor": _UNDOCUMENTED,
    "claude-desktop": _UNDOCUMENTED,
}
"""What each vendor's own documentation says about a cloud relay (draft claims rows RL1 to RL9)."""


def _every_agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, dict]:
    _discovery_settled(monkeypatch, _AGENT_SLUGS)
    machine, _program = _plant(tmp_path)
    lines = _scan(tmp_path, machine)
    for line in lines:
        assert validate_line(json.dumps(line)) == []
    return {line["ai_agent"]["uid"]: line for line in lines[1:]}


@pytest.mark.happy
@pytest.mark.parametrize(("slug", "expected"), sorted(EXPECTED_RELAY.items()))
def test_write_scan_writes_the_relay_the_vendor_documents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, slug: str, expected: dict
) -> None:
    """With no reader for it, connections.remote_relay is the registry's vendor fact: yes where the vendor documents
    a relay, unknown undocumented-by-vendor where no vendor page says either way, never no."""
    item = _every_agent(tmp_path, monkeypatch)[slug]
    assert item["connections"]["remote_relay"] == expected


@pytest.mark.happy
def test_write_scan_gives_every_agent_a_relay_answer_from_a_reader_or_the_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No agent record leaves the relay at no-reader."""
    items = _every_agent(tmp_path, monkeypatch)
    assert set(items) == _AGENT_SLUGS
    for slug, item in items.items():
        assert item["connections"]["remote_relay"].get("reason") != "no-reader", slug


@pytest.mark.unhappy
def test_write_scan_writes_claude_desktops_relay_switch_as_a_remote_control_channel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """remote_relay is only what the vendor documents (owner, 2026-12-10): Claude Desktop's switch goes to
    remote_control as the vendor-relay channel, and its relay answer is the registry's. With no configuration file
    the switch cannot be known from disk."""
    connections = _every_agent(tmp_path, monkeypatch)["claude-desktop"]["connections"]
    assert connections["remote_control"] == {
        "value": None,
        "strength": "unknown",
        "reason": "cannot-be-known-from-disk",
    }
    assert connections["remote_relay"] == _UNDOCUMENTED


@pytest.mark.happy
def test_write_scan_writes_account_connectors_as_held_in_the_vendor_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Connectors a user adds in the vendor's account are not on the Mac: every agent record says so."""
    items = _every_agent(tmp_path, monkeypatch)
    for slug, item in items.items():
        assert item["connections"]["account_connectors"] == _HELD, slug


@pytest.mark.happy
def test_write_scan_writes_no_vendor_relay_fact_on_an_ai_app_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The relay and the account's connectors are agent fields; an AI-enabled app's record carries neither."""
    _discovery_settled(monkeypatch, {"claude-code", "ollama"})
    machine, _program = _plant(tmp_path)
    item = _item(_scan(tmp_path, machine), "ollama")
    assert "remote_relay" not in item.get("connections", {})
    assert "account_connectors" not in item.get("connections", {})


@pytest.mark.happy
def test_write_scan_reports_install_facts_and_direct_instances(tmp_path: Path) -> None:
    """The highest install supplies the facts and only direct matches receive an instance identity."""
    from datetime import UTC, datetime

    from vigil.record import instance_uid

    machine, older = _plant(tmp_path, mode="bypassPermissions")
    older.chmod(0o700)
    newer = older.with_name("2.10.0")
    newer.touch()
    start = NOW - 60
    machine["processes"] = (
        ProcessInfo(501, 1, USER_ID, str(older), start),
        ProcessInfo(502, 501, USER_ID, "/usr/bin/node", NOW),
    )
    lines = _scan(tmp_path, machine)
    item = _item(lines, "claude-code")
    assert item["ai_agent"]["version"] == "2.10.0"
    install = item["install"]
    assert install["identifier"]["value"] == "claude"
    assert install["state"]["value"] == "cannot-start"
    assert install["copies"]["value"] == 1
    assert install["versions_on_disk"]["value"] == ["2.1.3", "2.10.0"]
    assert install["source"]["value"] == "vendor-download"
    assert install["source"]["strength"] == "likely"
    (instance,) = item["run"]["instances"]["value"]
    assert item["run"]["instances"]["coverage"] == "complete"
    assert instance["instance_uid"] == instance_uid(HARDWARE_UUID, 501, start)
    assert instance["started_on"] == datetime.fromtimestamp(start, UTC).date().isoformat()
    assert instance["version"] == "2.1.3"
    assert instance["starting_mode"]["reason"] == "cannot-be-known-from-disk"
    assert instance["launch_flags"]["reason"] == "not-looked-at"
    assert "starting_mode" not in item["permissions"]["agent"]
    assert instance["widest_in_force"]["strength"] == "unknown"
    assert not any(validate_line(json.dumps(line)) for line in lines)


@pytest.mark.unhappy
def test_write_scan_keeps_readable_instances_and_discloses_no_process_paths(tmp_path: Path) -> None:
    """Unreadable starts and executable paths yield gaps without leaking the process or install path."""
    machine, program = _plant(tmp_path)
    machine["processes"] = (
        ProcessInfo(500, 1, USER_ID, str(program), NOW),
        ProcessInfo(501, 1, USER_ID, str(program), None),
        ProcessInfo(502, 1, USER_ID, None),
    )
    item = _item(_scan(tmp_path, machine), "claude-code")
    answer = item["run"]["instances"]
    assert len(answer["value"]) == 1
    assert answer["coverage"] == "partial" and answer["missing"] == ["unreadable"]
    assert MARKER not in json.dumps(item) and str(program) not in json.dumps(item)


@pytest.mark.happy
def test_write_scan_projects_install_facts_that_belong_on_ai_app_records(tmp_path: Path) -> None:
    """An AI-enabled app records the identifier and state; the extra install fields belong to agent records."""
    machine, _program = _plant(tmp_path)
    app = machine["roots"].applications[0] / "Fixture.app" / "Contents"
    app.mkdir(parents=True)
    with (app / "Info.plist").open("wb") as info:
        plistlib.dump({"CFBundleIdentifier": "com.cluely.app", "CFBundleShortVersionString": "1.0"}, info)
    item = _item(_scan(tmp_path, machine), "cluely")
    assert item["install"]["identifier"]["value"] == "com.cluely.app"
    assert item["install"]["state"]["value"] == "incomplete"
    assert {"source", "versions_on_disk", "copies"}.isdisjoint(item["install"])
    assert "instances" not in item["run"]


@pytest.mark.happy
def test_write_scan_keeps_claude_codes_install_wide_auto_mode_with_a_running_instance(tmp_path: Path) -> None:
    """A live instance does not change the mode roll-up for a new Claude Code session."""
    machine, program = _plant(tmp_path, mode="auto")
    stopped = _item(_scan(tmp_path, {**machine, "processes": ()}), "claude-code")
    machine["processes"] = (ProcessInfo(500, 1, USER_ID, str(program), NOW),)
    lines = _scan(tmp_path, machine)
    running = _item(lines, "claude-code")
    assert lines[0]["item_refused"] == []
    widest = running["permissions"]["agent"]["widest_in_force"]
    assert widest == stopped["permissions"]["agent"]["widest_in_force"]
    assert widest["value"] == "auto-mode"
    (instance,) = running["run"]["instances"]["value"]
    assert instance["starting_mode"]["strength"] == "unknown"
    assert "starting_mode" not in running["permissions"]["agent"]

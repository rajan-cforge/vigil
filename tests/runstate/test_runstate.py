from __future__ import annotations

import signal
import subprocess
from dataclasses import dataclass, field, replace

import pytest

from vigil import runstate
from vigil.runstate import ProcessInfo

APP = "/Example/Research.app"
NODE = "/Example/bin/node"
IDLE = ProcessInfo(1, 0, 0, None)
USER = 501


@pytest.fixture(autouse=True)
def _block_live_pid_checks(monkeypatch):
    def unexpected(_pid, _signal):
        pytest.fail("PID existence checks require a fixture")

    monkeypatch.setattr(runstate.os, "kill", unexpected)


@pytest.fixture(autouse=True)
def _bound_fixture_traversal():
    def budget_exhausted(_signal, _frame):
        pytest.fail("traversing a small fixture exhausted the CPU time budget")

    previous_handler = signal.signal(signal.SIGVTALRM, budget_exhausted)
    previous_timer = signal.setitimer(signal.ITIMER_VIRTUAL, 0.25)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
        signal.signal(signal.SIGVTALRM, previous_handler)
        signal.setitimer(signal.ITIMER_VIRTUAL, *previous_timer)


@dataclass
class FixtureAgent:
    id: str
    anchors: tuple[str, ...] = ()
    launchd_programs: dict[str, str] = field(default_factory=dict)
    interpreter_hosted: bool = False
    no_process_reason: str | None = None


@pytest.fixture
def registry():
    return [
        FixtureAgent("desktop", (APP,)),
        FixtureAgent("helper", (f"{APP}/Contents/Helper",)),
        FixtureAgent("script", ("/Example/package",), interpreter_hosted=True),
        FixtureAgent("service", launchd_programs={"example.agent": NODE}, interpreter_hosted=True),
        FixtureAgent("browser", no_process_reason="no standalone process"),
        FixtureAgent("missing"),
    ]


def _process(pid, executable, parent=1, uid=USER, started_at=None):
    start = {} if started_at is None else {"started_at": started_at}
    return ProcessInfo(pid, parent, uid, executable, **start)


def _compute(registry, procs, launchd=None, self_pid=99):
    return runstate.compute_run_states(registry, procs, launchd, self_pid=self_pid, uid=USER)


@pytest.mark.happy
def test_compute_run_states_matches_paths_nearest_parents_and_service(registry):
    procs = [
        IDLE,
        _process(12, None, 11),
        _process(11, "/Example/worker", 10),
        _process(10, f"{APP}/Contents/Main"),
        _process(20, f"{APP}/Contents/Helper", 10),
        _process(21, "/Example/helper-worker", 20),
        _process(30, NODE),
        _process(31, f"{APP}.backup/Contents/Main"),
        _process(32, "/Example/bin/Research"),
    ]
    states = _compute(registry, procs, {"example.agent": 30, "unclaimed": 31})
    assert set(states) == {agent.id for agent in registry}
    desktop = states["desktop"]
    assert (desktop.state, desktop.strength, desktop.basis, desktop.reason) == (
        "running",
        "exact",
        ("process-table",),
        None,
    )
    assert [(p.pid, p.via, p.strength) for p in desktop.processes] == [
        (10, "exe", "exact"),
        (11, "parent", "likely"),
        (12, "parent", "likely"),
    ]
    assert [p.pid for p in states["helper"].processes] == [20, 21]
    assert states["service"].basis == ("process-table", "service-registration")
    assert states["service"].processes[0].via == "launchd"
    assert states["script"].state == "not-running"
    assert states["script"].basis == ("process-table",)
    assert states["script"].processes == ()
    assert (states["browser"].reason, states["browser"].detail) == (
        "cannot-be-known-from-disk",
        "no standalone process",
    )
    assert (states["missing"].reason, states["missing"].detail) == (
        "cannot-be-known-from-disk",
        "no process anchors or service programs were found",
    )


@pytest.mark.happy
def test_compute_run_states_excludes_own_subtree_and_other_users(registry, monkeypatch):
    monkeypatch.setattr(runstate.os, "getpid", lambda: 99)
    monkeypatch.setattr(runstate.os, "getuid", lambda: USER)
    states = runstate.compute_run_states(
        registry,
        [
            IDLE,
            _process(10, APP),
            _process(98, f"{APP}/Contents/Helper", 99),
            _process(97, None, 98),
            _process(99, APP, 10),
            _process(101, f"{APP}/Contents/Helper", uid=0),
            _process(102, None, uid=0),
            _process(103, NODE, 97),
        ],
        {"example.agent": 103},
    )
    assert [p.pid for p in states["desktop"].processes] == [10]
    assert states["helper"].state == states["service"].state == states["script"].state == "not-running"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("procs", "reason"),
    [
        (None, "process sweep failed"),
        ([], "process sweep returned no processes"),
        ([IDLE, IDLE], "process sweep contains duplicate PIDs"),
    ],
)
def test_compute_run_states_unusable_snapshot(registry, procs, reason):
    states = _compute(registry, procs, {})
    assert len(states) == len(registry)
    assert all(
        (state.state, state.strength, state.basis, state.reason, state.detail, state.processes)
        == ("unknown", "unknown", ("process-table",), "unreadable", reason, None)
        for state in states.values()
    )


@pytest.mark.unhappy
def test_compute_run_states_unreadable_ownership_and_parent_cycle(registry):
    procs = [IDLE, _process(10, None, 11), _process(11, "/Example/sh", 10), _process(12, None)]
    states = _compute(registry, procs, {})
    assert (states["desktop"].reason, states["desktop"].detail) == ("unreadable", "2 processes could not be read")
    assert states["script"].state == "unknown"


@pytest.mark.unhappy
@pytest.mark.parametrize("exes", [(NODE,), ("node",), ("/Example/bin/BUN1.2", "/Example/bin/deno")])
def test_compute_run_states_opaque_interpreters(registry, exes):
    states = _compute(registry, [IDLE, *(_process(i, exe) for i, exe in enumerate(exes, 10))], {})
    assert states["desktop"].state == "not-running"
    assert states["service"].state == states["script"].state == "unknown"
    expected = (
        "1 interpreter process could not be classified"
        if len(exes) == 1
        else ("2 interpreter processes could not be classified")
    )
    assert (states["script"].reason, states["script"].detail) == ("not-looked-at", expected)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("launchd", "procs", "reason", "detail"),
    [
        (None, [], "unreadable", "launchd could not be queried"),
        ({"example.agent": 80}, [], "unreadable", "launchd PID is absent from the process snapshot"),
        (
            {"example.agent": 80},
            [_process(80, "/Example/wrong")],
            "cannot-be-known-from-disk",
            "launchd PID has a different executable",
        ),
        ({"example.agent": 80}, [_process(80, None)], "unreadable", "launchd PID executable could not be read"),
        (
            {"example.agent": 80},
            [_process(80, NODE, uid=0)],
            "cannot-be-known-from-disk",
            "launchd PID belongs to a different user",
        ),
        (
            {"example.agent": 80},
            [_process(80, APP)],
            "cannot-be-known-from-disk",
            "launchd PID matches a different agent's executable",
        ),
    ],
)
def test_compute_run_states_does_not_guess_service_identity(registry, launchd, procs, reason, detail):
    if procs and procs[0].executable == APP:
        registry[3].launchd_programs["example.agent"] = APP
    state = _compute(registry, [IDLE, *procs], launchd)["service"]
    assert (state.state, state.reason, state.detail, state.basis) == (
        "unknown",
        reason,
        detail,
        ("process-table", "service-registration"),
    )


@pytest.mark.unhappy
def test_compute_run_states_equal_anchors_and_shared_services_are_ambiguous(registry):
    registry += [
        replace(registry[0], id="duplicate-desktop"),
        FixtureAgent("duplicate-service", launchd_programs={"example.other": NODE}),
    ]
    states = _compute(
        registry, [IDLE, _process(10, APP), _process(50, NODE)], {"example.agent": 50, "example.other": 50}
    )
    for agent_id, detail in (
        ("desktop", "executable matches multiple agents"),
        ("duplicate-desktop", "executable matches multiple agents"),
        ("service", "launchd PID matches multiple agents"),
        ("duplicate-service", "launchd PID matches multiple agents"),
    ):
        assert (states[agent_id].reason, states[agent_id].detail) == ("shared-with-another-agent", detail)


@pytest.mark.happy
def test_snapshot_processes_process_info_has_only_numeric_ids_and_executable_paths(monkeypatch):
    seen = []

    def fake_run(argv, **options):
        assert argv == ["/bin/ps", "-axww", "-o", "pid=,ppid=,uid=,lstart="]
        assert options == {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL,
            "timeout": 5,
            "check": False,
            "env": {"LC_ALL": "C", "TZ": "UTC0"},
        }
        return subprocess.CompletedProcess(argv, 0, b" 1 0 0\n 10 1 501\n 11 10 501\n 12 10 501\n 13 1 -2\n")

    def fake_executable(pid):
        seen.append(pid)
        return {10: APP, 11: None, 12: "/Example/bin/helper"}[pid]

    monkeypatch.setattr(runstate.subprocess, "run", fake_run)
    monkeypatch.setattr(runstate, "_load_executable_reader", lambda: fake_executable)
    monkeypatch.setattr(runstate.os, "getuid", lambda: USER)
    monkeypatch.setattr(runstate.os, "kill", lambda _pid, _signal: None)
    assert runstate.snapshot_processes() == (
        IDLE,
        _process(10, APP),
        _process(11, None, 10),
        _process(12, "/Example/bin/helper", 10),
        _process(13, None, uid=4294967294),
    )
    assert seen == [10, 11, 12]


@pytest.mark.unhappy
def test_snapshot_processes_process_info_omits_exited_pids_and_keeps_unreadable_live_pids(monkeypatch):
    checked = []

    def fake_kill(pid, signal):
        assert signal == 0
        checked.append(pid)
        if pid == 10:
            raise ProcessLookupError
        if pid == 12:
            raise PermissionError

    monkeypatch.setattr(runstate, "_load_executable_reader", lambda: lambda pid: APP if pid == 13 else None)
    stdout = b"1 0 0\n10 1 501\n11 1 501\n12 1 501\n13 1 501"
    monkeypatch.setattr(runstate, "_read_output", lambda _argv, **_options: stdout)
    monkeypatch.setattr(runstate.os, "getuid", lambda: USER)
    monkeypatch.setattr(runstate.os, "kill", fake_kill)
    assert runstate.snapshot_processes() == (IDLE, _process(11, None), _process(12, None), _process(13, APP))
    assert checked == [10, 11, 12]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "stdout",
    [
        b"broken row",
        b"10 -1 501",
        b"0 1 501",
        b"2147483648 1 501",
        b"10 1 -2147483649",
        b"10 1 4294967296",
        b"10 1 501\n10 2 501",
        b"",
    ],
)
def test_snapshot_processes_malformed_or_empty(monkeypatch, stdout):
    monkeypatch.setattr(runstate, "_load_executable_reader", lambda: lambda _pid: None)
    monkeypatch.setattr(runstate, "_read_output", lambda _argv, **_options: stdout)
    expected = () if not stdout else None
    assert runstate.snapshot_processes() == expected


@pytest.mark.happy
def test_snapshot_processes_process_info_accepts_pid_and_uid_bounds(monkeypatch):
    stdout = b"2147483647 1 501\n71 1 -2147483648\n72 1 4294967295\n"
    monkeypatch.setattr(runstate, "_read_output", lambda _argv, **_options: stdout)
    monkeypatch.setattr(runstate, "_load_executable_reader", lambda: lambda _pid: APP)
    monkeypatch.setattr(runstate.os, "getuid", lambda: USER)
    assert runstate.snapshot_processes() == (
        _process(2147483647, APP),
        _process(71, None, uid=2147483648),
        _process(72, None, uid=4294967295),
    )


@pytest.mark.unhappy
def test_snapshot_processes_libproc_unavailable(monkeypatch):
    def missing(_path):
        raise OSError

    monkeypatch.setattr(runstate.ctypes, "CDLL", missing)
    assert runstate.snapshot_processes() is None


@pytest.mark.happy
def test_snapshot_processes_libproc_returns_path_only(monkeypatch):
    class FakeLibproc:
        @staticmethod
        def proc_pidpath(pid, buffer, length):
            assert length == len(buffer) == 4096
            if pid == 10:
                buffer.value = b"/Example/App With Spaces"
                return len(buffer.value)
            if pid == 11:
                buffer.value = b"not-an-absolute-path"
                return len(buffer.value)
            buffer.value = b"/Example/Partial"
            return 0

    def fake_cdll(path):
        assert path == "/usr/lib/libproc.dylib"
        return FakeLibproc()

    monkeypatch.setattr(runstate.ctypes, "CDLL", fake_cdll)
    monkeypatch.setattr(runstate, "_read_output", lambda _argv, **_options: b"10 1 501\n11 1 501\n12 1 501")
    monkeypatch.setattr(runstate.os, "getuid", lambda: USER)
    monkeypatch.setattr(runstate.os, "kill", lambda _pid, _signal: None)
    assert runstate.snapshot_processes() == (
        _process(10, "/Example/App With Spaces"),
        _process(11, None),
        _process(12, None),
    )
    assert FakeLibproc.proc_pidpath.argtypes == (
        runstate.ctypes.c_int,
        runstate.ctypes.c_void_p,
        runstate.ctypes.c_uint32,
    )
    assert FakeLibproc.proc_pidpath.restype == runstate.ctypes.c_int


@pytest.mark.happy
@pytest.mark.parametrize(
    ("stdout", "expected"),
    [
        (b"PID\tStatus\tLabel\n30\t0\texample.agent\n-\t-9\texample.stopped\n", {"example.agent": 30}),
        (b"PID\tStatus\tLabel\n30\t0\texample agent\n", {"example agent": 30}),
        (b"PID\tStatus\tLabel\n", {}),
    ],
)
def test_snapshot_launchd_pids_parses_running_jobs(monkeypatch, stdout, expected):
    def fake_run(argv, **options):
        assert argv == ["/bin/launchctl", "list"]
        assert options["timeout"] > 0
        return subprocess.CompletedProcess(argv, 0, stdout)

    monkeypatch.setattr(runstate.subprocess, "run", fake_run)
    assert runstate.snapshot_launchd_pids() == expected


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "rows",
    [
        b"",
        b"30\t0\n",
        b"30\t0\texample\textra\n",
        b"30\tunknown\texample\n",
        b"0\t0\texample.agent\n",
        b"xx\t0\texample.agent\n",
        b"30\t0\t\n",
        b"30\t0\t\xff\n",
        b"30\t0\texample.agent\n-\t0\texample.agent\n",
    ],
)
def test_snapshot_launchd_pids_rejects_malformed_rows(monkeypatch, rows):
    stdout = b"PID\tStatus\tLabel\n" + rows if rows else b""
    monkeypatch.setattr(runstate, "_read_output", lambda _argv, **_options: stdout)
    assert runstate.snapshot_launchd_pids() is None


@pytest.mark.unhappy
@pytest.mark.parametrize("error", [OSError, subprocess.TimeoutExpired, None])
def test_snapshot_processes_and_snapshot_launchd_pids_handle_command_failure(monkeypatch, error):
    def failed(argv, **_options):
        if error is subprocess.TimeoutExpired:
            raise error(argv, 5)
        if error:
            raise error
        return subprocess.CompletedProcess(argv, 1, b"")

    monkeypatch.setattr(runstate.subprocess, "run", failed)
    monkeypatch.setattr(runstate, "_load_executable_reader", lambda: lambda _pid: None)
    assert runstate.snapshot_processes() is None
    assert runstate.snapshot_launchd_pids() is None


@pytest.mark.happy
def test_compute_run_states_prefers_direct_executable_over_same_service_match(registry):
    registry[3].anchors = (NODE,)
    states = _compute(registry, [IDLE, _process(30, NODE)], {"example.agent": 30})
    assert states["service"].basis == ("process-table",)
    assert [match.via for match in states["service"].processes] == ["exe"]


@pytest.mark.happy
@pytest.mark.parametrize("launchd", [{"example.second": 30}, {"example.first": 99, "example.second": 30}])
def test_compute_run_states_considers_later_launchd_labels(registry, launchd):
    registry[3].launchd_programs = {"example.first": NODE, "example.second": NODE}
    state = _compute(registry, [IDLE, _process(99, NODE), _process(30, NODE)], launchd)["service"]
    assert [match.pid for match in state.processes] == [30]


@pytest.mark.happy
def test_compute_run_states_explicit_uid_controls_attribution(registry, monkeypatch):
    monkeypatch.setattr(runstate.os, "getuid", lambda: USER + 1)
    state = _compute(registry, [IDLE, _process(10, APP)], {})["desktop"]
    assert [match.pid for match in state.processes] == [10]


@pytest.mark.unhappy
def test_compute_run_states_does_not_join_descendants_across_users(registry):
    states = _compute(registry, [IDLE, _process(10, APP), _process(11, NODE, 10, 0), _process(12, NODE, 11)], {})
    assert [match.pid for match in states["desktop"].processes] == [10]
    assert (states["script"].reason, states["script"].detail) == (
        "not-looked-at",
        "1 interpreter process could not be classified",
    )


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("state", "strength", "reason", "processes", "diagnostic"),
    [
        ("maybe", "unknown", None, None, "invalid run-state"),
        ("not-running", "exact", "unexpected", (), "known run-state requires exact process evidence"),
        ("not-running", "exact", None, None, "known run-state requires exact process evidence"),
        ("not-running", "unknown", None, (), "known run-state requires exact process evidence"),
        ("running", "exact", None, (), "process evidence contradicts run-state"),
        (
            "not-running",
            "exact",
            None,
            (runstate.MatchedProcess(12, "exe", "exact"),),
            "process evidence contradicts run-state",
        ),
    ],
)
def test_compute_run_states_evidence_rejects_contradictions(state, strength, reason, processes, diagnostic):
    with pytest.raises(ValueError) as error:
        runstate.RunState(state, strength, ("process-table",), reason, processes)
    assert str(error.value) == diagnostic


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("strength", "reason", "processes"),
    [
        ("unknown", None, None),
        ("unknown", "", None),
        ("unknown", " \n\t", None),
        ("unknown", "outside-vocabulary", None),
        ("exact", "unreadable", None),
        ("unknown", "unreadable", ()),
    ],
)
def test_compute_run_states_run_state_diagnoses_invalid_unknown_evidence(strength, reason, processes):
    with pytest.raises(ValueError) as error:
        runstate.RunState("unknown", strength, ("process-table",), reason, processes)
    assert str(error.value) == "unknown run-state requires a reason code from REASONS and unavailable process evidence"


@pytest.mark.happy
def test_compute_run_states_normalizes_anchor_trailing_slashes(registry):
    anchor = f"{APP}/Contents/ExtensionX"
    registry[0].anchors = (anchor + "///",)
    processes = [IDLE, _process(10, anchor), _process(11, f"{anchor}/Main"), _process(12, f"{anchor}.bak/main")]
    states = _compute(registry, processes, {})
    assert [match.pid for match in states["desktop"].processes] == [10, 11]


@pytest.mark.unhappy
@pytest.mark.parametrize("anchor", ["", "/", "///"])
def test_compute_run_states_ignores_empty_and_root_anchors(registry, anchor):
    registry[0].anchors = (anchor,)
    states = _compute(registry, [IDLE, _process(10, "/Example/bin/unrelated")], {})
    assert states["desktop"].state == "unknown"
    assert (states["desktop"].reason, states["desktop"].detail) == (
        "cannot-be-known-from-disk",
        "no process anchors or service programs were found",
    )


@pytest.mark.happy
def test_compute_run_states_matched_process_attributes_descended_node_to_parent_at_likely_strength(registry):
    states = _compute(registry, [IDLE, _process(10, APP), _process(11, NODE, 10)], {})
    assert states["desktop"].processes == (
        runstate.MatchedProcess(10, "exe", "exact"),
        runstate.MatchedProcess(11, "parent", "likely"),
    )
    assert states["script"].state == "not-running"


@pytest.mark.unhappy
def test_compute_run_states_excludes_vigil_even_when_parent_chain_cycles(registry):
    states = _compute(registry, [IDLE, _process(99, APP, 10), _process(10, APP, 99)], {}, self_pid=99)
    assert states["desktop"].state == "not-running"


@pytest.mark.unhappy
def test_compute_run_states_matched_process_is_absent_for_ambiguous_path_and_launchd_pid(registry):
    registry[0].launchd_programs = {"example.desktop": APP}
    registry[1].anchors = (APP,)
    states = _compute(registry, [IDLE, _process(10, APP)], {"example.desktop": 10})
    for agent_id in ("desktop", "helper"):
        state = states[agent_id]
        assert (state.state, state.reason, state.detail) == (
            "unknown",
            "shared-with-another-agent",
            "executable matches multiple agents",
        )


@pytest.mark.happy
def test_compute_run_states_run_state_reason_code_can_stand_without_detail():
    evidence = runstate.RunState("unknown", "unknown", ("process-table",), "unreadable")
    assert evidence.reason == "unreadable"
    assert evidence.detail is None


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("state", "strength", "reason", "processes", "detail"),
    [
        ("unknown", "unknown", "unreadable", None, ""),
        ("unknown", "unknown", "unreadable", None, " \n"),
        ("unknown", "unknown", "unreadable", None, 17),
        ("not-running", "exact", None, (), "unexpected detail"),
    ],
)
def test_compute_run_states_run_state_rejects_invalid_reason_details(state, strength, reason, processes, detail):
    with pytest.raises(ValueError) as error:
        runstate.RunState(state, strength, ("process-table",), reason, processes, detail=detail)
    assert str(error.value) == "a detail must be non-blank text on an unknown run-state"


@pytest.mark.happy
def test_snapshot_processes_captures_utc_epoch_seconds(monkeypatch):
    stdout = b"10 1 501  Wed Dec  2 16:53:20 2026\n21 1 501  Thu Jan  1 00:00:01 1970\n"
    monkeypatch.setattr(runstate, "_read_output", lambda _argv, **_options: stdout)
    monkeypatch.setattr(runstate, "_load_executable_reader", lambda: lambda _pid: APP)
    monkeypatch.setattr(runstate.os, "getuid", lambda: USER)
    assert runstate.snapshot_processes() == (
        _process(10, APP, started_at=1796230400),
        _process(21, APP, started_at=1),
    )


@pytest.mark.unhappy
@pytest.mark.parametrize("stamp", [b"", b"  -", b"  Thu Jan  1 00:00:00 1970", b"  Bad Feb 30 12:00:00 2026", b"\xff"])
def test_snapshot_processes_preserves_process_when_start_is_unavailable(monkeypatch, stamp):
    monkeypatch.setattr(runstate, "_read_output", lambda _argv, **_options: b"10 1 501 " + stamp + b"\n")
    monkeypatch.setattr(runstate, "_load_executable_reader", lambda: lambda _pid: APP)
    monkeypatch.setattr(runstate.os, "getuid", lambda: USER)
    assert runstate.snapshot_processes() == (_process(10, APP),)


@pytest.mark.happy
def test_compute_run_states_retains_start_times_for_all_match_kinds(registry):
    procs = [
        IDLE,
        _process(11, APP, started_at=1796230400),
        _process(12, None, parent=11, started_at=1796230401),
        _process(30, NODE, started_at=1796230402),
    ]
    states = _compute(registry, procs, {"example.agent": 30})
    matches = (*states["desktop"].processes, *states["service"].processes)
    assert [(proc.via, proc.started_at) for proc in matches] == [
        ("exe", 1796230400),
        ("parent", 1796230401),
        ("launchd", 1796230402),
    ]


@pytest.mark.unhappy
def test_compute_run_states_unknown_start_time_leaves_running_evidence_intact(registry):
    state = _compute(registry, [IDLE, _process(11, APP)], {})["desktop"]
    assert state.state == "running"
    assert state.processes[0].started_at is None


@pytest.mark.happy
@pytest.mark.parametrize(
    ("jobs", "value"),
    [
        ({}, "no"),
        ({"example.agent": 10}, "yes"),
        ({"example.agent": 10, "example.other": 11}, "yes"),
    ],
)
def test_run_state_answers_for_anchored_service(registry, jobs, value):
    agent = registry[3]
    agent.anchors = (NODE,)
    agent.launchd_programs["example.other"] = NODE
    state = _compute([agent], [IDLE, _process(10, NODE)], jobs)[agent.id]

    assert runstate.run_state_answers(state)["run.as_background_service"] == {
        "value": value,
        "strength": "exact",
        "basis": ["service-registration"],
    }


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("jobs", "rival", "reason"),
    [
        (None, False, "unreadable"),
        ({"example.agent": 11}, False, "unreadable"),
        ({"example.agent": 11}, True, "shared-with-another-agent"),
    ],
)
def test_run_state_answers_for_running_agent_with_uncertain_service(registry, jobs, rival, reason):
    agent = registry[3]
    agent.anchors = (APP,)
    agents = [agent]
    processes = [IDLE, _process(10, APP)]
    if rival:
        agents.append(FixtureAgent("rival", launchd_programs=agent.launchd_programs))
        processes.append(_process(11, NODE))
    state = _compute(agents, processes, jobs)[agent.id]

    answers = runstate.run_state_answers(state)
    assert answers["run.running"] == {"value": "yes", "strength": "exact", "basis": ["process-table"]}
    assert answers["run.process_count"] == {
        "value": 1,
        "strength": "exact",
        "basis": ["process-table"],
        "coverage": "partial",
        "missing": [reason],
    }
    assert answers["run.as_background_service"] == {"value": None, "strength": "unknown", "reason": reason}


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("extra_path", "reason"),
    [(None, "unreadable"), (NODE, "not-looked-at")],
)
def test_run_state_answers_for_incomplete_process_count(registry, extra_path, reason):
    agent = registry[2]
    procs = [
        IDLE,
        _process(10, agent.anchors[0]),
        _process(11, extra_path),
        _process(12, None, parent=10),
        _process(13, agent.anchors[0], uid=USER + 1),
    ]
    state = _compute([agent], procs, {})[agent.id]

    assert runstate.run_state_answers(state) == {
        "run.running": {"value": "yes", "strength": "exact", "basis": ["process-table"]},
        "run.process_count": {
            "value": 1,
            "strength": "exact",
            "basis": ["process-table"],
            "coverage": "partial",
            "missing": [reason],
        },
        "run.as_background_service": {"value": "no", "strength": "exact", "basis": ["service-registration"]},
    }


@pytest.mark.unhappy
def test_run_state_answers_leaves_unqueried_service_unknown_without_a_program(registry):
    agent = registry[0]
    state = _compute([agent], [IDLE, _process(10, APP)])[agent.id]

    assert runstate.run_state_answers(state)["run.as_background_service"] == {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
    }

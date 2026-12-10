from __future__ import annotations

import ctypes
import os
import re
import subprocess
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal, Protocol

from vigil.registry import REASONS

_PROCESS_TABLE = ("process-table",)
_LAUNCHD = ("process-table", "service-registration")
_UID_MASK = 2**32 - 1
_NODE_FAMILY = re.compile(r"(?:node|bun|deno)[0-9.]*", re.IGNORECASE)
_LAUNCHD_PID = re.compile(rb"[1-9][0-9]*|-")
_LAUNCHD_STATUS = re.compile(rb"-?[0-9]+")
_HARDWARE_OUTPUT_LIMIT = 128 * 1024
_MACHINE_NAME_LIMIT = 4096
_HARDWARE_PROPERTY = re.compile(rb'^[ \t]*"(IOPlatformUUID|IOPlatformSerialNumber)"[ \t]*=[ \t]*(.*)$', re.MULTILINE)
_HARDWARE_VALUE = {
    b"IOPlatformUUID": re.compile(rb'"([0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})"'),
    b"IOPlatformSerialNumber": re.compile(rb'"([A-Za-z0-9]{1,32})"'),
}
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_Uncertainty = tuple[str, str]


class _Agent(Protocol):
    """Fields supplied by discovery once its registry entries are resolved."""

    @property
    def id(self) -> str: ...

    @property
    def anchors(self) -> tuple[str, ...]: ...

    @property
    def launchd_programs(self) -> Mapping[str, str]: ...

    @property
    def interpreter_hosted(self) -> bool: ...

    @property
    def no_process_reason(self) -> str | None: ...


@dataclass(frozen=True)
class ProcessInfo:
    """A process's IDs, executable path, and start in epoch seconds when available."""

    pid: int
    ppid: int
    uid: int
    executable: str | None
    started_at: int | None = None


@dataclass(frozen=True)
class MatchedProcess:
    """An attributed PID, its start in epoch seconds, and the evidence for the match."""

    pid: int
    via: Literal["exe", "launchd", "parent"]
    strength: Literal["exact", "likely"]
    started_at: int | None = None


@dataclass(frozen=True)
class RunState:
    """An agent's run-state evidence before projection into a record."""

    state: Literal["running", "not-running", "unknown"]
    strength: Literal["exact", "unknown"]
    basis: tuple[str, ...]
    reason: str | None = None
    processes: tuple[MatchedProcess, ...] | None = None
    detail: str | None = None
    service_reason: str | None = None
    service_confirmed: bool = False
    count_reason: str | None = None
    service_pids: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if self.state not in ("running", "not-running", "unknown"):
            raise ValueError("invalid run-state")
        if self.state == "unknown":
            if self.reason not in REASONS or self.strength != "unknown" or self.processes is not None:
                raise ValueError(
                    "unknown run-state requires a reason code from REASONS and unavailable process evidence"
                )
        elif self.reason is not None or self.strength != "exact" or self.processes is None:
            raise ValueError("known run-state requires exact process evidence")
        elif bool(self.processes) != (self.state == "running"):
            raise ValueError("process evidence contradicts run-state")
        if self.detail is not None and not (
            self.state == "unknown" and isinstance(self.detail, str) and self.detail.strip()
        ):
            raise ValueError("a detail must be non-blank text on an unknown run-state")


def run_state_answers(state: RunState) -> dict[str, dict[str, object]]:
    """Project an agent's run-state evidence into record field answers."""
    if state.reason is not None:
        return {"run.running": _unknown_run_answer(state.reason)}

    answers: dict[str, dict[str, object]] = {
        "run.running": {
            "value": "yes" if state.state == "running" else "no",
            "strength": state.strength,
            "basis": list(_PROCESS_TABLE),
        },
    }
    if state.processes:
        # Count only direct matches. Emit a floor when some processes could not be attributed.
        process_count: dict[str, object] = {
            "value": sum(process.via != "parent" for process in state.processes),
            "strength": state.strength,
            "basis": list(_PROCESS_TABLE),
        }
        if state.count_reason is not None:
            process_count.update(coverage="partial", missing=[state.count_reason])
        answers["run.process_count"] = process_count
        if state.service_reason is None:
            answers["run.as_background_service"] = {
                "value": "yes" if state.service_confirmed or state.basis == _LAUNCHD else "no",
                "strength": "exact",
                "basis": ["service-registration"],
            }
        else:
            answers["run.as_background_service"] = _unknown_run_answer(state.service_reason)
    return answers


def _unknown_run_answer(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def run_instance_answers(
    state: RunState, identify: Callable[[int, int], str | None], version_for: Callable[[int], str | None] | None = None
) -> dict[str, object]:
    """Describe directly matched instances using starts and a caller-supplied identity function."""
    if state.reason is not None:
        return _unknown_run_answer(state.reason)
    instances = []
    missing = {state.count_reason} if state.count_reason is not None else set()
    for process in state.processes or ():
        if process.via == "parent":
            continue
        start = process.started_at
        if type(start) is not int or start < 0:
            missing.add("unreadable")
            continue
        try:
            started_on = datetime.fromtimestamp(start, UTC).date().isoformat()
        except (OverflowError, OSError, ValueError):
            missing.add("unreadable")
            continue
        uid = identify(process.pid, start)
        if uid is None:
            missing.add("unreadable")
            continue
        launch = _unknown_run_answer("cannot-be-known-from-disk")
        if process.via == "launchd" or process.pid in state.service_pids:
            launch = {
                "value": "background-service",
                "strength": "exact",
                "basis": ["service-registration"],
            }
        instance: dict[str, object] = {
            "instance_uid": uid,
            "started_on": started_on,
            "rule_sets": [],
            "launched_from": launch,
            "launch_flags": _unknown_run_answer("not-looked-at"),
            "starting_mode": _unknown_run_answer("cannot-be-known-from-disk"),
            "widest_in_force": _unknown_run_answer("cannot-be-known-from-disk"),
        }
        if version_for is not None and (version := version_for(process.pid)) is not None:
            instance["version"] = version
        instances.append(instance)
    if not instances and missing:
        return _unknown_run_answer("unreadable" if "unreadable" in missing else min(missing))
    answer: dict[str, object] = {
        "value": instances,
        "strength": "exact",
        "basis": list(_PROCESS_TABLE),
        "coverage": "partial" if missing else "complete",
    }
    if missing:
        answer["missing"] = sorted(missing)
    return answer


@dataclass(frozen=True)
class HardwareIdentity:
    """Hardware identifiers and stable macOS names with separate lookup reasons."""

    hardware_uuid: str | None = field(repr=False)
    serial_number: str | None = field(repr=False)
    reason: Literal["unreadable"] | None
    computer_name: str | None = field(default=None, repr=False)
    local_host_name: str | None = field(default=None, repr=False)
    computer_name_reason: Literal["unreadable"] | None = "unreadable"
    local_host_name_reason: Literal["unreadable"] | None = "unreadable"


def _read_output(argv: list[str], *, env: dict[str, str] | None = None) -> bytes | None:
    try:
        result = subprocess.run(  # noqa: S603 - callers use fixed absolute system commands.
            argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=False, env=env
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def _read_machine_name(property_name: Literal["ComputerName", "LocalHostName"]) -> str | None:
    output = _read_output(["/usr/sbin/scutil", "--get", property_name], env={"LC_ALL": "C"})
    if not output or len(output) > _MACHINE_NAME_LIMIT:
        return None
    try:
        name = output.decode("utf-8").removesuffix("\n")
    except UnicodeDecodeError:
        return None
    return name if name.strip() and name.isprintable() else None


def read_hardware_identity() -> HardwareIdentity:
    """Read the platform UUID, serial number and two macOS names with independent failures."""
    output = _read_output(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], env={"LC_ALL": "C"})
    identifiers: dict[bytes, str | None] = {}
    if output is not None and len(output) <= _HARDWARE_OUTPUT_LIMIT:
        for property_match in _HARDWARE_PROPERTY.finditer(output):
            key, raw = property_match.groups()
            value = _HARDWARE_VALUE[key].fullmatch(raw.rstrip())
            identifiers[key] = value[1].decode("ascii") if key not in identifiers and value else None
    hardware_uuid = identifiers.get(b"IOPlatformUUID")
    serial_number = identifiers.get(b"IOPlatformSerialNumber")
    computer_name = _read_machine_name("ComputerName")
    local_host_name = _read_machine_name("LocalHostName")
    return HardwareIdentity(
        hardware_uuid=hardware_uuid,
        serial_number=serial_number,
        reason=None if hardware_uuid and serial_number else "unreadable",
        computer_name=computer_name,
        local_host_name=local_host_name,
        computer_name_reason=None if computer_name is not None else "unreadable",
        local_host_name_reason=None if local_host_name is not None else "unreadable",
    )


def _load_executable_reader() -> Callable[[int], str | None]:
    # Darwin proc_pidpath reads the executable vnode's path without consulting argv.
    pidpath = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath
    pidpath.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    pidpath.restype = ctypes.c_int

    def executable(pid: int) -> str | None:
        buffer = ctypes.create_string_buffer(4096)  # Darwin PROC_PIDPATHINFO_MAXSIZE
        if pidpath(pid, buffer, len(buffer)) > 0 and buffer.value.startswith(b"/"):
            return os.fsdecode(buffer.value)
        return None

    return executable


def _start_seconds(value: bytes) -> int | None:
    # macOS ps uses the C locale's date format and emits whole seconds.
    try:
        _, month, day, clock, year = value.decode("ascii").split()
        hour, minute, second = map(int, clock.split(":"))
        started = datetime(int(year), _MONTHS.index(month) + 1, int(day), hour, minute, second, tzinfo=UTC)
    except ValueError:
        return None
    seconds = int(started.timestamp())
    return seconds if seconds > 0 else None


def snapshot_processes() -> tuple[ProcessInfo, ...] | None:
    """Read the macOS process table and same-user executable paths without arguments."""
    try:
        executable = _load_executable_reader()
    except (OSError, AttributeError):
        return None
    output = _read_output(["/bin/ps", "-axww", "-o", "pid=,ppid=,uid=,lstart="], env={"LC_ALL": "C", "TZ": "UTC0"})
    if output is None:
        return None

    rows: dict[int, tuple[int, int, int | None]] = {}
    try:
        for line in output.splitlines():
            pid_field, ppid_field, uid_field, *stamp = line.split(maxsplit=3)
            pid, ppid, uid = map(int, (pid_field, ppid_field, uid_field))
            if not 0 < pid <= 2**31 - 1 or ppid < 0 or not -(2**31) <= uid <= _UID_MASK or pid in rows:
                return None
            # macOS ps prints some unsigned UIDs as signed integers.
            rows[pid] = (ppid, uid & _UID_MASK, _start_seconds(stamp[0]) if stamp else None)
    except ValueError:
        return None

    my_uid = os.getuid()
    processes = []
    for pid, (ppid, uid, started_at) in rows.items():
        path = executable(pid) if uid == my_uid else None
        if uid == my_uid and path is None:
            try:
                os.kill(pid, 0)  # Signal zero checks existence without delivering a signal.
            except ProcessLookupError:
                continue
            except PermissionError:
                pass
        processes.append(ProcessInfo(pid, ppid, uid, path, started_at))
    return tuple(processes)


def snapshot_launchd_pids() -> dict[str, int] | None:
    """Read running launchd labels and their PIDs, or return None on a failed query."""
    output = _read_output(["/bin/launchctl", "list"])
    if output is None:
        return None
    lines = output.splitlines()
    if not lines or lines[0] != b"PID\tStatus\tLabel":
        return None

    jobs: dict[str, int | None] = {}
    try:
        for line in lines[1:]:
            raw_pid, status, raw_label = line.split(b"\t")
            if not (_LAUNCHD_PID.fullmatch(raw_pid) and _LAUNCHD_STATUS.fullmatch(status) and raw_label.strip()):
                return None
            label = raw_label.decode()
            if label in jobs:
                return None
            jobs[label] = None if raw_pid == b"-" else int(raw_pid)
    except ValueError:
        return None
    return {label: pid for label, pid in jobs.items() if pid is not None}


def _subtree(root: int, children: Mapping[int, list[int]]) -> set[int]:
    seen: set[int] = set()
    pending = [root]
    while pending:
        pid = pending.pop()
        if pid not in seen:
            seen.add(pid)
            pending.extend(children.get(pid, ()))
    return seen


def _path_owners(
    processes: Mapping[int, ProcessInfo], anchors_by_agent: Mapping[str, tuple[str, ...]]
) -> dict[int, set[str]]:
    anchors = sorted(
        ((path, agent_id) for agent_id, paths in anchors_by_agent.items() for path in paths),
        key=lambda entry: len(entry[0]),
        reverse=True,
    )
    owners: dict[int, set[str]] = {}
    for pid, process in processes.items():
        path = process.executable
        if path is None:
            continue
        best = 0
        for anchor, agent_id in anchors:
            if len(anchor) < best:
                break
            if path == anchor or path.startswith(anchor + "/"):
                owners.setdefault(pid, set()).add(agent_id)
                best = len(anchor)
    return owners


def _launchd_owners(
    agents: Sequence[_Agent],
    launchd_pids: Mapping[str, int] | None,
    processes: Mapping[int, ProcessInfo],
    excluded: set[int],
    uid: int,
    path_owners: Mapping[int, set[str]],
) -> tuple[dict[int, set[str]], dict[str, _Uncertainty]]:
    owners: dict[int, set[str]] = {}
    doubts: dict[str, _Uncertainty] = {}
    for agent in agents:
        if launchd_pids is None:
            if agent.launchd_programs:
                doubts[agent.id] = ("unreadable", "launchd could not be queried")
            continue
        for label, program in agent.launchd_programs.items():
            pid = launchd_pids.get(label)
            if pid is None or pid in excluded:
                continue
            process = processes.get(pid)
            if process is None:
                doubts[agent.id] = ("unreadable", "launchd PID is absent from the process snapshot")
            elif process.uid != uid:
                doubts[agent.id] = ("cannot-be-known-from-disk", "launchd PID belongs to a different user")
            elif process.executable is None:
                doubts[agent.id] = ("unreadable", "launchd PID executable could not be read")
            elif process.executable != program:
                doubts[agent.id] = ("cannot-be-known-from-disk", "launchd PID has a different executable")
            elif pid in path_owners and agent.id not in path_owners[pid]:
                doubts[agent.id] = ("cannot-be-known-from-disk", "launchd PID matches a different agent's executable")
            else:
                owners.setdefault(pid, set()).add(agent.id)
    return owners, doubts


def _direct_matches(
    path_owners: Mapping[int, set[str]],
    service_owners: Mapping[int, set[str]],
    doubts: dict[str, _Uncertainty],
    processes: Mapping[int, ProcessInfo],
) -> tuple[dict[int, tuple[str, MatchedProcess]], set[int]]:
    matches: dict[int, tuple[str, MatchedProcess]] = {}
    ambiguous: set[int] = set()
    for owners, via, detail in (
        (path_owners, "exe", "executable matches multiple agents"),
        (service_owners, "launchd", "launchd PID matches multiple agents"),
    ):
        for pid, agents in owners.items():
            if len(agents) > 1:
                ambiguous.add(pid)
                doubts.update(dict.fromkeys(agents, ("shared-with-another-agent", detail)))
            elif pid not in ambiguous:
                matches.setdefault(
                    pid, (next(iter(agents)), MatchedProcess(pid, via, "exact", processes[pid].started_at))
                )
    return matches, ambiguous


def _descendant_matches(
    direct: Mapping[int, tuple[str, MatchedProcess]],
    children: Mapping[int, list[int]],
    blocked: set[int],
) -> dict[int, str]:
    descended: dict[int, str] = {}
    for root, (owner, _) in direct.items():
        pending = list(children.get(root, ()))
        while pending:
            pid = pending.pop()
            if pid in blocked or pid in direct or pid in descended:
                continue
            descended[pid] = owner
            pending.extend(children.get(pid, ()))
    return descended


def _count_reason(count: int, noun: str, predicate: str) -> str:
    plural = "" if count == 1 else "es"
    return f"{count} {noun}{plural} could not be {predicate}"


def compute_run_states(
    agents: Sequence[_Agent],
    processes: Sequence[ProcessInfo] | None,
    launchd_pids: Mapping[str, int] | None = None,
    *,
    self_pid: int | None = None,
    uid: int | None = None,
) -> dict[str, RunState]:
    """Match one process snapshot against discovered agent paths and service programs."""
    by_pid = {process.pid: process for process in processes or ()}
    if not processes or len(by_pid) != len(processes):
        if processes is None:
            detail = "process sweep failed"
        elif not processes:
            detail = "process sweep returned no processes"
        else:
            detail = "process sweep contains duplicate PIDs"
        return {
            agent.id: RunState("unknown", "unknown", _PROCESS_TABLE, "unreadable", detail=detail) for agent in agents
        }

    uid = os.getuid() if uid is None else uid
    children: dict[int, list[int]] = defaultdict(list)
    for pid, process in by_pid.items():
        children[process.ppid].append(pid)

    excluded = _subtree(os.getpid() if self_pid is None else self_pid, children)
    candidates = {pid: proc for pid, proc in by_pid.items() if pid not in excluded and proc.uid == uid}
    anchors_by_agent = {
        agent.id: tuple(path for anchor in agent.anchors if (path := anchor.rstrip("/"))) for agent in agents
    }
    paths = _path_owners(candidates, anchors_by_agent)
    services, service_doubts = _launchd_owners(agents, launchd_pids, by_pid, excluded, uid, paths)
    doubts = service_doubts.copy()
    direct, ambiguous = _direct_matches(paths, services, doubts, candidates)
    descended = _descendant_matches(direct, children, (by_pid.keys() - candidates.keys()) | ambiguous)

    found: dict[str, list[MatchedProcess]] = defaultdict(list)
    service_matches: dict[str, list[int]] = defaultdict(list)
    service_reasons = {agent_id: reason for agent_id, (reason, _) in service_doubts.items()}
    for pid in ambiguous:
        service_reasons.update(dict.fromkeys(services.get(pid, ()), "shared-with-another-agent"))
    for owner, process in direct.values():
        found[owner].append(process)
        if process.pid not in ambiguous and owner in services.get(process.pid, ()):
            service_matches[owner].append(process.pid)
    # A Node agent started by another agent is attributed to its parent as likely.
    # Ancestry identifies the parent, while the child's script identity stays unknown.
    for pid, owner in descended.items():
        found[owner].append(MatchedProcess(pid, "parent", "likely", by_pid[pid].started_at))

    unreadable = opaque = 0
    for pid, process in candidates.items():
        if pid in direct or pid in descended:
            continue
        if process.executable is None:
            unreadable += 1
        elif _NODE_FAMILY.fullmatch(process.executable.rsplit("/", 1)[-1]):
            opaque += 1

    states = {}
    for agent in agents:
        matches = tuple(sorted(found[agent.id], key=lambda process: process.pid))
        uncertainty = doubts.get(agent.id)
        if uncertainty is None and unreadable:
            uncertainty = ("unreadable", _count_reason(unreadable, "process", "read"))
        elif uncertainty is None and opaque and agent.interpreter_hosted:
            uncertainty = ("not-looked-at", _count_reason(opaque, "interpreter process", "classified"))

        if matches:
            basis = _LAUNCHD if any(process.via == "launchd" for process in matches) else _PROCESS_TABLE
            service_confirmed = agent.id in service_matches
            service_reason = "unreadable" if launchd_pids is None else service_reasons.get(agent.id)
            states[agent.id] = RunState(
                "running",
                "exact",
                basis,
                processes=matches,
                service_reason=None if service_confirmed else service_reason,
                service_confirmed=service_confirmed,
                count_reason=uncertainty[0] if uncertainty else None,
                service_pids=tuple(sorted(service_matches.get(agent.id, ()))),
            )
            continue

        basis = _LAUNCHD if agent.launchd_programs else _PROCESS_TABLE
        if not anchors_by_agent[agent.id] and not agent.launchd_programs:
            detail = (agent.no_process_reason or "").strip() or "no process anchors or service programs were found"
            uncertainty = ("cannot-be-known-from-disk", detail)
        if uncertainty is None:
            states[agent.id] = RunState("not-running", "exact", basis, processes=())
        else:
            reason, detail = uncertainty
            states[agent.id] = RunState("unknown", "unknown", basis, reason, detail=detail)
    return states

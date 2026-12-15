"""Run one scan: discovery, run-state and the readers, then write the record file through vigil.record.

The scan reads nothing itself. Every location and snapshot comes from the caller's machine mapping, and each
package is called on its own: one that raises is recorded as a failed reader and the fields it feeds are unknown,
while the rest of the scan goes on. A field the record always carries that no reader supplies is unknown with reason
no-reader. A machine fact of the wrong shape is left out rather than losing the file.
"""

from __future__ import annotations

import re
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from vigil.discovery import InstallFacts, Roots, _DiscoveredAgent, discover, sweep_unlisted
from vigil.discovery.projects import discover_claude_projects
from vigil.readers._common import _unknown
from vigil.readers.claude_code import USER_SETTINGS_RELPATH, read_claude_code_rules
from vigil.readers.claude_code_transcripts import default_claude_code_transcripts_dir
from vigil.record import RecordError, install_widest_in_force, instance_uid, write_record
from vigil.record.rollup import CODEX_INSTALL_MODE_PRODUCTS
from vigil.registry import FEATURE_FIELDS, KNOWN_AGENTS, REGISTRY_VERSION, TIER_AGENT, Agent, RegistryEntry, Tri
from vigil.runstate import ProcessInfo, compute_run_states, run_instance_answers, run_state_answers
from vigil.runstate.exposure import listening_answers
from vigil.scan._readers import credentials_in_reach, product_answers

_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
_ARCHES = ("arm64", "x86_64")
_TYPE_CAPTIONS = {0: "Unknown", 1: "Native"}
_ALWAYS_ON = ("app", "native-program", "package")
_RAN = {"state": "ran"}
_FAILED = {"state": "failed", "reason": "unreadable"}
_NOT_LOOKED_AT = {"state": "skipped", "reason": "not-looked-at"}

ALWAYS_WRITTEN_ITEM = ("enabled", "install.kind", "install.state", "install.identifier", "run.running")
ALWAYS_WRITTEN_ITEM += ("exposure.listening",)
"""Fields every item record carries (record format, 'Which fields are written')."""
ALWAYS_WRITTEN_AGENT = ("install.source", "install.versions_on_disk", "install.copies", "run.instances")
ALWAYS_WRITTEN_AGENT += ("run.last_active_at", "run.ever_used", "permissions.agent.managed_settings")
ALWAYS_WRITTEN_AGENT += ("credentials.in_reach", "credentials.used", "connections.remote_relay")
ALWAYS_WRITTEN_AGENT += ("connections.account_connectors", "activity.tool_uses")
"""Fields every agent record carries besides."""
SCAN_ANSWERS_NOT_YET_READ = ("machine.management", "scan_coverage.full_disk_access", "unreadable_processes")
SCAN_ANSWERS_NOT_YET_READ += ("unattributed_runtime_processes", "unrecognised")
"""Scan-record answers no package produces yet."""
_SETTINGS_FIELDS = (
    "permissions.agent.rule_sets",
    "permissions.agent.widest_configured",
    "permissions.agent.widest_in_force",
)
_PROJECT_READERS = frozenset({"claude-code", "claude-desktop", "codex-cli", "chatgpt-desktop", "cursor"})
_PROJECT_FIELDS = ("permissions.agent.projects", *_SETTINGS_FIELDS, "permissions.agent.sandbox")
"""Claude Code answers that read project folders, so a project discovery missed leaves them partial."""
ACTIVITY_WINDOW_DAYS = 7
"""The activity window is always 7 days (record format, Agent record, 'activity')."""


class ScanError(Exception):
    """The scan cannot run or its file cannot be written. The message never repeats a value it was given."""


def _registry_mapping() -> dict[str, object]:
    entries = {
        entry.slug: {
            "name": entry.name,
            "record_type": "agent" if entry.tier == TIER_AGENT else "ai_app",
            "tier_reason": entry.tier_reason,
            "type_id": entry.ocsf_type_id,
            "type": _TYPE_CAPTIONS.get(entry.ocsf_type_id),
            "flags": list(entry.flags),
        }
        for entry in KNOWN_AGENTS
    }
    return {"version": REGISTRY_VERSION, "entries": entries}


def _snapshot(processes: object) -> tuple[ProcessInfo, ...] | None:
    if isinstance(processes, list | tuple) and all(isinstance(process, ProcessInfo) for process in processes):
        return tuple(processes)
    return None


def _whole(number: object) -> int | None:
    return number if type(number) is int and number >= 0 else None


def _discover(roots: Roots, readers: dict[str, dict]) -> tuple[Agent, ...] | None:
    try:
        agents = tuple(discover(KNOWN_AGENTS, roots))
    except Exception:  # noqa: BLE001 - a package that raises is a failed reader; the scan goes on.
        readers["install-identity"] = dict(_FAILED)
        return None
    readers["install-identity"] = dict(_RAN)
    return agents


def _instance_version(agent: Agent, executable: str | None) -> str | None:
    if not isinstance(agent, _DiscoveredAgent) or executable is None:
        return None
    for anchor, version in agent.version_anchors:
        if executable == anchor or executable.startswith(anchor + "/"):
            return version
    return None


def _run_states(machine: Mapping, installed: list[Agent], readers: dict[str, dict]) -> dict[str, dict]:
    hardware_uuid = machine.get("hardware_uuid")

    def identify(pid: int, start: int) -> str | None:
        if not isinstance(hardware_uuid, str):
            return None
        try:
            return instance_uid(hardware_uuid, pid, start)
        except ValueError:
            return None

    launchd = machine.get("launchd_pids")
    snapshot = _snapshot(machine.get("processes"))
    try:
        states = compute_run_states(
            installed,
            snapshot,
            launchd if isinstance(launchd, Mapping) else None,
            self_pid=_whole(machine.get("self_pid")),
            uid=_whole(machine.get("user_id")),
        )
        executables = {process.pid: process.executable for process in snapshot or ()}
        answers = {
            agent.id: {
                **run_state_answers(states[agent.id]),
                "run.instances": run_instance_answers(
                    states[agent.id],
                    identify,
                    lambda pid, owner=agent: _instance_version(owner, executables.get(pid)),
                ),
            }
            for agent in installed
        }
    except Exception:  # noqa: BLE001 - a package that raises is a failed reader; the scan goes on.
        readers["processes"] = dict(_FAILED)
        return {
            agent.id: {"run.running": _unknown("unreadable"), "run.instances": _unknown("unreadable")}
            for agent in installed
        }
    for agent in installed:
        _unread_service(agent, answers[agent.id])
    readers["processes"] = dict(_RAN) if snapshot is not None else dict(_FAILED)
    readers["listening-sockets"] = dict(_RAN)
    for agent in installed:
        try:
            answers[agent.id].update(listening_answers(states[agent.id]))
        except Exception:  # noqa: BLE001 - a package that raises is a failed reader; the scan goes on.
            readers["listening-sockets"] = dict(_FAILED)
            answers[agent.id]["exposure.listening"] = _unknown("unreadable")
    return answers


def _unread_service(agent: Agent, answers: dict[str, object]) -> None:
    """A registered LaunchAgent discovery could not read leaves no service program for run-state to match, so "no
    background service" would be a guess: the answer is unknown, with discovery's reason."""
    service = answers.get("run.as_background_service")
    missing = agent.launchd_missing if isinstance(agent, _DiscoveredAgent) else ()
    if missing and isinstance(service, dict) and service.get("value") == "no":
        answers["run.as_background_service"] = _unknown("unreadable" if "unreadable" in missing else missing[0])


def _settings(machine: Mapping, roots: Roots, readers: dict[str, dict], version: object) -> dict[str, dict]:
    managed = machine.get("claude_code_managed_settings")
    # With no managed path supplied, none is built or opened: the reader reads the user and project scopes and
    # marks the managed scope not looked at.
    managed = managed if isinstance(managed, Path) else None
    try:
        answers = read_claude_code_rules(
            managed_path=managed,
            user_path=roots.home / USER_SETTINGS_RELPATH,
            home=roots.home,
            project_dirs=machine.get("project_dirs"),
        )
    except Exception:  # noqa: BLE001 - a package that raises is a failed reader; the scan goes on.
        readers["agent-settings"] = dict(_FAILED)
        return {field: _unknown("unreadable") for field in _SETTINGS_FIELDS}
    readers["agent-settings"] = dict(_RAN)
    # The install-wide answer: defaultMode in the order of claims R2, launch flags a gap (owner, 2026-12-04).
    widest = install_widest_in_force(answers.get(_SETTINGS_FIELDS[0]), agent_id="claude-code", version=version)
    return {**answers, "permissions.agent.widest_in_force": widest}


def _projects(machine: Mapping, roots: Roots, readers: dict[str, dict]) -> tuple[object, tuple[str, ...]]:
    """The project folders: the caller's when it gives them, else those found in Claude Code's project store under
    the home folder, with discovery's gap reasons (PR #66). Discovery that raises is failed: no folders, unreadable."""
    if "project_dirs" in machine:
        return machine["project_dirs"], ()
    try:
        found = discover_claude_projects(default_claude_code_transcripts_dir(roots.home), roots.home)
    except Exception:  # noqa: BLE001 - a package that raises is a failed reader; the scan goes on.
        readers["project-discovery"] = dict(_FAILED)
        return [], ("unreadable",)
    readers["project-discovery"] = dict(_RAN)
    return list(found.project_dirs), tuple(found.missing)


def _with_gaps(answers: dict[str, object], gaps: Sequence[str]) -> None:
    """Mark every known answer that reads projects partial, with the projects' gap reasons added to its own."""
    for field in _PROJECT_FIELDS:
        answer = answers.get(field)
        if not gaps or not isinstance(answer, dict) or answer.get("strength") == "unknown":
            continue
        earlier = answer.get("missing") if answer.get("coverage") == "partial" else []
        answer["missing"] = sorted({*(earlier if isinstance(earlier, list) else []), *gaps})
        answer["coverage"] = "partial"


def _vendor_relay(entry: RegistryEntry) -> dict[str, object]:
    """The relay as the vendor documents it, for an agent no reader answers it for; unknown where no page says."""
    if not entry.remote_relay:
        return _unknown("undocumented-by-vendor")
    basis = ["registry", "vendor-documentation"]
    return {"value": entry.remote_relay, "strength": entry.remote_relay_strength, "basis": basis}


def _install_answers(facts: InstallFacts, *, is_agent: bool) -> dict[str, object]:
    def answer(value: object, missing: tuple[str, ...], reason: str, strength: str = "exact") -> dict[str, object]:
        if value is None:
            reasons = {reason, *missing}
            if reasons & {"unreadable", "not-looked-at"}:
                return _unknown(reasons)
            return _unknown(reason)
        basis = [facts.basis]
        if value == "vendor-download":
            basis.append("vendor-documentation")
        result = {"value": value, "strength": strength, "basis": basis}
        if missing:
            result.update(coverage="partial", missing=list(missing))
        elif isinstance(value, list):
            result["coverage"] = "complete"
        return result

    # A candidate with no readable version could be newer than the highest version observed.
    selection_gaps = facts.selection_missing
    fields = {
        "install.state": answer(
            facts.state, selection_gaps, facts.state_reason, "likely" if facts.state == "ok" else "exact"
        ),
        "install.identifier": answer(facts.identifier, selection_gaps, "cannot-be-known-from-disk"),
    }
    if not is_agent:
        return fields
    return {
        **fields,
        "install.source": answer(facts.source, selection_gaps, facts.source_reason, "likely"),
        "install.versions_on_disk": answer(
            list(facts.versions) if facts.versions or not facts.versions_missing else None,
            facts.versions_missing,
            "cannot-be-known-from-disk",
        ),
        "install.copies": answer(facts.copies or None, facts.missing, "cannot-be-known-from-disk"),
    }


def _copy_codex_mode(instances: list[dict], mode: dict[str, object]) -> None:
    value = mode.get("value")
    for instance in instances:
        instance["starting_mode"] = dict(mode)
        if value is not None and value != "bypass":
            # No claims row says Codex sets aside allow rules in any non-bypass mode.
            instance["dropped_in_starting_mode"] = {
                "value": {"low": 0, "high": 0},
                "strength": "likely",
                "basis": ["vendor-documentation"],
            }
        if value in ("auto", "bypass"):
            instance["widest_in_force"] = {
                **{k: mode[k] for k in ("strength", "basis", "coverage", "missing") if k in mode},
                "value": f"{value}-mode",
            }
        elif isinstance(reason := mode.get("reason"), str):
            instance["widest_in_force"] = _unknown(reason)


def _item_fields(entry: RegistryEntry, agent: Agent, found: dict[str, object]) -> dict[str, object]:
    fields: dict[str, object] = {
        "install.kind": {"value": entry.install_kind, "strength": "exact", "basis": ["registry"]}
    }
    if entry.install_kind in _ALWAYS_ON:
        fields["enabled"] = {"value": "yes", "strength": "exact", "basis": ["registry"]}
    if isinstance(agent.version, str) and _VERSION.fullmatch(agent.version):
        fields["ai_agent.version"] = agent.version
    if isinstance(agent, _DiscoveredAgent):
        fields.update(_install_answers(agent.install, is_agent=entry.tier == TIER_AGENT))
    fields.update(found)
    if entry.tier == TIER_AGENT:
        fields["activity.window_days"] = ACTIVITY_WINDOW_DAYS
        fields.setdefault("connections.remote_relay", _vendor_relay(entry))
        fields.setdefault("connections.account_connectors", _unknown("held-in-vendor-account"))
    always = ALWAYS_WRITTEN_ITEM + (ALWAYS_WRITTEN_AGENT if entry.tier == TIER_AGENT else ())
    always += tuple(field for feature in entry.features for field in FEATURE_FIELDS[feature])
    for path in always:
        fields.setdefault(path, _unknown("no-reader"))
    if entry.tier != TIER_AGENT:
        fields.pop("run.instances", None)
    instances_answer = fields.get("run.instances")
    instances = instances_answer.get("value") if isinstance(instances_answer, dict) else None
    if isinstance(instances, list) and instances:
        # The settings readers have finished the install-wide roll-up using the configured mode.
        mode = fields.pop("permissions.agent.starting_mode", None)
        if entry.slug in CODEX_INSTALL_MODE_PRODUCTS and isinstance(mode, dict):
            _copy_codex_mode(instances, mode)
    return fields


def _not_installed(agents: tuple[Agent, ...] | None) -> dict[str, object]:
    if agents is None:
        return _unknown("unreadable")
    absent = sorted(agent.id for agent in agents if agent.installed.state is Tri.NO)
    unsettled = sorted({agent.installed.reason for agent in agents if agent.installed.state is Tri.UNKNOWN})
    answer: dict[str, object] = {"value": absent, "strength": "exact", "basis": ["file-metadata"]}
    answer["coverage"] = "partial" if unsettled else "complete"
    if unsettled:
        answer["missing"] = unsettled
    return answer


def _possible_tools(roots: Roots, readers: dict[str, dict]) -> dict[str, object]:
    """The unlisted-tool sweep: possible AI tools, not assessed. Known products' own folders are not reported."""
    known = [roots.home / name for name in (".claude", ".codex", ".gemini")]
    try:
        swept = sweep_unlisted(KNOWN_AGENTS, roots, known_config_dirs=known)
    except Exception:  # noqa: BLE001 - a package that raises is a failed reader; the scan goes on.
        readers["unlisted-sweep"] = dict(_FAILED)
        return _unknown("unreadable")
    readers["unlisted-sweep"] = dict(_RAN)
    tools = [{"name": tool.name, "signal": tool.signal} for tool in swept.hits]
    answer: dict[str, object] = {"value": tools, "strength": "exact", "basis": ["file-metadata"]}
    answer["coverage"] = "partial" if swept.missing else "complete"
    return {**answer, "missing": sorted(swept.missing)} if swept.missing else answer


def _scan_fields(machine: Mapping, agents: tuple[Agent, ...] | None, readers: dict, seconds: int) -> dict:
    fields: dict[str, object] = {"scan.duration_seconds": seconds, "machine.os": "macOS"}
    tool_version, os_version, arch = machine.get("tool_version"), machine.get("os_version"), machine.get("arch")
    if isinstance(tool_version, str) and _VERSION.fullmatch(tool_version):
        fields["scan.tool_version"] = tool_version
    if isinstance(os_version, str) and _VERSION.fullmatch(os_version):
        fields["machine.os_version"] = os_version
    if arch in _ARCHES:
        fields["machine.arch"] = arch
    fields["scan_coverage.readers"] = readers
    fields["not_installed"] = _not_installed(agents)
    fields["possible_tools"] = _possible_tools(machine["roots"], readers)
    for path in SCAN_ANSWERS_NOT_YET_READ:
        fields[path] = _unknown("no-reader")
    return fields


def write_scan(
    machine: Mapping[str, object],
    out_dir: Path,
    *,
    omit: Sequence[str] = (),
    managed_omit: Sequence[str] | None = None,
    machine_id: str | None = None,
) -> Path:
    """Run discovery, run-state and the readers on the caller's machine mapping and write one record file."""
    started = time.monotonic()
    roots = machine.get("roots") if isinstance(machine, Mapping) else None
    if not isinstance(roots, Roots):
        raise ScanError("the machine mapping does not give the discovery roots")
    readers: dict[str, dict] = {}
    agents = _discover(roots, readers)
    installed = [agent for agent in agents or () if agent.installed.state is Tri.YES]
    found: dict[str, dict[str, object]] = {agent.id: {} for agent in installed}
    for uid, answers in _run_states(machine, installed, readers).items():
        found[uid].update(answers)
    # Project folders feed Claude Code's, Claude Desktop's, Codex's (#122) and Cursor's answers: discovery runs for any.
    wanted = bool(_PROJECT_READERS & set(found))
    project_dirs, project_gaps = _projects(machine, roots, readers) if wanted else (None, ())
    machine = {**machine, "project_dirs": project_dirs, "project_gaps": project_gaps}
    if "claude-code" in found:
        version = next(agent.version for agent in installed if agent.id == "claude-code")
        found["claude-code"].update(_settings(machine, roots, readers, version))
    entries = {entry.slug: entry for entry in KNOWN_AGENTS}
    tools = [agent for agent in installed if entries[agent.id].tier == TIER_AGENT]
    in_reach = credentials_in_reach(roots, readers) if tools else {}
    for agent in installed:
        found[agent.id].update(product_answers(agent, machine, roots, readers))
        found[agent.id].update(in_reach if agent in tools else {})
    if "claude-code" in found:
        _with_gaps(found["claude-code"], project_gaps)
    for name in ("agent-settings", "transcripts", "credentials-in-reach"):
        readers.setdefault(name, dict(_NOT_LOOKED_AT))
    agent_fields = {agent.id: _item_fields(entries[agent.id], agent, found[agent.id]) for agent in installed}
    seconds = max(0, int(time.monotonic() - started))
    identity = ("serial_number", "host_name", "account_name", "computer_name", "local_host_name")
    record_machine = {key: machine.get(key) for key in ("hardware_uuid", "user_id", "now", *identity)}
    named = all(isinstance(machine.get(key), str) and machine.get(key) for key in identity)
    readers["machine-identity"] = dict(_RAN) if named else dict(_FAILED)
    record_machine["registry"] = _registry_mapping()
    try:
        return write_record(
            record_machine,
            _scan_fields(machine, agents, readers, seconds),
            agent_fields,
            out_dir,
            omit=omit,
            managed_omit=managed_omit,
            machine_id=machine_id,
        )
    except RecordError as refused:
        raise ScanError(str(refused)) from None

"""Broken variants of the document's worked examples, one rule broken in each.

Used twice: to show the test-side checks catch each breach (no product code
needed), and to require the product's ``validate_line`` to catch it too.
"""

from __future__ import annotations

from collections.abc import Callable

from tests.record import spec


def _at(line: dict, dotted: str) -> dict:
    node: object = line
    for key in dotted.split("."):
        node = node[int(key)] if isinstance(node, list) else node[key]
    if not isinstance(node, dict):
        raise TypeError(f"{dotted} is not a map in the example")
    return node


def _set(dotted: str, key: str, value: object) -> Callable[[dict], None]:
    def change(line: dict) -> None:
        _at(line, dotted)[key] = value

    return change


def _drop(dotted: str, key: str) -> Callable[[dict], None]:
    def change(line: dict) -> None:
        del _at(line, dotted)[key]

    return change


def _drop_top(key: str) -> Callable[[dict], None]:
    def change(line: dict) -> None:
        del line[key]

    return change


def _bad_reference(line: dict) -> None:
    _at(line, "run.instances.value.0")["rule_sets"][0] = "p0/project"


def _all_parts_stronger(line: dict) -> None:
    used = _at(line, "credentials.used")
    used["strength"] = "likely"
    for entry in used["value"]:
        entry.update({"strength": "exact", "basis": ["transcript"]})


def _native_app(line: dict) -> None:
    line["ai_agent"].update({"type_id": 1, "type": "Native"})


def _install_mode_beside_instances(line: dict) -> None:
    instance = _at(line, "run.instances.value.0")
    _at(line, "permissions.agent")["starting_mode"] = dict(instance["starting_mode"])


def _bypass_with_a_range(line: dict) -> None:
    instance = _at(line, "run.instances.value.0")
    instance["starting_mode"].update({"value": "bypass", "determined_by": "launch-flag"})
    instance["widest_in_force"].update({"value": "bypass-mode"})


def _unknown_mode_with_a_range(line: dict) -> None:
    range_answer = {"value": {"low": 0, "high": 0}, "strength": "likely", "basis": ["settings-file"]}
    _at(line, "run.instances.value.0")["dropped_in_starting_mode"] = range_answer


def _agent_field_on_an_app(line: dict) -> None:
    line["permissions"]["agent"] = {"sandbox": {"value": "off", "strength": "exact", "basis": ["settings-file"]}}


_INSTANCE = "run.instances.value.0"

# (what is broken, example number, the change that breaks it)
MUTATIONS: tuple[tuple[str, int, Callable[[dict], None]], ...] = (
    ("a boolean for a yes/no answer", 2, _set("enabled", "value", True)),
    ("an unknown answer with a value", 1, _set("install.publisher_confirmed", "value", "no")),
    ("an unknown answer without a reason", 1, _drop("install.publisher_confirmed", "reason")),
    ("a null value on an answer that is not unknown", 2, _set("run.running", "value", None)),
    ("an answer without a strength", 2, _drop("enabled", "strength")),
    ("an empty basis", 2, _set("install.kind", "basis", [])),
    ("a path as a basis", 2, _set("install.kind", "basis", ["/etc/hosts"])),
    ("a reason outside the vocabulary", 1, _set("permissions.os.privacy_grants", "reason", "because")),
    ("a word standing in for unknown", 2, _set("install.team_id", "value", "n/a")),
    ("a list answer without coverage", 2, _drop("exposure.listening", "coverage")),
    ("activity.tool_uses without coverage", 1, _drop("activity.tool_uses", "coverage")),
    ("partial coverage without missing", 1, _drop("permissions.agent.projects", "missing")),
    ("a flag whose basis is not the registry", 2, _set("flags.0", "basis", ["socket-table"])),
    ("a whole that is not the weakest part", 1, _all_parts_stronger),
    ("widest_in_force stronger than its starting mode", 1, _set(f"{_INSTANCE}.widest_in_force", "strength", "exact")),
    ("permissions.agent.starting_mode beside instances", 1, _install_mode_beside_instances),
    ("widest_configured without coverage", 6, _drop("permissions.agent.widest_configured", "coverage")),
    ("a machine id of the wrong shape", 2, _set("machine", "uid", "not-hex")),
    ("a missing common field", 2, _drop("disclosure", "source")),
    ("a rule-set reference of the wrong form", 1, _bad_reference),
    ("a value outside its vocabulary", 2, _set("install.kind", "value", "quantum-installer")),
    ("an ai_app that is not type 0", 2, _native_app),
    ("a name over the cap", 2, _set("ai_agent", "name", "n" * 121)),
    ("a control character in a name", 2, _set("install.certificate_name", "value", "Example\u0007Models")),
    ("a time of day", 1, _set("run.last_active_on", "value", "2026-12-01T10:22:00Z")),
    ("rule shapes without the include name", 1, _set("permissions.agent.rule_sets.value.0", "rule_shapes", [])),
    ("a dropped range that is not the table's", 1, _set(f"{_INSTANCE}.dropped_in_starting_mode.value", "low", 0)),
    (
        "widest_configured that is not the widest group",
        1,
        _set("permissions.agent.widest_configured", "value", "bare-tool-name"),
    ),
    ("a project reference of the wrong form", 1, _set("permissions.agent.rule_sets.value.1", "project", "project-one")),
    ("a string over the cap that is not a name", 2, _set("ai_agent", "version", "9" * 121)),
    ("an upper-case derived id", 2, _set("context", "user_uid", "0F1E2D3C4B5A6978")),
    ("a listening owner outside the vocabulary", 2, _set("exposure.listening.value.0", "owner", "somebody")),
    ("partly sandboxed without component counts", 2, _set("permissions.os.sandboxed", "value", "partly")),
    ("a not-applicable reason", 1, _set("permissions.os.privacy_grants", "reason", "not-applicable")),
    ("an item record without flags", 1, _drop_top("flags")),
    ("a registry id of the wrong shape", 2, _set("ai_agent", "uid", "Example Model Server")),
    ("a version of the wrong shape", 2, _set("ai_agent", "version", "0.9.3 (beta build)")),
    ("a reader state outside the vocabulary", 7, _set("scan_coverage.readers.processes", "state", "maybe")),
    ("complete coverage on an answer that is not composite", 2, _set("run.running", "coverage", "complete")),
    ("a dropped range for a session started in bypass mode", 1, _bypass_with_a_range),
    ("a dropped range for a session whose starting mode is unknown", 4, _unknown_mode_with_a_range),
    (
        "a field no table names",
        2,
        _set("run", "uptime_days", {"value": 3, "strength": "exact", "basis": ["process-table"]}),
    ),
    ("one field of a feature left out", 4, _drop("permissions.agent", "widest_configured")),
    ("an always-written agent field left out", 6, _drop("install", "copies")),
    ("a team id beside an unsigned signature", 2, _set("install.signature", "value", "unsigned")),
    ("a signature without one of its companions", 2, _drop("install", "publisher_confirmed")),
    ("an ai_app field from a feature that does not apply to apps", 2, _agent_field_on_an_app),
    ("an ai_agent.version that is not the highest on disk", 1, _set("ai_agent", "version", "4.1.0")),
    ("an activity window other than the document's", 4, _set("activity", "window_days", 30)),
    ("a credentials.used window other than the document's", 1, _set("credentials.used", "window_days", 14)),
    ("a port outside its range", 2, _set("exposure.listening.value.0", "port", 70000)),
    ("a team id of the wrong shape", 2, _set("install.team_id", "value", "example456")),
    (
        "a plugin-defined name on a server that is not a plugin's",
        6,
        _set("connections.tool_servers.value.0", "name", "plugin-defined-1"),
    ),
    ("a user-defined name on a plugin's server", 1, _set("connections.tool_servers.value.1", "name", "user-defined-2")),
)

MUTATION_IDS = [label for label, _number, _change in MUTATIONS]


def mutated(number: int, change: Callable[[dict], None]) -> dict:
    """Return a copy of one worked example with one rule broken."""
    line = spec.example(number)
    change(line)
    return line

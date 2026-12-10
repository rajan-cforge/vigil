"""Test-side checks of one record line against the rules the design document states.

These are the tests' own reading of the document, independent of any product
code. Each check returns a list of problems that name a path in the line and the
rule broken; an empty list means the line conforms. Problems never quote a value
read from a record, only where it sits.
"""

from __future__ import annotations

import functools
import json
import re
from collections.abc import Iterator, Mapping

from tests.record import spec

HEX16 = re.compile(r"^[0-9a-f]{16}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
UTC_SECOND = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
PROGRAM = re.compile(r"^[A-Za-z0-9._+-]{1,40}$")
OTHER_PROGRAM = "[other]"

# Values the document forbids as a stand-in for "unknown" ("Strength", rules).
STAND_INS = frozenset({"unknown", "not-confirmed", "n/a", ""})

# The two map-valued fields the document names as composite ("Composite answers").
COMPOSITE_MAPS = frozenset({"activity.tool_uses", "permissions.agent.projects"})

# Where each closed vocabulary is used in a line. Left: a path, with ``[]`` for a
# list entry. Right: the vocabulary's row name in the document's table.
FIELD_VOCABULARY: Mapping[str, str] = {
    "record_type": "record_type",
    "machine.os": "machine.os",
    "machine.arch": "machine.arch",
    "disclosure.source": "disclosure.source",
    "disclosure.omitted[]": "disclosure.omitted",
    "context.run_as": "context.run_as",
    "install.kind.value": "install.kind",
    "possible_tools.value[].signal": "possible_tools.signal",
    "install.state.value": "install.state",
    "install.source.value": "install.source",
    "install.signature.value": "install.signature",
    "run.instances.value[].launched_from.value": "launched_from",
    "run.instances.value[].launch_flags.value[]": "launch_flags",
    "run.instances.value[].starting_mode.value": "starting_mode",
    "run.instances.value[].starting_mode.determined_by": "determined_by",
    "run.instances.value[].widest_in_force.value": "widest_in_force",
    "permissions.agent.starting_mode.value": "starting_mode",
    "permissions.agent.starting_mode.determined_by": "determined_by",
    "permissions.agent.sandbox.value": "permissions.agent.sandbox",
    "permissions.agent.sandbox_network.value": "permissions.agent.sandbox_network",
    "permissions.agent.browser_mode.value": "permissions.agent.browser_mode",
    "exposure.gateway_auth.value": "exposure.gateway_auth",
    "connections.remote_control.value[].group_policy": "remote_control.group_policy",
    "permissions.agent.widest_configured.value": "widest_configured",
    "permissions.agent.rule_sets.value[].scope": "rule scope",
    "permissions.agent.rule_sets.value[].default_mode": "rule-set default_mode",
    "permissions.os.sandboxed.value": "permissions.os.sandboxed",
    "permissions.os.declared_capabilities.value[]": "declared_capabilities",
    "permissions.os.privacy_grants.value[].service": "privacy_grants[].service",
    "permissions.os.privacy_grants.value[].decision": "privacy_grants[].decision",
    "permissions.browser.site_access.value": "site_access",
    "credentials.in_reach.value[].kind": "credential kind",
    "credentials.in_reach.value[].protection": "credential protection",
    "credentials.in_reach.value[].loaded_in_agent": "credential loaded_in_agent",
    "credentials.in_settings.value[].kind": "credential kind",
    "credentials.in_settings.value[].scope": "rule scope",
    "credentials.used.value[].kind": "credential kind",
    "credentials.used.value[].how": "used.how",
    "connections.tool_servers.value[].scope": "rule scope",
    "connections.tool_servers.value[].source": "tool-server source",
    "connections.tool_servers.value[].transport": "tool-server transport",
    "connections.tool_servers.value[].launched[]": "tool-server launched",
    "connections.hooks.value[].event": "hook event",
    "connections.hooks.value[].source": "hook source",
    "connections.native_hosts.value[].signature": "native_hosts[].signature",
    "connections.remote_control.value[].channel": "remote_control.channel",
    "connections.remote_control.value[].dm_policy": "remote_control.dm_policy",
    "exposure.listening.value[].bound": "exposure.bound",
    "exposure.listening.value[].owner": "exposure.listening[].owner",
    "flags[].value": "flags",
    "permissions.agent.rule_sets.value[].rule_shapes[].list": "rule_shapes[].list",
    "permissions.agent.rule_sets.value[].rule_shapes[].tool": "rule_shapes[].tool",
}

# Maps whose keys, not values, come from a vocabulary.
KEY_VOCABULARY: Mapping[str, str] = {
    "permissions.agent.rule_sets.value[].groups": "rule group",
    "activity.tool_uses.value": "tool-use kind",
}

# Parts of any answer object, wherever it sits.
SUFFIX_VOCABULARY: Mapping[str, str] = {
    ".strength": "strength",
    ".basis[]": "basis",
    ".reason": "reason",
    ".coverage": "coverage",
    ".missing[]": "reason",
}

READER_STATE = re.compile(r"^scan_coverage\.readers\.[^.\[\]]+\.state$")
READER_STATE_ROW = "scan_coverage.readers state"

# Fields checked by a shape the document gives, not against a list.
PATTERN_FIELDS: Mapping[str, str] = {
    "run.instances.value[].rule_sets[]": spec.REFERENCE_ROW,
    "run.instances.value[].project": spec.PROJECT_ROW,
    "permissions.agent.rule_sets.value[].project": spec.PROJECT_ROW,
    "credentials.in_settings.value[].project": spec.PROJECT_ROW,
    "permissions.browser.powers.value[]": spec.POWERS_ROW,
    "ai_agent.uid": spec.REGISTRY_ID_ROW,
    "connections.native_hosts.value[].peer": spec.REGISTRY_ID_ROW,
    "permissions.agent.shared_settings_with.value[]": spec.REGISTRY_ID_ROW,
    "not_installed.value[]": spec.REGISTRY_ID_ROW,
    "ai_agent.version": spec.VERSION_ROW,
    "run.instances.value[].version": spec.VERSION_ROW,
    "install.versions_on_disk.value[]": spec.VERSION_ROW,
    "scan.tool_version": spec.VERSION_ROW,
    "scan.registry_version": spec.VERSION_ROW,
    "install.team_id.value": spec.TEAM_ID_ROW,
}

# Where the ``port`` row's range applies.
PORT_PATHS = frozenset({"exposure.listening.value[].port"})

# The common fields of a line, which the field-set rule does not govern.
ENVELOPE = frozenset({"format", "record_type", "observed_at", "scan", "machine", "disclosure", "context"})

# The one answer that is not composite and still always carries coverage ("Composite answers").
ALWAYS_COVERED = "permissions.agent.widest_configured"

READER_REASON = re.compile(r"^scan_coverage\.readers\.[^.\[\]]+\.reason$")
SHAPE_KEYS = frozenset({"list", "tool", "program", "wide", "count"})
TOOL_SERVER = "tool-server"

DATE_PATHS = frozenset({"run.instances.value[].started_on", "run.last_opened_on.value"})
TIME_PATHS = frozenset(
    {"run.last_active_at.value", "credentials.used.value[].first_used_at", "credentials.used.value[].last_used_at"}
)
PATH_PATHS = frozenset(
    {
        "run.instances.value[].project",
        "run.instances.value[].rule_sets[]",
        "permissions.agent.rule_sets.value[].project",
        "credentials.in_settings.value[].project",
    }
)
DERIVED_ID_PATHS = frozenset({"context.user_uid", "run.instances.value[].instance_uid"})
NOT_GROUPS = frozenset({"narrow", "ungrouped"})


def walk(node: object, path: str = "") -> Iterator[tuple[str, object]]:
    """Yield every node of a parsed line with its path; a list entry adds ``[]``, a map key adds ``.key``."""
    yield path, node
    if isinstance(node, dict):
        for key, child in node.items():
            yield from walk(child, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        for child in node:
            yield from walk(child, f"{path}[]")


def dig(node: object, dotted: str) -> object:
    """Return the value at a dotted path of map keys, or ``None`` when any step is missing."""
    for key in dotted.split("."):
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def depth(node: object) -> int:
    """Return the nesting depth of a value, counting an object or list as 1 and each one inside it as one more."""
    if isinstance(node, dict):
        return 1 + max((depth(child) for child in node.values()), default=0)
    if isinstance(node, list):
        return 1 + max((depth(child) for child in node), default=0)
    return 0


def rank(strength: object) -> int:
    """Return the position of a strength in the document's order, strongest first; unknown words sort last."""
    order = spec.vocabularies()["strength"]
    return order.index(strength) if strength in order else len(order)


def vocabulary_uses(line: dict) -> list[tuple[str, object, str]]:
    """Return every (vocabulary row, value, path) a line uses, by the tables at the top of this module."""
    uses: list[tuple[str, object, str]] = []
    for path, node in walk(line):
        if path in KEY_VOCABULARY and isinstance(node, dict):
            uses.extend((KEY_VOCABULARY[path], key, path) for key in node)
        if isinstance(node, (dict, list)):
            continue
        if path in FIELD_VOCABULARY:
            uses.append((FIELD_VOCABULARY[path], node, path))
        elif READER_STATE.match(path):
            uses.append((READER_STATE_ROW, node, path))
        elif READER_REASON.match(path):
            uses.append((spec.READER_REASON_ROW, node, path))
        elif path in spec.yes_no_paths():
            uses.append((spec.YES_NO_ROW, node, path))
        else:
            uses.extend((row, node, path) for suffix, row in SUFFIX_VOCABULARY.items() if path.endswith(suffix))
    return uses


def vocabulary_problems(line: dict) -> list[str]:
    """Return a problem for every vocabulary or pattern field whose value is outside what the document allows."""
    lists = spec.vocabularies()
    problems = [
        f"{path}: not a value of the {row!r} vocabulary"
        for row, value, path in vocabulary_uses(line)
        if value is not None and value not in lists[row]
    ]
    shapes = {row: re.compile(pattern) for row, pattern in spec.patterns().items()}
    for path, node in walk(line):
        if node == "not-applicable":
            problems.append(f"{path}: 'not-applicable' is written; a field that does not apply is left out")
        row = PATTERN_FIELDS.get(path)
        if row == spec.POWERS_ROW and node == "other":
            continue
        if node is None and _is_unknown_answer_value(line, path):
            continue
        if row and not (isinstance(node, str) and shapes[row].match(node)):
            problems.append(f"{path}: not of the shape the {row!r} row gives")
        low, high = spec.port_range()
        if path in PORT_PATHS and not (type(node) is int and low <= node <= high):
            problems.append(f"{path}: not a whole number in the range the port row gives")
    problems.extend(_agent_type_problems(line))
    return problems


def _is_unknown_answer_value(line: dict, path: str) -> bool:
    """Say whether a path is the value of an answer outside lists whose strength is unknown."""
    if "[]" in path or not path.endswith(".value"):
        return False
    answer = dig(line, path.removesuffix(".value"))
    return isinstance(answer, dict) and answer.get("strength") == "unknown"


def _agent_type_problems(line: dict) -> list[str]:
    agent = line.get("ai_agent")
    if not isinstance(agent, dict):
        return []
    types = spec.agent_types()
    type_id = agent.get("type_id")
    if isinstance(type_id, bool) or type_id not in types:
        return ["ai_agent.type_id: not a number from the vocabulary"]
    problems: list[str] = []
    if types[type_id] is not None and agent.get("type") != types[type_id]:
        problems.append("ai_agent.type: does not match the caption fixed for its type_id")
    if types[type_id] is None and not agent.get("type"):
        problems.append("ai_agent.type: a free caption is required for this type_id")
    if line.get("record_type") == "ai_app" and type_id != 0:
        problems.append("ai_agent.type_id: every ai_app is 0")
    return problems


def _answer_problems(path: str, answer: dict) -> list[str]:
    """Check one answer object: strength, null exactly when unknown, reason or basis, coverage and missing."""
    problems: list[str] = []
    value = answer["value"]
    if answer.get("strength") == "unknown":
        if value is not None:
            problems.append(f"{path}: an unknown answer must have a null value")
        if not answer.get("reason"):
            problems.append(f"{path}: an unknown answer must have a reason")
    else:
        if value is None:
            problems.append(f"{path}: a null value is allowed only when strength is unknown")
        if not isinstance(answer.get("basis"), list) or not answer["basis"]:
            problems.append(f"{path}: an answer that is not unknown must have a non-empty basis list")
    if isinstance(value, str) and value.strip().lower() in STAND_INS:
        problems.append(f"{path}: a word standing in for unknown is written as a value")
    if answer.get("coverage") == "partial" and not answer.get("missing"):
        problems.append(f"{path}: partial coverage must list what is missing")
    if "missing" in answer and answer.get("coverage") != "partial":
        problems.append(f"{path}: 'missing' appears without partial coverage")
    composite = isinstance(value, list) or (path in COMPOSITE_MAPS and value is not None)
    if composite and "coverage" not in answer:
        problems.append(f"{path}: a composite answer must carry coverage")
    if not composite and path != ALWAYS_COVERED and "coverage" in answer and answer["coverage"] != "partial":
        problems.append(f"{path}: an answer that is not composite carries coverage only when part could not be read")
    if isinstance(value, list):
        problems.extend(_part_strength_problems(path, answer))
    return problems


def is_part(entry: object) -> bool:
    """Say whether a list entry is a part: it carries its own strength and has no ``value`` key."""
    return isinstance(entry, dict) and "strength" in entry and "value" not in entry


def _part_strength_problems(path: str, answer: dict) -> list[str]:
    """Check a list answer against its parts: all entries are parts or none is, and the whole is the weakest part."""
    entries = answer["value"]
    parts = [rank(entry["strength"]) for entry in entries if is_part(entry)]
    if not parts:
        return []
    if len(parts) != len(entries):
        return [f"{path}: where parts differ every entry states its own strength; none inherits"]
    if max(parts) != rank(answer.get("strength")):
        return [f"{path}: the strength of the whole is not the weakest stated part"]
    return []


def group_counts(line: dict, references: list | None) -> tuple[dict[str, int], int]:
    """Return the allow-rule count per group, and the allow total, over the named rule sets (all of them if None)."""
    counts: dict[str, int] = {}
    total = 0
    for rule_set in dig(line, "permissions.agent.rule_sets.value") or []:
        project = rule_set.get("project")
        name = f"{rule_set.get('scope')}:{project}" if project else rule_set.get("scope")
        if references is not None and name not in references:
            continue
        total += rule_set.get("allow", 0)
        for group, count in rule_set.get("groups", {}).items():
            counts[group] = counts.get(group, 0) + count
    return counts, total


def widest(order: tuple[str, ...], counts: Mapping[str, int], total: int, set_aside: tuple[str, ...] = ()) -> str:
    """Return the first group of the order still counted, else ``narrow-rules-only`` or ``no-allow-rules``."""
    for group in order:
        if counts.get(group, 0) > 0 and group not in set_aside:
            return group
    return "narrow-rules-only" if total > 0 else "no-allow-rules"


def expected_dropped(mode: object, counts: Mapping[str, int]) -> dict[str, int]:
    """Return the ``{low, high}`` range the "What each starting mode sets aside" table gives for a mode."""
    certain, possible = spec.dropped_groups().get(str(mode), ((), ()))
    low = sum(counts.get(group, 0) for group in certain)
    return {"low": low, "high": low + sum(counts.get(group, 0) for group in possible)}


def _instance_problems(line: dict, instance: dict) -> list[str]:
    """Check one ``run.instances`` entry against the ``widest_in_force`` and dropped-range rules of "Rule groups"."""
    path = "run.instances.value[]"
    mode = instance.get("starting_mode") or {}
    force = instance.get("widest_in_force")
    if not isinstance(force, dict):
        return [f"{path}: an instance must carry widest_in_force"]
    problems: list[str] = []
    if rank(force.get("strength")) < rank(mode.get("strength")):
        problems.append(f"{path}.widest_in_force: stronger than the instance's starting_mode")
    if (mode.get("value") == "bypass") != (force.get("value") == "bypass-mode"):
        problems.append(f"{path}.widest_in_force: bypass-mode must be written exactly when the starting mode is bypass")
    dropped = dig(instance, "dropped_in_starting_mode.value")
    without_range = mode.get("value") is None or mode.get("value") in spec.modes_without_a_range()
    if "dropped_in_starting_mode" not in instance and not without_range:
        problems.append(
            f"{path}: dropped_in_starting_mode is left out only when the starting mode is bypass or unknown"
        )
    if "dropped_in_starting_mode" in instance and without_range:
        problems.append(f"{path}: dropped_in_starting_mode is written although the starting mode is bypass or unknown")
    if not isinstance(dropped, dict) or mode.get("value") in (None, "bypass"):
        return problems
    counts, total = group_counts(line, instance.get("rule_sets", []))
    if dropped != expected_dropped(mode["value"], counts):
        problems.append(f"{path}.dropped_in_starting_mode: not the range the starting-mode table gives")
    if force.get("strength") == "unknown":
        return problems
    if dropped["low"] != dropped["high"] and force.get("strength") != "likely":
        problems.append(f"{path}.widest_in_force: must be likely when the dropped range is uncertain")
    certain = spec.dropped_groups().get(mode["value"], ((), ()))[0]
    # Owner, 2026-12-05: in auto a vendor classifier decides, not the rules, so the value is auto-mode.
    expected = (
        "auto-mode"
        if mode.get("value") == "auto"
        else widest(spec.vocabularies()["widest_in_force"], counts, total, certain)
    )
    if force.get("value") != expected:
        problems.append(f"{path}.widest_in_force: not the widest group that may still be in force")
    return problems


def _roll_up_problems(line: dict) -> list[str]:
    problems: list[str] = []
    instances = dig(line, "run.instances.value") or []
    for instance in instances:
        problems.extend(_instance_problems(line, instance))
    if instances and dig(line, "permissions.agent.starting_mode") is not None:
        problems.append("permissions.agent.starting_mode: present although run.instances has entries")
    configured = dig(line, "permissions.agent.widest_configured")
    if isinstance(configured, dict) and configured.get("strength") != "unknown":
        if configured.get("strength") != dig(line, "permissions.agent.rule_sets.strength"):
            problems.append("permissions.agent.widest_configured: strength is not that of the rule sets it came from")
        if "coverage" not in configured:
            problems.append("permissions.agent.widest_configured: must carry coverage")
        counts, total = group_counts(line, None)
        if configured.get("value") != widest(spec.vocabularies()["widest_configured"], counts, total):
            problems.append("permissions.agent.widest_configured: not the widest group counted in the rule sets read")
    sandboxed = dig(line, "permissions.os.sandboxed") or {}
    parts = sandboxed.get("components")
    counted = isinstance(parts, dict) and all(type(parts.get(key)) is int for key in ("sandboxed", "total"))
    if (sandboxed.get("value") == "partly") != counted or ("components" in sandboxed and not counted):
        problems.append("permissions.os.sandboxed: components {sandboxed, total} are carried exactly when partly")
    for flag in line.get("flags") or []:
        if not isinstance(flag, dict) or flag.get("basis") != ["registry"]:
            problems.append("flags[]: the basis of a flag is always registry")
    versions = dig(line, "install.versions_on_disk.value")
    if isinstance(versions, list) and versions and all(isinstance(version, str) for version in versions):
        highest = max(versions, key=version_key)
        if compare_versions(str(dig(line, "ai_agent.version")), highest) != 0:
            problems.append("ai_agent.version: not the highest version in install.versions_on_disk")
    return problems


def _rule_set_problems(line: dict) -> list[str]:
    """Check that group counts add up to the allow count, and that instances reference rule sets the record carries."""
    problems: list[str] = []
    known = set()
    for rule_set in dig(line, "permissions.agent.rule_sets.value") or []:
        project = rule_set.get("project")
        known.add(f"{rule_set.get('scope')}:{project}" if project else rule_set.get("scope"))
        if sum(rule_set.get("groups", {}).values()) != rule_set.get("allow"):
            problems.append("permissions.agent.rule_sets.value[].groups: counts do not add up to the allow count")
    for instance in dig(line, "run.instances.value") or []:
        if any(reference not in known for reference in instance.get("rule_sets", [])):
            problems.append("run.instances.value[].rule_sets[]: names a rule set the record does not carry")
    return problems


def _common_field_problems(line: dict) -> list[str]:
    problems = [f"{name}: missing; every line carries it" for name in spec.common_fields() if dig(line, name) is None]
    if line.get("format") != spec.format_name():
        problems.append("format: not the version 1.0 format string")
    if not UTC_SECOND.match(str(line.get("observed_at"))):
        problems.append("observed_at: not a UTC time to the second")
    omitted = dig(line, "disclosure.omitted")
    if not isinstance(omitted, list) or omitted != sorted(omitted):
        problems.append("disclosure.omitted: must be a sorted list")
    if dig(line, "disclosure.source") is None or dig(line, "context.run_as") is None:
        problems.append("disclosure.source and context.run_as: both are required")
    if not UUID.match(str(dig(line, "scan.uid"))):
        problems.append("scan.uid: not a lower-case version 4 UUID")
    if not re.match(spec.machine_id_pattern(), str(dig(line, "machine.uid"))):
        problems.append("machine.uid: not of the documented shape")
    for path, node in walk(line):
        if path in DERIVED_ID_PATHS and not HEX16.match(str(node)):
            problems.append(f"{path}: not 16 lower-case hex characters")
    return problems


def _item_problems(line: dict) -> list[str]:
    if line.get("record_type") == "scan":
        plain = [line.get("item_count"), dig(line, "scan.duration_seconds")]
        if all(isinstance(number, int) and not isinstance(number, bool) for number in plain):
            return []
        return ["item_count and scan.duration_seconds: each must be a plain whole number"]
    problems: list[str] = []
    if not isinstance(line.get("tier_reason"), str) or not line["tier_reason"]:
        problems.append("tier_reason: required on every item record")
    if not isinstance(line.get("enabled"), dict) or "strength" not in line["enabled"]:
        problems.append("enabled: must be an answer object on every item record")
    if not isinstance(line.get("flags"), list):
        problems.append("flags: always written on an item record, as [] when the registry has none")
    for where in ("activity.window_days", "credentials.used.window_days"):
        if dig(line, where) is not None and dig(line, where) != spec.window_days():
            problems.append(f"{where}: the window is always the number of days the document states")
    return problems


def _named_fields() -> set[str]:
    written = spec.always_written()
    return {
        *written["item"],
        *written["agent"],
        *written["agent_when_running"],
        *(name for names in spec.registry_features().values() for name in names),
    }


def present_fields(line: dict) -> tuple[set[str], set[str]]:
    """Return the named fields an item record carries, and the paths of anything it carries that no table names.

    A field is named by the always-written lists or by a row of "Registry
    features". The walk stops at a named field, so nothing inside an answer, a
    list entry or an instance entry is looked at.
    """
    named = _named_fields()
    present: set[str] = set()
    unnamed: set[str] = set()
    pending = [(key, value) for key, value in line.items() if key not in ENVELOPE]
    while pending:
        path, node = pending.pop()
        if path in named:
            present.add(path)
        elif isinstance(node, dict) and "strength" not in node and path.count(".") < 2:
            pending.extend((f"{path}.{key}", child) for key, child in node.items())
        else:
            unnamed.add(path)
    return present, unnamed


def feature_fields(keys: object) -> set[str]:
    """Return the fields the given feature keys bring in."""
    table = spec.registry_features()
    return {name for key in keys for name in table[key]}


def implied_feature_keys(line: dict) -> set[str]:
    """Return the feature keys at least one of whose fields the record carries."""
    present, _unnamed = present_fields(line)
    return {key for key, names in spec.registry_features().items() if present & set(names)}


def _excused(line: dict, key: str, missing: set[str]) -> set[str]:
    """Return what is left missing after the document's machine-dependent exception under ``signed-program``."""
    exception = spec.signature_exception()
    if key == "signed-program" and missing == feature_fields([key]):
        return set()
    if key == "signed-program" and dig(line, f"{exception['when_field']}.value") == exception["when_value"]:
        return missing - set(exception["fields"])
    return missing


def field_set_problems(line: dict, features: object = None) -> list[str]:
    """Check the fields of an item record against "Which fields are written" and the "Registry features" table.

    With ``features`` (the registry entry's feature keys) the record must carry
    exactly the fields those keys bring in. Without it, what the record carries
    beyond the always-written fields must be whole rows of the table, so some
    set of keys produced it. The two machine-dependent exceptions are allowed.
    """
    if line.get("record_type") not in ("agent", "ai_app"):
        return []
    written = spec.always_written()
    present, unnamed = present_fields(line)
    problems = [f"{path}: no table names this field" for path in sorted(unnamed)]
    always = set(written["item"])
    if line["record_type"] == "agent":
        always |= set(written["agent"])
        if dig(line, "run.running.value") == "yes":
            always |= set(written["agent_when_running"])
    problems.extend(f"{name}: always written, but missing" for name in sorted(always - present))
    keys = implied_feature_keys(line) if features is None else set(features)
    if line["record_type"] == "ai_app" and keys - set(spec.ai_app_feature_keys()):
        problems.append("ai_app: carries a field of a feature that does not apply to an AI-enabled app record")
    for key in sorted(keys):
        missing = _excused(line, key, feature_fields([key]) - present)
        problems.extend(f"{name}: brought in by feature {key}, but missing" for name in sorted(missing))
    extra = present - always - feature_fields(keys)
    problems.extend(f"{name}: written although no listed feature brings it in" for name in sorted(extra))
    exception = spec.signature_exception()
    if dig(line, f"{exception['when_field']}.value") == exception["when_value"]:
        problems.extend(
            f"{name}: written although the signature is unsigned" for name in exception["fields"] if name in present
        )
    return problems


def version_key(version: str) -> object:
    """Return a sort key for a version string by the part-by-part order the OCSF table states."""
    return functools.cmp_to_key(compare_versions)(version)


def _parts(version: str) -> list[int | str]:
    pattern = "[" + re.escape(spec.version_separators()) + "]"
    return [int(part) if part.isdigit() else part for part in re.split(pattern, version)]


def compare_versions(first: str, second: str) -> int:
    """Compare two versions by the document's rule; return -1, 0 or 1. 0 is a tie the document leaves open."""
    left, right = _parts(first), _parts(second)
    for a, b in zip(left, right, strict=False):
        if isinstance(a, int) != isinstance(b, int):
            return 1 if isinstance(a, int) else -1
        if a != b:
            return 1 if a > b else -1
    if len(left) == len(right):
        return 0
    longer, sign = (left, 1) if len(left) > len(right) else (right, -1)
    extra = longer[min(len(left), len(right))]
    return sign if isinstance(extra, int) else -sign


def canonical(node: object) -> object:
    """Return a copy of a record in which every list is in one fixed order, since list order carries no meaning."""
    if isinstance(node, dict):
        return {key: canonical(child) for key, child in node.items()}
    if isinstance(node, list):
        return sorted((canonical(child) for child in node), key=lambda child: json.dumps(child, sort_keys=True))
    return node


def same(first: object, second: object) -> bool:
    """Say whether two records, or two parts of records, are equal when list order is ignored."""
    return canonical(first) == canonical(second)


def schema_problems(line: dict) -> list[str]:
    """Return every breach of the document's structural rules in one parsed line (verification plan item 1)."""
    problems = _common_field_problems(line) + _item_problems(line) + _roll_up_problems(line) + _rule_set_problems(line)
    for path, node in walk(line):
        if isinstance(node, bool):
            problems.append(f"{path}: a boolean; the record never carries one")
        if isinstance(node, dict) and "value" in node and "strength" not in node:
            problems.append(f"{path}: an answer without a strength")
        if not isinstance(node, dict) or "strength" not in node:
            continue
        if "value" in node:
            problems.extend(_answer_problems(path, node))
        elif not path.endswith(".value[]"):
            problems.append(f"{path}: an answer object without a value")
        elif node["strength"] == "unknown" or not node.get("basis"):
            problems.append(f"{path}: a part must be determined and carry its own basis")
    return problems


def limit_problems(line: dict) -> list[str]:
    """Return every breach of the size limits and string rules the writer shares with the fleet reader."""
    caps = spec.limits()
    problems: list[str] = []
    if len(json.dumps(line, ensure_ascii=False).encode("utf-8")) > caps["line"]:
        problems.append("line: longer than the line-size limit")
    if depth(line) > caps["depth"]:
        problems.append("line: nested deeper than the limit")
    for path, node in walk(line):
        if isinstance(node, (dict, list)) and len(node) > caps["entries"]:
            problems.append(f"{path}: more entries than the limit")
        if not isinstance(node, str):
            continue
        if CONTROL.search(node):
            problems.append(f"{path}: contains a control character")
        is_path = path in PATH_PATHS or path.endswith(".file")
        cap = "tier_reason" if path == "tier_reason" else "path" if is_path else "string"
        if len(node) > caps[cap]:
            problems.append(f"{path}: longer than its cap")
        if path in DATE_PATHS and not DATE.match(node):
            problems.append(f"{path}: not a date")
        if path in TIME_PATHS and not UTC_SECOND.match(node):
            problems.append(f"{path}: not a UTC time to the second")
    return problems


def disclosure_problems(line: dict) -> list[str]:
    """Return a problem for each reduced-shape field present although its ``--omit`` name is in force."""
    omitted = dig(line, "disclosure.omitted") or []
    problems: list[str] = []
    for path, _node in walk(line):
        if path.endswith(".rule_shapes") and "rule-shapes" in omitted:
            problems.append(f"{path}: present although rule-shapes is omitted")
        if path == "connections.tool_servers.value[].program" and "server-programs" in omitted:
            problems.append(f"{path}: present although server-programs is omitted")
    return problems


def rule_shapes(line: dict) -> list[dict]:
    """Return every entry of every ``rule_shapes`` list in a line."""
    sets = dig(line, "permissions.agent.rule_sets.value") or []
    return [shape for entry in sets for shape in entry.get("rule_shapes") or [] if isinstance(shape, dict)]


def rule_shape_problems(line: dict) -> list[str]:
    """Check each ``rule_shapes`` list against the structure "Reduced shapes" states."""
    problems: list[str] = []
    path = "permissions.agent.rule_sets.value[].rule_shapes"
    servers = {server.get("name") for server in dig(line, "connections.tool_servers.value") or []}
    for entry in dig(line, "permissions.agent.rule_sets.value") or []:
        shapes = entry.get("rule_shapes")
        if shapes is None:
            continue
        if not isinstance(shapes, list) or not all(isinstance(shape, dict) for shape in shapes):
            problems.append(f"{path}: must be a list of maps")
            continue
        for shape in shapes:
            if not ({"list", "tool", "wide", "count"} <= set(shape) <= SHAPE_KEYS):
                problems.append(f"{path}[]: keys are list, tool, wide, count and, where it applies, program")
            if shape.get("list") not in ("allow", "ask", "deny") or shape.get("wide") not in ("yes", "no"):
                problems.append(f"{path}[]: list is allow, ask or deny and wide is yes or no")
            if type(shape.get("count")) is not int or shape.get("count", 0) < 1:
                problems.append(f"{path}[]: count is a whole number above zero")
            program = shape.get("program")
            if shape.get("tool") == TOOL_SERVER and program not in servers:
                problems.append(
                    f"{path}[]: a tool-server rule must carry the server's name from connections.tool_servers"
                )
            if (
                shape.get("tool") != TOOL_SERVER
                and program not in (None, OTHER_PROGRAM)
                and not PROGRAM.match(str(program))
            ):
                problems.append(f"{path}[]: program breaks the character rule and is not [other]")
        for name in ("allow", "ask", "deny"):
            if sum(shape.get("count", 0) for shape in shapes if shape.get("list") == name) != entry.get(name):
                problems.append(f"{path}: the {name} shapes do not add up to the {name} count")
    return problems


def all_problems(line: dict) -> list[str]:
    """Return every problem every check in this module finds in one parsed line."""
    return (
        schema_problems(line)
        + vocabulary_problems(line)
        + limit_problems(line)
        + disclosure_problems(line)
        + rule_shape_problems(line)
        + field_set_problems(line)
    )


def haystack(text: str) -> str:
    """Return the file text plus every decoded key and string in it, so a search also sees through JSON escaping."""
    decoded: list[str] = []
    for raw in text.splitlines():
        try:
            line = json.loads(raw)
        except ValueError:
            continue
        for path, node in walk(line):
            decoded.append(path)
            if isinstance(node, str):
                decoded.append(node)
    return text + "\n" + "\n".join(decoded)


def leaks(text: str, needles: Mapping[str, str]) -> list[str]:
    """Return the labels (never the values) of the needles found in the text, ignoring case."""
    lowered = text.lower()
    return sorted(label for label, needle in needles.items() if needle and needle.lower() in lowered)

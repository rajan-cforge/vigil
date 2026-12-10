"""Check one record line as the writer must produce it (docs/record-format.md).

A problem names where it is and the rule broken. It never repeats a value or a map key read
from the line: a key that is not a plain lower-case word is shown as ``*``.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Collection, Iterator, Mapping

from vigil.record.evidence import evidence_problems
from vigil.record.identifiers import identifier_problems
from vigil.record.rollup import rollup_problems
from vigil.record.vocab import VOCABULARIES, in_vocabulary

FORMAT = "vigil.record/1.0"
STRING_CAP = 120
PATH_CAP = 1024
TIER_REASON_CAP = 512
LINE_BYTES = 1024 * 1024
DEPTH_LIMIT = 12
ENTRIES_LIMIT = 1000
PORT_RANGE = (1, 65535)
AGENT_TYPES: Mapping[int, str | None] = {0: "Unknown", 1: "Native", 2: "LangChain", 3: "AutoGen", 4: "CrewAI", 99: None}

_UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_UTC_SECOND = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_HEX16 = re.compile(r"[0-9a-f]{16}")
_MACHINE_ID = re.compile(r"[A-Za-z0-9-]{8,64}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_READER = re.compile(r"scan_coverage\.readers\.[^.\[\]]+\.(state|reason)")
_STAND_INS = frozenset({"unknown", "not-confirmed", "n/a", ""})

_REGISTRY_ID = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
_IDENTITY = ("machine.hardware_uuid", "machine.serial_number", "machine.host_name", "scan.account_name")
_IDENTITY += ("machine.computer_name", "machine.local_host_name")
"""Machine identity, in the scan record only (owner, 2026-12-04)."""
_PATH = r"\[omitted\]|~(/[^/]+)+|(/[^/]+)+"
LEGACY_FORMS = ("p<N> projects", "p<N>/scope references", "run.last_active_on", "disclosure.included")
_PROJECT = re.compile(rf"{_PATH}|p[1-9][0-9]*")
_LEGACY_INCLUDED = frozenset(VOCABULARIES["disclosure.omitted"]) - {"evidence"}
_SHAPES: Mapping[str, re.Pattern[str]] = {
    "run.instances.value[].rule_sets[]": re.compile(
        rf"managed|user|user-local|(project|local):({_PATH})|p[1-9][0-9]*/(project|local)"
    ),
    "run.instances.value[].project": _PROJECT,
    "permissions.agent.rule_sets.value[].project": _PROJECT,
    "credentials.in_settings.value[].project": _PROJECT,
    "permissions.browser.powers.value[]": re.compile(r"[A-Za-z][A-Za-z0-9.]{0,63}|other"),
    "ai_agent.uid": _REGISTRY_ID,
    "connections.native_hosts.value[].peer": _REGISTRY_ID,
    "permissions.agent.shared_settings_with.value[]": _REGISTRY_ID,
    "not_installed.value[]": _REGISTRY_ID,
    "item_refused[]": _REGISTRY_ID,
    "ai_agent.version": _VERSION,
    "run.instances.value[].version": _VERSION,
    "install.versions_on_disk.value[]": _VERSION,
    "scan.tool_version": _VERSION,
    "scan.registry_version": _VERSION,
    "install.team_id.value": re.compile(r"[A-Z0-9]{10}"),
    "machine.hardware_uuid": re.compile(r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}"),
    "machine.serial_number": re.compile(r"[A-Za-z0-9]{1,32}"),
}
_PATHS = frozenset({*(p for p, shape in _SHAPES.items() if shape is _PROJECT), "run.instances.value[].rule_sets[]"})

_I = "run.instances.value[]."
_A = "permissions.agent."
_RS = "permissions.agent.rule_sets.value[]."
_TS = "connections.tool_servers.value[]."
_FIELDS: Mapping[str, str] = {
    "record_type": "record_type",
    "machine.os": "machine.os",
    "machine.arch": "machine.arch",
    "disclosure.source": "disclosure.source",
    "disclosure.omitted[]": "disclosure.omitted",
    "possible_tools.value[].signal": "possible_tools.signal",
    "context.run_as": "context.run_as",
    "install.kind.value": "install.kind",
    "install.state.value": "install.state",
    "install.source.value": "install.source",
    "install.signature.value": "install.signature",
    _I + "launched_from.value": "launched_from",
    _I + "launch_flags.value[]": "launch_flags",
    _I + "starting_mode.value": "starting_mode",
    _I + "starting_mode.determined_by": "determined_by",
    _I + "widest_in_force.value": "widest_in_force",
    _A + "starting_mode.value": "starting_mode",
    _A + "starting_mode.determined_by": "determined_by",
    _A + "sandbox.value": "permissions.agent.sandbox",
    _A + "sandbox_network.value": "permissions.agent.sandbox_network",
    _A + "widest_configured.value": "widest_configured",
    _A + "widest_in_force.value": "widest_in_force",
    _RS + "scope": "rule scope",
    _RS + "default_mode": "rule-set default_mode",
    _RS + "rule_shapes[].list": "rule_shapes[].list",
    _RS + "rule_shapes[].tool": "rule_shapes[].tool",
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
    _TS + "scope": "rule scope",
    _TS + "source": "tool-server source",
    _TS + "transport": "tool-server transport",
    _TS + "launched[]": "tool-server launched",
    "connections.hooks.value[].event": "hook event",
    "connections.hooks.value[].source": "hook source",
    "connections.native_hosts.value[].signature": "native_hosts[].signature",
    "connections.remote_control.value[].channel": "remote_control.channel",
    "connections.remote_control.value[].dm_policy": "remote_control.dm_policy",
    "connections.remote_control.value[].group_policy": "remote_control.group_policy",
    _A + "browser_mode.value": "permissions.agent.browser_mode",
    "exposure.gateway_auth.value": "exposure.gateway_auth",
    "exposure.configured.value[].bound": "exposure.bound",
    "exposure.listening.value[].bound": "exposure.bound",
    "exposure.listening.value[].owner": "exposure.listening[].owner",
    "flags[].value": "flags",
}
"""Where each closed vocabulary is used in a line; ``[]`` marks a list entry."""
_IN_FORCE = _RS + "in_force"
"""A rule set the product's own policy denies: present only as "no" (owner's ruling, 2026-12-10)."""
_KEYS: Mapping[str, str] = {_RS + "groups": "rule group", "activity.tool_uses.value": "tool-use kind"}
_YES_NO = frozenset(
    {
        "enabled.value",
        "install.publisher_confirmed.value",
        "run.running.value",
        "run.as_background_service.value",
        "run.ever_used.value",
        _A + "managed_settings.value",
        _A + "bypass_available.value",
        _A + "bypass_previously_accepted.value",
        _RS + "rule_shapes[].wide",
        "connections.browser_link.value",
        "connections.remote_relay.value",
        "connections.browser_tools.value",
        "connections.scheduled_tasks.value",
        _TS + "enabled",
        "connections.remote_control.value[].enabled",
        "connections.remote_control.value[].credential_present",
        "machine.management.value.managed_preferences_present",
        "scan_coverage.full_disk_access.value",
    }
)
_COMPOSITE_MAPS = frozenset({"activity.tool_uses", "permissions.agent.projects"})
_WHOLE_NUMBERS = frozenset(
    {
        _A + "network_domains.value",
        "connections.remote_folders.value.pinned",
        "connections.remote_folders.value.granted",
    }
)
"""Owner's ruling 2026-12-09: counts only."""
_ALWAYS_COVERED = "permissions.agent.widest_configured"
_REQUIRED = ("format", "record_type", "observed_at", "scan.uid", "machine.uid", "disclosure.source", "context.run_as")
_DATES = frozenset({_I + "started_on", "run.last_active_on.value", "run.last_opened_on.value"})
_TIMES = frozenset({"run.last_active_at.value", *(f"credentials.used.value[].{k}_used_at" for k in ("first", "last"))})
_DERIVED_IDS = frozenset({"context.user_uid", _I + "instance_uid"})


_FIELD_KEYS = frozenset(
    (
        "account_connectors active_days activity agent agent_domains ai_agent allow allowed_senders apps arch "
        "as_background_service ask basis bound browser browser_extensions browser_link bypass_available "
        "bypass_previously_accepted certificate_name channel commands connections context copies count "
        "coverage credential_present credentials declared_capabilities default_mode deny descendants "
        "determined_by disclosure dm_policy dropped_in_starting_mode duration_seconds editor_extensions "
        "enabled event ever_used exposure flags format full_disk_access groups high hooks how identifier "
        "in_reach in_settings included install instance_uid instances item_count kind known known_marketplace "
        "last_active_on last_opened_on launch_flags launched launched_from listening loaded_in_agent low "
        "machine managed_preferences_present managed_settings management missing name native_hosts "
        "not_installed observed_at open_connections os os_version owner packages peer pending_requests "
        "permissions plugins port powers privacy_grants process_count profiles project projects protection "
        "provides publisher_confirmed read readers reason record_type registry_version remote_control "
        "remote_relay rule_sets run run_as running sandbox sandboxed scan scan_coverage scope "
        "shared_settings_with signature site_access skills source started_on starting_mode state strength "
        "subagents team_id tier_reason tool_servers tool_uses tool_version total transport trusted_projects "
        "type type_id uid unattributed_runtime_processes undocumented_settings unreadable_processes "
        "unrecognised used user_uid value version versions_on_disk widest_configured widest_in_force "
        "window_days withheld hardware_uuid serial_number host_name account_name computer_name local_host_name"
        " sandbox_network browser_mode network_domains browser_tools scheduled_tasks remote_folders pinned granted"
        " gateway_auth configured group_policy identifiers profile access_key_id fingerprint account host cluster"
    ).split()
)
"""Every field name the record format defines, as the worked examples show them."""
_TABLE_KEYS = {
    part
    for table in (_FIELDS, _SHAPES, _YES_NO, _DATES, _TIMES, _DERIVED_IDS, (_IN_FORCE,))
    for path in table
    for part in re.split(r"[.\[\]]+", path)
    if part
}
_EXTRA_KEYS = frozenset({"ai_model", "components", "rule_shapes", "list", "tool", "program", "wide"})
_EXTRA_KEYS |= {"evidence", "file", "line", "shape", "omitted"}
_SHOWN_KEYS = (
    _FIELD_KEYS | _TABLE_KEYS | _EXTRA_KEYS | set(VOCABULARIES["rule group"]) | set(VOCABULARIES["tool-use kind"])
)
"""Keys a problem may name: format fields and vocabulary words. Any other key is shown as *."""
_SINGLE_VALUE = frozenset(
    {*_FIELDS, *_SHAPES, *_YES_NO, *_DATES, *_TIMES, *_DERIVED_IDS, "exposure.listening.value[].port"}
    | {"exposure.configured.value[].port", *_WHOLE_NUMBERS}
    | {"credentials.in_reach.value[].count"}
)
"""Fields that hold one value; a list or a map there is reported."""
_MAY_BE_UNKNOWN = frozenset({"credentials.in_reach.value[].protection", "credentials.in_reach.value[].loaded_in_agent"})
"""Entry fields that may be an unknown answer in place of their plain value ('Composite answers')."""


def _walk(root: object) -> Iterator[tuple[str, object, int]]:
    """Yield each node with its path and nesting level, depth first, without recursion."""
    stack: list[tuple[str, object, int]] = [("", root, 0)]
    while stack:
        path, node, level = stack.pop()
        if isinstance(node, dict | list):
            level += 1
        yield path, node, level
        if isinstance(node, dict):
            children = [(f"{path}.{_shown(key)}" if path else _shown(key), child) for key, child in node.items()]
        elif isinstance(node, list):
            children = [(f"{path}[]", child) for child in node]
        else:
            continue
        stack.extend((child_path, child, level) for child_path, child in reversed(children))


def _shown(key: str) -> str:
    return key if key in _SHOWN_KEYS else "*"


def _dig(node: object, dotted: str) -> object:
    for key in dotted.split("."):
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def _unknown_answer_value(line: dict, path: str, node: object) -> bool:
    """Say whether a node is the null value of an answer whose strength is unknown."""
    if node is not None or not path.endswith(".value"):
        return False
    answer = _dig(line, path.removesuffix(".value"))
    return isinstance(answer, dict) and answer.get("strength") == "unknown"


def _answer(path: str, answer: dict) -> list[str]:
    problems: list[str] = []
    value = answer["value"]
    if answer.get("strength") == "unknown":
        if value is not None:
            problems.append(f"{path}: an unknown answer has a null value")
        if not in_vocabulary("reason", answer.get("reason")):
            problems.append(f"{path}: an unknown answer needs a reason from the vocabulary")
        if "coverage" in answer or "missing" in answer:
            problems.append(f"{path}: an unknown answer carries no coverage")
    else:
        if value is None:
            problems.append(f"{path}: a null value is allowed only when strength is unknown")
        if not isinstance(answer.get("basis"), list) or not answer["basis"]:
            problems.append(f"{path}: an answer that is not unknown needs a non-empty basis list")
    if isinstance(value, str) and value.strip().lower() in _STAND_INS:
        problems.append(f"{path}: a word standing in for unknown is written as a value")
    composite = isinstance(value, list) or (path in _COMPOSITE_MAPS and value is not None)
    covered = "coverage" in answer and answer["coverage"] != "partial"
    if covered and not composite and path != _ALWAYS_COVERED:
        problems.append(f"{path}: an answer that is not composite carries coverage only when part was unread")
    must_cover = composite or (path == _ALWAYS_COVERED and answer.get("strength") != "unknown")
    if must_cover and "coverage" not in answer:
        problems.append(f"{path}: a composite answer carries coverage")
    if (answer.get("coverage") == "partial") != bool(answer.get("missing")):
        problems.append(f"{path}: partial coverage, and only partial coverage, lists what is missing")
    if isinstance(value, list):
        problems.extend(_parts(path, answer["strength"], value))
    if path == "permissions.agent.rule_sets" and isinstance(value, list):
        marked = [entry["in_force"] for entry in value if isinstance(entry, dict) and "in_force" in entry]
        if any(marker != "no" for marker in marked):
            problems.append(f"{_IN_FORCE}: when present, only no, never a list, map or null (owner, 2026-12-10)")
    if value is not None and path in _SHAPED_ANSWERS:
        problems.extend(_shaped(path, value, *_SHAPED_ANSWERS[path]))
    return problems


_SHAPED_ANSWERS = {
    "connections.remote_folders": (False, frozenset({"pinned", "granted"})),
    "exposure.configured": (True, frozenset({"port", "bound"})),
}
"""Answers whose value has a documented container (a list of entries or one map) and exactly these keys, each
present (Codex's review of #125)."""


def _shaped(path: str, value: object, listed: bool, keys: frozenset[str]) -> list[str]:
    entries = value if listed and isinstance(value, list) else [value] if not listed else None
    if entries is None or not all(isinstance(entry, dict) and set(entry) == keys for entry in entries):
        return [f"{path}: not of the documented shape, {'a list of ' if listed else ''}{{{', '.join(sorted(keys))}}}"]
    counts = [entry[key] for entry in entries for key in sorted(keys) if path in _COUNT_MAPS]
    if not all(type(count) is int and count >= 0 for count in counts):
        return [f"{path}: each count a whole number, 0 or more, never null"]
    if path == "exposure.configured" and not all(in_vocabulary("exposure.bound", e["bound"]) for e in entries):
        return [f"{path}: every listener has a documented scope, never null"]
    return []


_COUNT_MAPS = frozenset({"connections.remote_folders"})
"""Shaped answers whose members are all counts (Codex's review of #125)."""


def _parts(path: str, whole: object, entries: list) -> list[str]:
    """Check a list answer against its parts: every entry is a part or none is, and the whole is the weakest."""
    parts = [entry["strength"] for entry in entries if isinstance(entry, dict) and "strength" in entry]
    if not parts:
        return []
    if len(parts) != len(entries):
        return [f"{path}: where parts differ every entry states its own strength"]
    order = VOCABULARIES["strength"]
    ranks = [order.index(p) if p in order else len(order) for p in (*parts, whole)]
    if max(ranks[:-1]) != ranks[-1]:
        return [f"{path}: the strength of the whole is not the weakest part"]
    return []


def _object(path: str, node: dict) -> list[str]:
    if "strength" not in node:
        if "value" in node and ("basis" in node or "reason" in node):
            return [f"{path}: an answer without a strength"]
        return []
    problems: list[str] = []
    if not in_vocabulary("strength", node["strength"]):
        problems.append(f"{path}.strength: not a value of the strength vocabulary")
    for name, row in (("basis", "basis"), ("missing", "reason")):
        entries = node.get(name, [])
        if not isinstance(entries, list) or not all(in_vocabulary(row, entry) for entry in entries):
            problems.append(f"{path}.{name}: not a list of {row} values")
    if "reason" in node and not in_vocabulary("reason", node["reason"]):
        problems.append(f"{path}.reason: not a value of the reason vocabulary")
    if "coverage" in node and not in_vocabulary("coverage", node["coverage"]):
        problems.append(f"{path}.coverage: not a value of the coverage vocabulary")
    if "value" in node:
        problems.extend(_answer(path, node))
    elif not path.endswith(".value[]"):
        problems.append(f"{path}: an answer object without a value")
    elif node["strength"] == "unknown" or not node.get("basis"):
        problems.append(f"{path}: a part is determined and carries its own basis")
    return problems


def _scalar(path: str, node: object, line: dict) -> list[str]:
    problems: list[str] = []
    if isinstance(node, bool):
        problems.append(f"{path}: a boolean; the record never carries one")
    row = _FIELDS.get(path) or ("yes/no answers" if path in _YES_NO else None)
    reader = _READER.fullmatch(path)
    if reader:
        row = "scan_coverage.readers state" if reader.group(1) == "state" else "reason"
    if row and node is not None and not in_vocabulary(row, node):
        problems.append(f"{path}: not a value of the {row} vocabulary")
    shape = _SHAPES.get(path)
    omitted = _dig(line, "disclosure.omitted")
    scope = path == _I + "rule_sets[]" and (
        node in ("managed", "user", "user-local") or str(node).endswith(":[omitted]")
    )
    hidden = node == "[omitted]" or scope
    if path in _PATHS and isinstance(omitted, list) and "project-paths" in omitted and not hidden:
        problems.append(f"{path}: [omitted] when project-paths is omitted")
    if path == "possible_tools.value[].name" and isinstance(omitted, list) and "unrecognised-names" in omitted:
        problems.extend([] if node == "[omitted]" else [f"{path}: [omitted] when unrecognised-names is omitted"])
    if shape and not _unknown_answer_value(line, path, node):
        if not (isinstance(node, str) and shape.fullmatch(node)):
            problems.append(f"{path}: not of the documented shape")
    if path in _WHOLE_NUMBERS and node is not None and not (type(node) is int and node >= 0):
        problems.append(f"{path}: a whole number, 0 or more")
    if path in ("exposure.listening.value[].port", "exposure.configured.value[].port"):
        if type(node) is not int or not PORT_RANGE[0] <= node <= PORT_RANGE[1]:
            problems.append(f"{path}: not a whole number in the port range")
    if path == "credentials.in_reach.value[].count" and not (type(node) is int and node >= 0):
        problems.append(f"{path}: a whole number, 0 or more")
    if path in _DERIVED_IDS and not (isinstance(node, str) and _HEX16.fullmatch(node)):
        problems.append(f"{path}: not 16 lower-case hex characters")
    if isinstance(node, str):
        problems.extend(_text(path, node))
    return problems


def _text(path: str, text: str) -> list[str]:
    problems: list[str] = []
    if text == "not-applicable":
        problems.append(f"{path}: 'not-applicable' is written; a field that does not apply is left out")
    if _CONTROL.search(text):
        problems.append(f"{path}: contains a control character")
    is_path = path in _PATHS or path.endswith(".evidence[].file")
    if len(text) > (TIER_REASON_CAP if path == "tier_reason" else PATH_CAP if is_path else STRING_CAP):
        problems.append(f"{path}: longer than its cap")
    if path in _DATES and not _DATE.fullmatch(text):
        problems.append(f"{path}: not a date")
    if path in _TIMES and not _UTC_SECOND.fullmatch(text):
        problems.append(f"{path}: not a time in utc to the second")
    return problems


def _identity(line: dict) -> list[str]:
    """Machine identity is on the scan record only, which always carries the hardware UUID."""
    if line.get("record_type") == "scan":
        return (
            []
            if _dig(line, "machine.hardware_uuid") is not None
            else ["machine.hardware_uuid: missing from the scan record"]
        )
    return [f"{path}: only on the scan record" for path in _IDENTITY if _dig(line, path) is not None]


def _item_refused(line: dict) -> list[str]:
    if line.get("record_type") != "scan":
        return ["item_refused: only on the scan record"] if "item_refused" in line else []
    if "item_refused" not in line:
        return ["item_refused: missing from the scan record"]
    refused = line["item_refused"]
    names = isinstance(refused, list) and all(isinstance(name, str) for name in refused)
    if not names or refused != sorted(set(refused)):
        return ["item_refused: a sorted list of registry ids without repeats"]
    return []


def _common(line: dict) -> list[str]:
    problems = [f"{name}: missing; every line carries it" for name in _REQUIRED if _dig(line, name) is None]
    if line.get("format") != FORMAT:
        problems.append("format: not the version 1.0 format string")
    if not (isinstance(line.get("observed_at"), str) and _UTC_SECOND.fullmatch(line["observed_at"])):
        problems.append("observed_at: not a time in utc to the second")
    included = _dig(line, "disclosure.included")
    if _dig(line, "disclosure.omitted") is None and included is None:
        problems.append("disclosure.omitted: missing; every line carries it")
    elif included is not None and not (
        isinstance(included, list)
        and all(isinstance(name, str) for name in included)
        and included == sorted(set(included))
        and _LEGACY_INCLUDED.issuperset(included)
    ):
        problems.append("disclosure.included: a sorted list of the former include names (LEGACY_FORMS)")
    if not (isinstance(_dig(line, "scan.uid"), str) and _UUID4.fullmatch(_dig(line, "scan.uid"))):
        problems.append("scan.uid: not a lower-case version 4 uuid")
    if not (isinstance(_dig(line, "machine.uid"), str) and _MACHINE_ID.fullmatch(_dig(line, "machine.uid"))):
        problems.append("machine.uid: not of the documented shape")
    return problems


def _agent_type(line: dict) -> list[str]:
    agent = line.get("ai_agent")
    if not isinstance(agent, dict):
        return []
    type_id = agent.get("type_id")
    if type(type_id) is not int or type_id not in AGENT_TYPES:
        return ["ai_agent.type_id: not a number from the vocabulary"]
    problems: list[str] = []
    caption = AGENT_TYPES[type_id]
    if (caption is not None and agent.get("type") != caption) or (caption is None and not agent.get("type")):
        problems.append("ai_agent.type: does not match its type_id")
    if line.get("record_type") == "ai_app" and type_id != 0:
        problems.append("ai_agent.type_id: every ai_app is 0")
    return problems


class _NonFinite(ValueError):
    """A number that is not finite: NaN, Infinity, -Infinity, or one too large to be finite."""


def _refuse_constant(name: str) -> float:
    raise _NonFinite


def _finite_float(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise _NonFinite
    return number


def validate_line(line: str, *, known_server_names: Collection[str] = ()) -> list[str]:
    """Return the problems found in one record line; an empty list means the line is valid.

    ``known_server_names`` are the real tool-server names the registry knows (rollup_problems).
    """
    if len(line) > LINE_BYTES:
        return ["line: longer than the line-size limit"]
    try:
        size = len(line.encode("utf-8"))
    except UnicodeEncodeError:
        return ["line: not utf-8 text"]
    if size > LINE_BYTES:
        return ["line: longer than the line-size limit"]
    try:
        data = json.loads(line, parse_constant=_refuse_constant, parse_float=_finite_float)
    except _NonFinite:
        return ["line: holds nan or infinity, which json does not allow"]
    except (ValueError, RecursionError):
        return ["line: not one complete json object"]
    if not isinstance(data, dict):
        return ["line: not one json object"]
    problems = (
        _common(data)
        + _agent_type(data)
        + _item_refused(data)
        + _identity(data)
        + rollup_problems(data, known_server_names=known_server_names)
    )
    problems += evidence_problems(data, _shown)
    nodes = list(_walk(data))
    if max(level for _path, _node, level in nodes) > DEPTH_LIMIT:
        problems.append("line: nested deeper than the limit")
    for path, node, _level in nodes:
        if isinstance(node, dict | list) and len(node) > ENTRIES_LIMIT:
            problems.append(f"{path}: more entries than the limit")
        if path in _KEYS and isinstance(node, dict):
            row = _KEYS[path]
            problems.extend(
                f"{path}: a key outside the {row} vocabulary" for key in node if not in_vocabulary(row, key)
            )
        if path in _MAY_BE_UNKNOWN and isinstance(node, dict | list):
            if not (isinstance(node, dict) and node.get("strength") == "unknown"):
                problems.append(f"{path}: a plain value, or an unknown answer")
        elif isinstance(node, dict | list) and (path in _SINGLE_VALUE or _READER.fullmatch(path)):
            problems.append(f"{path}: holds one value, not a list or a map")
        if path == "credentials.in_reach.value[]" and isinstance(node, dict):
            if "loaded_in_agent" in node and node.get("kind") != "ssh-private-key":
                problems.append("credentials.in_reach.value[].loaded_in_agent: only on an ssh-private-key entry")
            problems.extend(identifier_problems(node))
        if isinstance(node, dict):
            problems.extend(_object(path, node))
        elif not isinstance(node, list):
            problems.extend(_scalar(path, node, data))
    return problems

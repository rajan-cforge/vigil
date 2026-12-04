"""Rules that tie fields of one line together (docs/record-format.md, "Rule groups" and "Reduced shapes").

Starting modes and the rules they set aside, the widest rule groups, rule-set counts, rule
shapes, tool-server names, and the basis of flags. A line is untrusted, so every value is
type-checked before use and nothing here raises. A problem never repeats a value.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping

from vigil.record.vocab import VOCABULARIES

DROPPED: Mapping[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "auto": (("unrestricted-shell", "interpreter-or-shell"), ("runs-other-commands", "package-runner-or-installer")),
}
"""Per starting mode that sets rules aside: the groups set aside for certain, and those perhaps set aside."""
WITHOUT_RANGE = ("bypass",)
"""Starting modes whose row says the dropped range does not arise."""

_REPLACEMENT = re.compile(r"(user|plugin)-defined-[1-9][0-9]*")
_PROGRAM = re.compile(r"[A-Za-z0-9._+-]{1,40}")
_SHAPE_REQUIRED = frozenset({"list", "tool", "wide", "count"})
_SHAPE_ALLOWED = _SHAPE_REQUIRED | {"program"}
_SHAPES = "permissions.agent.rule_sets.value[].rule_shapes"
_I = "run.instances.value[]"


def _dig(node: object, dotted: str) -> object:
    for key in dotted.split("."):
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def _maps(node: object) -> list[dict]:
    return [entry for entry in node if isinstance(entry, dict)] if isinstance(node, list) else []


def _list(node: object) -> list:
    return node if isinstance(node, list) else []


def _whole(node: object) -> bool:
    return type(node) is int and node >= 0


def _reasons(answer: dict) -> list[str]:
    missing = answer.get("missing")
    return sorted(m for m in missing if isinstance(m, str)) if isinstance(missing, list) else []


def _count(node: object) -> int:
    return node if type(node) is int else 0


def _rank(strength: object) -> int:
    order = VOCABULARIES["strength"]
    return order.index(strength) if isinstance(strength, str) and strength in order else len(order)


def _set_name(rule_set: dict) -> str:
    project = rule_set.get("project")
    return f"{project}/{rule_set.get('scope')}" if project else str(rule_set.get("scope"))


def _group_counts(line: dict, references: object) -> tuple[dict[str, int], int]:
    counts: dict[str, int] = {}
    total = 0
    names = references if isinstance(references, list) else None
    for rule_set in _maps(_dig(line, "permissions.agent.rule_sets.value")):
        if names is not None and _set_name(rule_set) not in names:
            continue
        total += _count(rule_set.get("allow"))
        groups = rule_set.get("groups")
        for group, count in (groups if isinstance(groups, dict) else {}).items():
            counts[group] = counts.get(group, 0) + _count(count)
    return counts, total


def _widest(order: tuple[str, ...], counts: Mapping[str, int], total: int, set_aside: tuple[str, ...] = ()) -> str:
    for group in order:
        if counts.get(group, 0) > 0 and group not in set_aside:
            return group
    return "narrow-rules-only" if total > 0 else "no-allow-rules"


def _instance(line: dict, instance: dict) -> list[str]:
    mode = instance.get("starting_mode") if isinstance(instance.get("starting_mode"), dict) else {}
    force = instance.get("widest_in_force")
    if not isinstance(force, dict):
        return [f"{_I}: an instance carries widest_in_force"]
    problems: list[str] = []
    if _rank(force.get("strength")) < _rank(mode.get("strength")):
        problems.append(f"{_I}.widest_in_force: stronger than the instance's starting_mode")
    if (mode.get("value") == "bypass") != (force.get("value") == "bypass-mode"):
        problems.append(f"{_I}.widest_in_force: bypass-mode is written exactly when the starting mode is bypass")
    without_range = mode.get("value") is None or mode.get("value") in WITHOUT_RANGE
    if ("dropped_in_starting_mode" in instance) == without_range:
        problems.append(
            f"{_I}.dropped_in_starting_mode: written exactly when the starting mode is known and not bypass"
        )
    dropped_answer = instance.get("dropped_in_starting_mode")
    if isinstance(dropped_answer, dict) and dropped_answer.get("strength") not in ("likely", "unknown"):
        problems.append(f"{_I}.dropped_in_starting_mode: always likely")
    dropped = _dig(instance, "dropped_in_starting_mode.value")
    if without_range or not isinstance(dropped, dict):
        return problems
    certain, possible = DROPPED.get(str(mode.get("value")), ((), ()))
    counts, total = _group_counts(line, instance.get("rule_sets"))
    low = sum(counts.get(group, 0) for group in certain)
    if dropped != {"low": low, "high": low + sum(counts.get(group, 0) for group in possible)}:
        problems.append(f"{_I}.dropped_in_starting_mode: not the range the starting-mode table gives")
    if force.get("strength") == "unknown":
        return problems
    if dropped.get("low") != dropped.get("high") and force.get("strength") != "likely":
        problems.append(f"{_I}.widest_in_force: likely when the dropped range is uncertain")
    if force.get("value") != _widest(VOCABULARIES["widest_in_force"], counts, total - low, certain):
        problems.append(f"{_I}.widest_in_force: not the widest group that may still be in force")
    return problems


def _rule_sets(line: dict) -> list[str]:
    problems: list[str] = []
    sets = _maps(_dig(line, "permissions.agent.rule_sets.value"))
    for rule_set in sets:
        groups = rule_set.get("groups")
        if isinstance(groups, dict) and not all(_whole(n) for n in groups.values()):
            problems.append("permissions.agent.rule_sets.value[].groups: each count is a whole number, 0 or more")
        for name in ("allow", "ask", "deny"):
            if name in rule_set and not _whole(rule_set[name]):
                problems.append(f"permissions.agent.rule_sets.value[]: {name} is a whole number, 0 or more")
        if sum(_count(n) for n in (groups if isinstance(groups, dict) else {}).values()) != rule_set.get("allow"):
            problems.append("permissions.agent.rule_sets.value[].groups: counts do not add up to the allow count")
    known = {_set_name(rule_set) for rule_set in sets}
    sets_answer = _dig(line, "permissions.agent.rule_sets")
    sets_answer = sets_answer if isinstance(sets_answer, dict) else {}
    sets_partial = sets_answer.get("coverage") == "partial" or sets_answer.get("strength") == "unknown"
    for instance in _maps(_dig(line, "run.instances.value")):
        references = instance.get("rule_sets")
        if not isinstance(references, list) or any(not isinstance(n, str) for n in references):
            problems.append(f"{_I}.rule_sets: names a rule set the record does not carry")
            continue
        unread = [name for name in references if name not in known]
        if unread and not sets_partial:
            problems.append(f"{_I}.rule_sets: names a rule set the record does not carry")
        elif (
            unread
            and _dig(instance, "starting_mode.value") != "bypass"
            and _dig(instance, "widest_in_force.strength") != "unknown"
        ):
            problems.append(f"{_I}.widest_in_force: unknown when a rule set it names was not read")
    configured = _dig(line, "permissions.agent.widest_configured")
    if isinstance(configured, dict) and configured.get("strength") != "unknown":
        if configured.get("strength") != _dig(line, "permissions.agent.rule_sets.strength"):
            problems.append("permissions.agent.widest_configured: strength is not that of the rule sets")
        sets_answer = _dig(line, "permissions.agent.rule_sets")
        sets_answer = sets_answer if isinstance(sets_answer, dict) else {}
        if configured.get("coverage") != sets_answer.get("coverage") or _reasons(configured) != _reasons(sets_answer):
            problems.append("permissions.agent.widest_configured: coverage and missing are those of the rule sets")
        counts, total = _group_counts(line, None)
        if configured.get("value") != _widest(VOCABULARIES["widest_configured"], counts, total):
            problems.append("permissions.agent.widest_configured: not the widest group counted in the rule sets")
    return problems


def _shapes(line: dict, included: list) -> list[str]:
    problems: list[str] = []
    names = [server.get("name") for server in _maps(_dig(line, "connections.tool_servers.value"))]
    servers = {name for name in names if isinstance(name, str)}
    for rule_set in _maps(_dig(line, "permissions.agent.rule_sets.value")):
        if "rule_shapes" not in rule_set:
            continue
        shapes = rule_set["rule_shapes"]
        if "rule-shapes" not in included:
            problems.append(f"{_SHAPES}: present although rule-shapes is not included")
        if not isinstance(shapes, list) or len(_maps(shapes)) != len(shapes):
            problems.append(f"{_SHAPES}: a list of maps")
            continue
        for shape in shapes:
            if not _SHAPE_REQUIRED <= set(shape) <= _SHAPE_ALLOWED:
                problems.append(f"{_SHAPES}[]: keys are list, tool, wide, count and, where it applies, program")
            if _count(shape.get("count")) < 1:
                problems.append(f"{_SHAPES}[].count: a whole number above zero")
            program = shape.get("program")
            if shape.get("tool") == "tool-server":
                if not isinstance(program, str) or program not in servers:
                    problems.append(f"{_SHAPES}[].program: a tool-server rule carries a server's name")
            elif "program" in shape and shape.get("tool") != "shell":
                problems.append(f"{_SHAPES}[].program: only on a shell or tool-server rule")
            elif program not in (None, "[other]") and not (isinstance(program, str) and _PROGRAM.fullmatch(program)):
                problems.append(f"{_SHAPES}[].program: breaks the character rule and is not [other]")
        for name in ("allow", "ask", "deny"):
            if sum(_count(s.get("count")) for s in shapes if s.get("list") == name) != rule_set.get(name):
                problems.append(f"{_SHAPES}: the {name} shapes do not add up to the {name} count")
    return problems


def _servers(line: dict, included: list, known: Collection[str]) -> list[str]:
    problems: list[str] = []
    for server in _maps(_dig(line, "connections.tool_servers.value")):
        name = server.get("name")
        replaced = _REPLACEMENT.fullmatch(name) if isinstance(name, str) else None
        if not isinstance(name, str):
            problems.append("connections.tool_servers.value[].name: a name is text")
        elif replaced and (replaced.group(1) == "plugin") != (server.get("source") == "plugin"):
            problems.append("connections.tool_servers.value[].name: plugin-defined names are for plugin servers only")
        elif not replaced and "server-names" not in included and name not in known:
            problems.append(
                "connections.tool_servers.value[].name: "
                "a replacement name or a name the registry knows, unless server-names is included"
            )
        if "program" in server and "server-programs" not in included:
            problems.append(
                "connections.tool_servers.value[].program: present although server-programs is not included"
            )
        program = server.get("program")
        if (
            "program" in server
            and program != "[other]"
            and not (isinstance(program, str) and _PROGRAM.fullmatch(program))
        ):
            problems.append(
                "connections.tool_servers.value[].program: a base name under the character rule, or [other]"
            )
    return problems


def rollup_problems(line: dict, *, known_server_names: Collection[str] = ()) -> list[str]:
    """Return the problems in the fields of one parsed line that must agree with one another.

    ``known_server_names`` are the real tool-server names the registry knows; under default disclosure no other real
    name may be written.
    """
    instances = _maps(_dig(line, "run.instances.value"))
    problems = [problem for instance in instances for problem in _instance(line, instance)]
    if instances and _dig(line, "permissions.agent.starting_mode") is not None:
        problems.append("permissions.agent.starting_mode: present although run.instances has entries")
    included = _dig(line, "disclosure.included")
    included = included if isinstance(included, list) else []
    known = frozenset(name for name in known_server_names if isinstance(name, str))
    problems += _rule_sets(line) + _shapes(line, included) + _servers(line, included, known)
    flags = line.get("flags")
    if "flags" in line and not isinstance(flags, list):
        problems.append("flags: a list of answer objects")
    if any(not isinstance(flag, dict) or flag.get("basis") != ["registry"] for flag in _list(flags)):
        problems.append("flags[]: the basis of a flag is always registry")
    return problems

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
DOCUMENTED_DEFAULT_MODES: Mapping[str, tuple[str, tuple[int, int, int], bool]] = {
    "claude-code": ("auto", (2, 1, 283), False),
    "antigravity-cli": ("auto", (1, 5, 7), True),
}
"""Per registry id, the starting mode the vendor documents when no settings file sets one, and the first version it
holds for: Claude Code, claims R2 step 3 and R3; Antigravity CLI, claims AG3. Before that version, or for a product
not listed, the default is not settled (R3: it depends on the plan), so nothing is set aside. The last item says
whether the default holds when the version is not known: for Antigravity CLI it does (owner, 2026-12-05)."""
CODEX_INSTALL_MODE_PRODUCTS = ("codex-cli", "chatgpt-desktop")
"""Products sharing the install-wide mode from Codex's approval policy and sandbox."""
PRECEDENCE = ("managed", "local", "project", "user-local", "user")
_MODE_VALUES = {"bypass": "bypass-mode", "auto": "auto-mode"}
"""Install-wide modes whose in-force value no rule can widen."""
_UNRECORDED_INSTALL_MODE_PRODUCTS = ("claude-desktop", "cursor", "openclaw")
"""Products whose mode roll-up can use settings that do not establish a matched process's mode."""
_PROMPT_FREE = ("auto", "bypass")
"""Settings scopes, highest first (claims K1): the first default mode set among them is the starting mode."""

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


def _set_names(rule_set: dict) -> set[str]:
    """A rule set's reference, scope:path; and, until the readers move to paths, p<N>/scope (LEGACY_FORMS)."""
    project, scope = rule_set.get("project"), rule_set.get("scope")
    return {f"{scope}:{project}", f"{project}/{scope}"} if project else {str(scope)}


def _group_counts(line: dict, references: object, in_force: bool = False) -> tuple[dict[str, int], int]:
    """Counts over the rule sets named (all when None); in force only, a set marked in_force "no" is left out."""
    names = {name for name in references if isinstance(name, str)} if isinstance(references, list) else None
    sets = _maps(_dig(line, "permissions.agent.rule_sets.value"))
    sets = [rule_set for rule_set in sets if not (in_force and rule_set.get("in_force") == "no")]
    return _counts([rule_set for rule_set in sets if names is None or _set_names(rule_set) & names])


def _counts(sets: list[dict]) -> tuple[dict[str, int], int]:
    counts: dict[str, int] = {}
    total = 0
    for rule_set in sets:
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


def documented_default_mode(agent_id: object, version: object) -> str | None:
    """The vendor's documented starting mode for a product and version when no settings file sets one, or None."""
    found = DOCUMENTED_DEFAULT_MODES.get(agent_id) if isinstance(agent_id, str) else None
    parts = re.match(r"(\d+)\.(\d+)\.(\d+)", version) if isinstance(version, str) else None
    if found is None:
        return None
    if parts is None:
        return found[0] if found[2] and version is None else None
    return found[0] if tuple(int(part) for part in parts.groups()) >= found[1] else None


def _version(version: object) -> tuple[int, ...] | None:
    parts = re.match(r"(\d+)\.(\d+)\.(\d+)", version) if isinstance(version, str) else None
    return tuple(int(part) for part in parts.groups()) if parts else None


def _documented_bypass(agent_id: object, version: object) -> bool:
    """Claims HL1: from 0.42.0 Sculptor's Claude Code harness approves every tool; nothing documents it earlier."""
    found = _version(version)
    return agent_id == "sculptor" and found is not None and found >= (0, 42, 0)


def _project_modes_ignored(agent_id: object, version: object) -> bool:
    """Claims R6: from Claude Code v2.1.257, auto and bypassPermissions in project or local settings do not take
    effect; the entry is skipped and the next scope decides. Before that version, or with none known, they count."""
    found = _version(version)
    return agent_id == "claude-code" and found is not None and found >= (2, 1, 257)


def _context_widest(sets: list[dict], default: str | None, ignored: bool = False, drops: bool = True) -> str:
    """The widest group in force in one context: the first mode set in settings precedence decides (claims K1, R2)."""
    modes = [
        rule_set.get("default_mode")
        for scope in PRECEDENCE
        for rule_set in sets
        if rule_set.get("scope") == scope
        # An ignored project or local mode is skipped, so the next scope decides (claims R6: "in user or managed
        # settings instead").
        and not (ignored and scope in ("project", "local") and rule_set.get("default_mode") in _PROMPT_FREE)
    ]
    mode = next((m for m in modes if isinstance(m, str) and m != "not-set"), default)
    if mode == "bypass":
        return "bypass-mode"
    if mode == "auto":
        return "auto-mode"  # a vendor classifier or sandbox decides, not the rules (owner, 2026-12-05)
    certain, _possible = DROPPED.get(str(mode), ((), ())) if drops else ((), ())
    counts, total = _counts(sets)
    low = sum(counts.get(group, 0) for group in certain)
    return _widest(VOCABULARIES["widest_in_force"], counts, total - low, certain)


def install_widest_in_force(
    rule_sets: object, *, agent_id: object = None, version: object = None, starting_mode: object = None
) -> dict[str, object]:
    """permissions.agent.widest_in_force: the widest group in force for a session started now without a launch flag.

    The widest over every context the rule sets describe: outside any project, and in each project. Launch flags are
    not read (claims R2, step 1), so the answer is likely and partial at best; unknown when the rule sets are.

    A product whose mode is one install-wide setting (Codex: approval policy and sandbox, claims X20 with FX10's
    defaults) passes its starting_mode answer: it is every context's mode, and unknown when it is unknown, since it
    could be bypass. When that mode is bypass or auto, it decides even if the rule sets are unknown. The modes'
    dropped rules (claims R5) are Claude Code's; no row says another product drops any.

    Sculptor's answer is its vendor's documentation (claims HL1), whatever its starting mode: its Pi harness is the
    gap, and no value is wider.
    """
    if _documented_bypass(agent_id, version):
        return {
            "value": "bypass-mode",
            "strength": "likely",
            "basis": ["vendor-documentation"],
            "coverage": "partial",
            "missing": ["not-looked-at", "undocumented-by-vendor"],
        }
    mode_gaps: list[str] = []
    if starting_mode is not None:
        mode = starting_mode.get("value") if isinstance(starting_mode, dict) else None
        if not isinstance(mode, str) or starting_mode.get("strength") == "unknown":  # type: ignore[union-attr]
            reason = starting_mode.get("reason") if isinstance(starting_mode, dict) else None
            return {"value": None, "strength": "unknown", "reason": reason if isinstance(reason, str) else "unreadable"}
        mode_gaps = _reasons(starting_mode)  # type: ignore[arg-type]
    value = rule_sets.get("value") if isinstance(rule_sets, dict) else None
    if not isinstance(rule_sets, dict) or rule_sets.get("strength") == "unknown" or not isinstance(value, list):
        reason = rule_sets.get("reason") if isinstance(rule_sets, dict) else None
        unknown = rule_sets.get("strength") == "unknown" if isinstance(rule_sets, dict) else False
        reason = reason if unknown and isinstance(reason, str) else "unreadable"
        mode = starting_mode.get("value") if isinstance(starting_mode, dict) else None
        if mode in _MODE_VALUES:
            # No rule group ranks above auto-mode: a known install-wide bypass or auto decides, rules unread (gate fix,
            # 2026-12-07). The rules' gap is kept in missing.
            return {
                "value": _MODE_VALUES[mode],
                "strength": "likely",
                "basis": ["settings-file", "vendor-documentation"],
                "coverage": "partial",
                "missing": sorted({reason, *mode_gaps, "not-looked-at"}),
            }
        return {
            "value": None,
            "strength": "unknown",
            "reason": reason,
        }
    # A rule set the product's own policy denies (in_force "no", such as an OpenClaw agent whose exec security is
    # deny) is configured, never in force (Codex's review of #120).
    sets = [rule_set for rule_set in _maps(value) if rule_set.get("in_force") != "no"]
    shared = [rule_set for rule_set in sets if not rule_set.get("project")]
    projects = {str(rule_set["project"]) for rule_set in sets if rule_set.get("project")}
    contexts = [shared] + [shared + [s for s in sets if str(s.get("project")) == p] for p in sorted(projects)]
    order = VOCABULARIES["widest_in_force"]
    default = starting_mode["value"] if isinstance(starting_mode, dict) else documented_default_mode(agent_id, version)
    ignored = _project_modes_ignored(agent_id, version)
    drops = agent_id is None or agent_id == "claude-code"
    widest = min((_context_widest(context, default, ignored, drops) for context in contexts), key=order.index)
    if isinstance(starting_mode, dict):
        # A mode a rule set carries never narrows a known install-wide auto or bypass.
        widest = min(widest, _MODE_VALUES.get(starting_mode["value"], widest), key=order.index)
    strength = max("likely", str(rule_sets.get("strength")), key=_rank)
    return {
        "value": widest,
        "strength": strength if strength in VOCABULARIES["strength"] else "likely",
        "basis": ["settings-file", "vendor-documentation"],
        "coverage": "partial",
        "missing": sorted({*_reasons(rule_sets), *mode_gaps, "not-looked-at"}),
    }


def _install(line: dict, instances: list[dict]) -> list[str]:
    force = _dig(line, "permissions.agent.widest_in_force")
    if not isinstance(force, dict) or force.get("strength") == "unknown":
        return []
    problems = []
    agent_id = _dig(line, "ai_agent.uid")
    starting_mode = _dig(line, "permissions.agent.starting_mode")
    if starting_mode is None and instances and agent_id in CODEX_INSTALL_MODE_PRODUCTS:
        # The format writes the install-wide mode on each Codex instance instead of at the top level.
        first_mode = instances[0].get("starting_mode")
        if any(instance.get("starting_mode") != first_mode for instance in instances):
            problems.append(f"{_I}: instances disagree on the install-wide starting mode")
        starting_mode = {} if first_mode is None else first_mode
    found = install_widest_in_force(
        _dig(line, "permissions.agent.rule_sets"),
        agent_id=agent_id,
        version=_dig(line, "ai_agent.version"),
        starting_mode=starting_mode,
    )
    expected = [found.get("value")]
    if starting_mode is None and instances and agent_id in _UNRECORDED_INSTALL_MODE_PRODUCTS:
        # When the format leaves the install's mode out, its auto or bypass outcome is also possible.
        expected.extend(_MODE_VALUES.values())
    if force.get("value") not in expected:
        problems.append("permissions.agent.widest_in_force: not the widest group in force over the rule sets")
    if _rank(force.get("strength")) < _rank("likely"):
        problems.append("permissions.agent.widest_in_force: never stronger than likely, as launch flags are not read")
    return problems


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
    counts, total = _group_counts(line, instance.get("rule_sets"), in_force=True)
    low = sum(counts.get(group, 0) for group in certain)
    if dropped != {"low": low, "high": low + sum(counts.get(group, 0) for group in possible)}:
        problems.append(f"{_I}.dropped_in_starting_mode: not the range the starting-mode table gives")
    if force.get("strength") == "unknown":
        return problems
    if dropped.get("low") != dropped.get("high") and force.get("strength") != "likely":
        problems.append(f"{_I}.widest_in_force: likely when the dropped range is uncertain")
    expected = (
        "auto-mode"
        if mode.get("value") == "auto"
        else _widest(VOCABULARIES["widest_in_force"], counts, total - low, certain)
    )
    if force.get("value") != expected:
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
    known = {name for rule_set in sets for name in _set_names(rule_set)}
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


def _shapes(line: dict, omitted: list) -> list[str]:
    problems: list[str] = []
    names = [server.get("name") for server in _maps(_dig(line, "connections.tool_servers.value"))]
    servers = {name for name in names if isinstance(name, str)}
    for rule_set in _maps(_dig(line, "permissions.agent.rule_sets.value")):
        if "rule_shapes" not in rule_set:
            continue
        shapes = rule_set["rule_shapes"]
        if "rule-shapes" in omitted:
            problems.append(f"{_SHAPES}: present although rule-shapes is omitted")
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


def _servers(line: dict, omitted: list) -> list[str]:
    problems: list[str] = []
    for server in _maps(_dig(line, "connections.tool_servers.value")):
        if not isinstance(server.get("name"), str):
            problems.append("connections.tool_servers.value[].name: a name is text")
        if "server-names" in omitted and server.get("name") != "[omitted]":
            problems.append("connections.tool_servers.value[].name: [omitted] when server-names is omitted")
        if "program" in server and "server-programs" in omitted:
            problems.append("connections.tool_servers.value[].program: present although server-programs is omitted")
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

    Every tool server keeps its real name (owner, 2026-12-04). ``known_server_names`` is accepted and ignored until
    the callers that still pass it drop it.
    """
    instances = _maps(_dig(line, "run.instances.value"))
    problems = [problem for instance in instances for problem in _instance(line, instance)]
    if instances and _dig(line, "permissions.agent.starting_mode") is not None:
        problems.append("permissions.agent.starting_mode: present although run.instances has entries")
    omitted = _dig(line, "disclosure.omitted")
    omitted = omitted if isinstance(omitted, list) else []
    problems += _rule_sets(line) + _install(line, instances) + _shapes(line, omitted) + _servers(line, omitted)
    flags = line.get("flags")
    if "flags" in line and not isinstance(flags, list):
        problems.append("flags: a list of answer objects")
    if any(not isinstance(flag, dict) or flag.get("basis") != ["registry"] for flag in _list(flags)):
        problems.append("flags[]: the basis of a flag is always registry")
    return problems

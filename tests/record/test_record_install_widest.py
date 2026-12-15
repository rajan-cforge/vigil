"""permissions.agent.widest_in_force: what applies to a session started now without a launch flag (owner, 2026-12-04).

The widest group over every context the rule sets describe, outside any project and in each project. In each context
the first default mode set in settings precedence decides (claims K1, R2 step 2). Launch flags are not read (claims
R2 step 1), so the answer is always likely and partial. Fixture rule sets are invented.
"""

from __future__ import annotations

import json

import pytest

from tests.record import spec
from tests.record.conftest import Product

GAP = "not-looked-at"


def _set(scope: str, groups: dict[str, int], mode: str = "not-set", project: str | None = None) -> dict:
    entry: dict[str, object] = {"scope": scope, "allow": sum(groups.values()), "ask": 0, "deny": 0}
    entry |= {"groups": groups, "default_mode": mode}
    return entry | ({"project": project} if project else {})


def _sets(*entries: dict, missing: list[str] | None = None) -> dict:
    answer: dict[str, object] = {"value": list(entries), "strength": "exact", "basis": ["settings-file"]}
    answer["coverage"] = "partial" if missing else "complete"
    return answer | ({"missing": missing} if missing else {})


def _widest(product: Product, rule_sets: object) -> dict:
    return product.function("install_widest_in_force")(rule_sets)


@pytest.mark.happy
def test_install_widest_in_force_with_no_mode_set_is_the_widest_configured_group_likely_and_partial(
    product: Product,
) -> None:
    """No mode set: the built-in default is taken to drop nothing; launch flags are the gap."""
    answer = _widest(product, _sets(_set("user", {"unrestricted-shell": 1, "narrow": 2})))
    assert answer == {
        "value": "unrestricted-shell",
        "strength": "likely",
        "basis": ["settings-file", "vendor-documentation"],
        "coverage": "partial",
        "missing": [GAP],
    }


@pytest.mark.happy
def test_install_widest_in_force_sets_aside_what_auto_mode_drops_for_certain(product: Product) -> None:
    """In auto a classifier decides, not the rules (owner, 2026-12-05): auto-mode, whatever rules R5 drops."""
    answer = _widest(product, _sets(_set("user", {"unrestricted-shell": 1, "narrow": 1}, "auto")))
    assert answer["value"] == "auto-mode"
    answer = _widest(product, _sets(_set("user", {"interpreter-or-shell": 2}, "auto")))
    assert answer["value"] == "auto-mode"


@pytest.mark.happy
def test_install_widest_in_force_takes_the_widest_context_and_settings_precedence(product: Product) -> None:
    """A project's local mode outranks the user's; managed outranks every other scope (claims K1). Auto is auto-mode
    (owner, 2026-12-05)."""
    user = _set("user", {"unrestricted-shell": 1}, "auto")
    assert _widest(product, _sets(user))["value"] == "auto-mode"
    plan = _set("user", {"unrestricted-shell": 1}, "plan")
    local = _set("local", {}, "bypass", project="~/work/payments-api")
    assert _widest(product, _sets(plan, local))["value"] == "bypass-mode"
    managed = _set("managed", {}, "plan")
    bypass = _set("user", {"unrestricted-shell": 1}, "bypass")
    assert _widest(product, _sets(managed, bypass))["value"] == "unrestricted-shell"


@pytest.mark.happy
def test_install_widest_in_force_keeps_the_rule_sets_gaps(product: Product) -> None:
    """The rule sets' own missing reasons stay, beside the launch-flag gap."""
    answer = _widest(product, _sets(_set("user", {"narrow": 1}), missing=["unreadable"]))
    assert answer["value"] == "narrow-rules-only" and answer["missing"] == [GAP, "unreadable"]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("rule_sets", "reason"),
    [
        (
            {"value": None, "strength": "unknown", "reason": "not-looked-at-needs-consent"},
            "not-looked-at-needs-consent",
        ),
        (None, "unreadable"),
        ("text", "unreadable"),
        ({"value": "not a list", "strength": "exact"}, "unreadable"),
        ({"value": None, "strength": "unknown", "reason": 7}, "unreadable"),
    ],
)
def test_install_widest_in_force_is_unknown_when_the_rule_sets_are(
    product: Product, rule_sets: object, reason: str
) -> None:
    """Rule sets that are unknown or not an answer give unknown, with their reason; nothing raises."""
    assert _widest(product, rule_sets) == {"value": None, "strength": "unknown", "reason": reason}


@pytest.mark.unhappy
def test_install_widest_in_force_takes_hostile_entries_without_raising(product: Product) -> None:
    """Entries of any shape are skipped or counted as zero; an unrecognised mode drops nothing."""
    hostile = {"value": [1, None, {"scope": 5, "groups": [1], "default_mode": ["bypass"]}], "strength": "exact"}
    assert _widest(product, hostile)["value"] == "no-allow-rules"
    odd = _sets(_set("user", {"unrestricted-shell": 1}, "other"))
    assert _widest(product, odd)["value"] == "unrestricted-shell"


# --- The validator holds a written answer to the definition.
def _line(widest: object) -> dict:
    line = spec.example(1)
    line["permissions"]["agent"]["widest_in_force"] = widest
    return line


@pytest.mark.happy
def test_rollup_problems_accepts_an_install_widest_in_force_that_follows_the_definition(product: Product) -> None:
    """The answer install_widest_in_force gives for a worked example's rule sets passes."""
    line = spec.example(1)
    widest = _widest(product, line["permissions"]["agent"]["rule_sets"])
    assert product.function("rollup_problems")(_line(widest)) == []


@pytest.mark.unhappy
def test_rollup_problems_rejects_an_install_widest_in_force_against_the_definition(product: Product) -> None:
    """A wrong group, or a strength above likely, is a problem; the problem repeats no value."""
    widest = _widest(product, spec.example(1)["permissions"]["agent"]["rule_sets"])
    wrong = widest | {"value": "bypass-mode"}
    problems = product.function("rollup_problems")(_line(wrong))
    assert problems == ["permissions.agent.widest_in_force: not the widest group in force over the rule sets"]
    exact = widest | {"strength": "exact"}
    problems = product.function("rollup_problems")(_line(exact))
    assert problems == ["permissions.agent.widest_in_force: never stronger than likely, as launch flags are not read"]


@pytest.mark.unhappy
def test_validate_line_rejects_an_install_widest_in_force_outside_its_vocabulary(product: Product) -> None:
    """The install-wide answer takes the widest_in_force vocabulary."""
    widest = {"value": "everything", "strength": "likely", "basis": ["settings-file"], "coverage": "partial"}
    widest["missing"] = [GAP]
    problems = product.function("validate_line")(json.dumps(_line(widest)))
    assert any(problem.startswith("permissions.agent.widest_in_force.value") for problem in problems), problems


# --- Owner, 2026-12-04: a rule set with no mode set takes the vendor's documented default, not manual.
SHELL_AND_NARROW = {"unrestricted-shell": 1, "narrow": 1}


@pytest.mark.happy
@pytest.mark.parametrize(
    ("agent_id", "version", "value"),
    [("claude-code", "2.1.283", "auto-mode"), ("antigravity-cli", "1.5.7", "auto-mode")],
)
def test_install_widest_in_force_with_no_mode_set_takes_the_documented_default(
    product: Product, agent_id: str, version: str, value: str
) -> None:
    """Claude Code from v2.1.283 (claims R2 step 3, R3) and Antigravity CLI from v1.5.7 (claims AG3) start in auto,
    which is auto-mode (owner, 2026-12-05)."""
    widest = product.function("install_widest_in_force")
    answer = widest(_sets(_set("user", SHELL_AND_NARROW)), agent_id=agent_id, version=version)
    assert answer["value"] == value
    answer = widest(_sets(_set("user", SHELL_AND_NARROW, "manual")), agent_id=agent_id, version=version)
    assert answer["value"] == "unrestricted-shell"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("agent_id", "version"),
    [
        ("claude-code", "2.1.282"),
        ("claude-code", None),
        ("claude-code", "x.y"),
        ("antigravity-cli", "1.5.6"),
        ("example-coder", "9.9.9"),
        (None, None),
    ],
)
def test_install_widest_in_force_with_no_documented_default_drops_nothing(
    product: Product, agent_id: object, version: object
) -> None:
    """An earlier or unknown version, whose default depends on the plan (claims R3), or a product with no documented
    default, is taken at its widest: nothing is set aside."""
    answer = product.function("install_widest_in_force")(
        _sets(_set("user", SHELL_AND_NARROW)), agent_id=agent_id, version=version
    )
    assert answer["value"] == "unrestricted-shell"


@pytest.mark.unhappy
def test_rollup_problems_holds_the_install_widest_in_force_to_the_products_documented_default(
    product: Product,
) -> None:
    """The validator reads the line's registry id and version: a Claude Code line with no mode set is in auto."""
    line = spec.example(1)
    line["ai_agent"].update(uid="claude-code", version="2.1.290")
    line["permissions"]["agent"]["rule_sets"] = _sets(_set("user", SHELL_AND_NARROW))
    line["permissions"]["agent"]["widest_in_force"] = {
        "value": "unrestricted-shell",
        "strength": "likely",
        "basis": ["settings-file", "vendor-documentation"],
        "coverage": "partial",
        "missing": [GAP],
    }
    problems = product.function("rollup_problems")(line)
    assert "permissions.agent.widest_in_force: not the widest group in force over the rule sets" in problems


@pytest.mark.happy
def test_documented_default_mode_of_claude_code_from_v2_1_283_is_auto() -> None:
    """Called directly: the documented default holds from the version the vendor names."""
    from vigil.record.rollup import documented_default_mode

    assert documented_default_mode("claude-code", "2.1.283") == "auto"
    assert documented_default_mode("antigravity-cli", "1.6.0-beta") == "auto"


@pytest.mark.unhappy
@pytest.mark.parametrize(("agent_id", "version"), [("claude-code", "2.0.999"), ("claude-code", 7), (5, "2.1.300")])
def test_documented_default_mode_is_none_when_not_settled(agent_id: object, version: object) -> None:
    """An earlier version, a version that is not text, or an id that is not text has no documented default."""
    from vigil.record.rollup import documented_default_mode

    assert documented_default_mode(agent_id, version) is None


@pytest.mark.happy
def test_documented_default_mode_of_antigravity_cli_with_no_version_is_auto() -> None:
    """Owner, 2026-12-05: for Antigravity CLI a mode not set means auto (claims AG3), also when the version is not
    known; a known version before v1.5.7 still has none."""
    from vigil.record.rollup import documented_default_mode

    assert documented_default_mode("antigravity-cli", None) == "auto"
    assert documented_default_mode("antigravity-cli", "1.5.6") is None
    assert documented_default_mode("claude-code", None) is None


# --- Claims R6: from Claude Code v2.1.257, auto and bypassPermissions set in project or local settings do not take
# effect, and the session starts in Manual mode.
@pytest.mark.unhappy
@pytest.mark.parametrize("scope", ["project", "local"])
def test_install_widest_in_force_ignores_a_project_bypass_or_auto_in_claude_code_from_v2_1_257(
    product: Product, scope: str
) -> None:
    """A project or local bypass reads as Manual (nothing set aside); before v2.1.257, or with no version, it is
    bypass, the worst case."""
    widest = product.function("install_widest_in_force")
    user = _set("user", SHELL_AND_NARROW, "manual")
    project = _set(scope, {}, "bypass", project="~/work/payments-api")
    assert widest(_sets(user, project), agent_id="claude-code", version="2.1.257")["value"] == "unrestricted-shell"
    assert widest(_sets(user, project), agent_id="claude-code", version="2.1.256")["value"] == "bypass-mode"
    assert widest(_sets(user, project), agent_id="claude-code", version=None)["value"] == "bypass-mode"
    auto = _set(scope, {}, "auto", project="~/work/payments-api")
    assert widest(_sets(user, auto), agent_id="claude-code", version="2.1.300")["value"] == "unrestricted-shell"


@pytest.mark.happy
def test_install_widest_in_force_keeps_a_user_bypass_in_claude_code(product: Product) -> None:
    """Bypass in the user's settings still takes effect (claims R6 names only project and local)."""
    widest = product.function("install_widest_in_force")
    answer = widest(_sets(_set("user", {}, "bypass")), agent_id="claude-code", version="2.1.300")
    assert answer["value"] == "bypass-mode"


@pytest.mark.unhappy
def test_install_widest_in_force_lets_the_next_scope_decide_past_an_ignored_project_mode(product: Product) -> None:
    """Claims R6 says to set these modes "in user or managed settings instead": an ignored project bypass is
    skipped, never read as Manual, so a user-scope bypass still applies; with no other mode, the default decides."""
    widest = product.function("install_widest_in_force")
    user = _set("user", SHELL_AND_NARROW, "bypass")
    project = _set("project", {}, "bypass", project="~/work/payments-api")
    assert widest(_sets(user, project), agent_id="claude-code", version="2.1.300")["value"] == "bypass-mode"
    unset = _set("user", SHELL_AND_NARROW)
    answer = widest(_sets(unset, project), agent_id="claude-code", version="2.1.300")
    assert answer["value"] == "auto-mode"  # the documented default, auto


# --- Codex (owner, 2026-12-05; Codex's #100 follow-up): the rule sets carry no mode; the reader's install-wide
# starting mode (X20, with FX10's defaults) is every context's mode, and Codex's auto sets no rule aside.
CODEX_RULES = {"interpreter-or-shell": 1}


def _mode(value: str) -> dict:
    return {
        "value": value,
        "strength": "likely",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account", "not-looked-at"],
        "determined_by": "settings-file",
    }


@pytest.mark.happy
@pytest.mark.parametrize(
    ("mode", "value"), [("auto", "auto-mode"), ("manual", "interpreter-or-shell"), ("bypass", "bypass-mode")]
)
def test_install_widest_in_force_takes_codexs_starting_mode_for_every_context(
    product: Product, mode: str, value: str
) -> None:
    """Bypass is bypass-mode, auto is auto-mode; manual keeps every rule, since no row says Codex sets any aside."""
    widest = product.function("install_widest_in_force")
    answer = widest(_sets(_set("user", CODEX_RULES)), agent_id="codex-cli", version=None, starting_mode=_mode(mode))
    assert answer["value"] == value
    assert answer["missing"] == ["held-in-vendor-account", "not-looked-at"]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("starting", "reason"),
    [
        ({"value": None, "strength": "unknown", "reason": "unreadable"}, "unreadable"),
        ("auto", "unreadable"),
        ({"value": None, "strength": "unknown", "reason": "not-looked-at"}, "not-looked-at"),
    ],
)
def test_install_widest_in_force_is_unknown_when_codexs_starting_mode_is(
    product: Product, starting: object, reason: str
) -> None:
    """An unknown or malformed starting mode could be bypass: the answer is unknown with its reason, never narrower."""
    widest = product.function("install_widest_in_force")
    answer = widest(_sets(_set("user", CODEX_RULES)), agent_id="chatgpt-desktop", version=None, starting_mode=starting)
    assert answer == {"value": None, "strength": "unknown", "reason": reason}


@pytest.mark.unhappy
def test_rollup_problems_holds_codexs_install_widest_in_force_to_its_starting_mode(product: Product) -> None:
    """The validator reads the line's starting mode too: a Codex line in bypass written as rules only is refused,
    and the right answer passes."""
    line = spec.example(1)
    line["ai_agent"].update(uid="codex-cli", version="0.50.0")
    line["permissions"]["agent"]["rule_sets"] = _sets(_set("user", CODEX_RULES))
    line["permissions"]["agent"]["starting_mode"] = _mode("bypass")
    del line["run"]["instances"]
    right = product.function("install_widest_in_force")(
        line["permissions"]["agent"]["rule_sets"],
        agent_id="codex-cli",
        version="0.50.0",
        starting_mode=_mode("bypass"),
    )
    line["permissions"]["agent"]["widest_in_force"] = right
    assert not [p for p in product.function("rollup_problems")(line) if "widest_in_force" in p]
    line["permissions"]["agent"]["widest_in_force"] = dict(right, value="interpreter-or-shell")
    assert "permissions.agent.widest_in_force: not the widest group in force over the rule sets" in (
        product.function("rollup_problems")(line)
    )


# --- Owner's ruling, 2026-12-05: auto mode is its own in-force value, auto-mode, wherever the mode is auto.
@pytest.mark.happy
@pytest.mark.parametrize(
    ("agent_id", "version", "starting"),
    [
        ("claude-code", "2.1.300", None),
        ("antigravity-cli", None, None),
        ("codex-cli", None, "auto"),
        (None, None, None),
    ],
)
def test_install_widest_in_force_is_auto_mode_wherever_the_mode_is_auto(
    product: Product, agent_id: object, version: object, starting: object
) -> None:
    """A vendor classifier or sandbox decides in auto, not the rules: the answer is auto-mode."""
    widest = product.function("install_widest_in_force")
    mode = "not-set" if agent_id in ("claude-code", "antigravity-cli") or starting else "auto"
    rule_sets = _sets(_set("user", SHELL_AND_NARROW, mode))
    answer = widest(rule_sets, agent_id=agent_id, version=version, starting_mode=_mode(starting) if starting else None)
    assert answer["value"] == "auto-mode"


@pytest.mark.unhappy
def test_install_widest_in_force_keeps_bypass_wider_than_auto_mode(product: Product) -> None:
    """A project in bypass is wider than the user's auto: bypass-mode wins (the order puts it first)."""
    widest = product.function("install_widest_in_force")
    user = _set("user", {}, "auto")
    project = _set("project", {}, "bypass", project="~/work/payments-api")
    assert widest(_sets(user, project), agent_id="claude-code", version="2.1.100")["value"] == "bypass-mode"


@pytest.mark.unhappy
def test_rollup_problems_holds_a_sessions_auto_mode_to_auto_mode(product: Product) -> None:
    """Example 1's session in auto is auto-mode; a group written instead is a problem."""
    line = spec.example(1)
    assert line["run"]["instances"]["value"][0]["widest_in_force"]["value"] == "auto-mode"
    line["run"]["instances"]["value"][0]["widest_in_force"]["value"] = "runs-other-commands"
    problems = product.function("rollup_problems")(line)
    assert any("widest_in_force: not the widest group that may still be in force" in p for p in problems)


# --- Gate fix (2026-12-07): a known bypass or auto mode decides even when the rule sets are unknown.
@pytest.mark.unhappy
@pytest.mark.parametrize(("mode", "value"), [("auto", "auto-mode"), ("bypass", "bypass-mode")])
def test_install_widest_in_force_takes_a_known_mode_over_unknown_rule_sets(
    product: Product, mode: str, value: str
) -> None:
    """No rule group ranks above auto-mode, so with the mode known to be auto or bypass the answer is that mode,
    likely, with the rule sets' gap in missing; the owner's Mac had Codex in auto with its rules unreadable."""
    widest = product.function("install_widest_in_force")
    rules = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    answer = widest(rules, agent_id="codex-cli", version=None, starting_mode=_mode(mode))
    assert answer["value"] == value and answer["strength"] == "likely"
    assert "not-looked-at" in answer["missing"] and answer["coverage"] == "partial"


@pytest.mark.unhappy
def test_install_widest_in_force_stays_unknown_over_unknown_rule_sets_in_a_narrower_mode(product: Product) -> None:
    """In manual the rules decide: with them unknown, the answer is unknown with their reason."""
    widest = product.function("install_widest_in_force")
    rules = {"value": None, "strength": "unknown", "reason": "unreadable"}
    answer = widest(rules, agent_id="codex-cli", version=None, starting_mode=_mode("manual"))
    assert answer == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
def test_rollup_problems_accepts_auto_mode_over_unknown_rule_sets(product: Product) -> None:
    """The validator recomputes the same answer from the line: auto-mode over unknown rule sets is valid."""
    line = spec.example(1)
    line["ai_agent"].update(uid="codex-cli", version="0.50.0")
    line["permissions"]["agent"]["rule_sets"] = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    line["permissions"]["agent"]["starting_mode"] = _mode("auto")
    del line["run"]["instances"]
    right = product.function("install_widest_in_force")(
        line["permissions"]["agent"]["rule_sets"], agent_id="codex-cli", version="0.50.0", starting_mode=_mode("auto")
    )
    line["permissions"]["agent"]["widest_in_force"] = right
    assert not [p for p in product.function("rollup_problems")(line) if "widest_in_force" in p]


# --- Codex's review of #120 at 6594431: a rule set the product's own policy denies is configured, never in force.
@pytest.mark.happy
def test_install_widest_in_force_leaves_out_a_rule_set_not_in_force(product: Product) -> None:
    denied = _set("user", {"interpreter-or-shell": 1}) | {"in_force": "no"}
    answer = _widest(product, _sets(denied, _set("user", {"narrow": 1})))
    assert answer["value"] == "narrow-rules-only"


@pytest.mark.happy
def test_rollup_problems_accepts_a_line_with_a_rule_set_not_in_force(product: Product) -> None:
    """widest_configured counts the denied set's rules; widest_in_force does not: the line is consistent."""
    line = spec.example(1)
    agent = line["permissions"]["agent"]
    sets = agent["rule_sets"]["value"]
    sets.append(_set("user", {"unrestricted-shell": 1}) | {"in_force": "no"})
    agent["widest_configured"] = agent["widest_configured"] | {"value": "unrestricted-shell"}
    agent["widest_in_force"] = _widest(product, agent["rule_sets"])
    assert agent["widest_in_force"]["value"] != "unrestricted-shell"
    assert product.function("validate_line")(json.dumps(line)) == []


@pytest.mark.unhappy
@pytest.mark.parametrize("marker", ["maybe", "yes", None, False, ["no"], {"no": "no"}, {}, []])
def test_validate_line_takes_only_no_for_in_force(product: Product, marker: object) -> None:
    """Owner's ruling 2026-12-10: when present, in_force is "no"; any other value, null included, is refused."""
    line = spec.example(1)
    line["permissions"]["agent"]["rule_sets"]["value"][0]["in_force"] = marker
    problems = product.function("validate_line")(json.dumps(line))
    assert any("rule_sets.value[].in_force" in problem for problem in problems), problems


@pytest.mark.happy
@pytest.mark.parametrize("uid", ["codex-cli", "chatgpt-desktop"])
def test_rollup_problems_checks_install_mode_from_codex_instances(product: Product, uid: str) -> None:
    """Codex records with instances use the shared instance mode to validate the install-wide answer."""
    line = spec.example(1)
    line["ai_agent"]["uid"] = uid
    agent = line["permissions"]["agent"]
    agent.pop("starting_mode", None)
    agent["rule_sets"] = _sets(_set("user", CODEX_RULES))
    mode = _mode("auto")
    for instance in line["run"]["instances"]["value"]:
        instance["starting_mode"] = mode
        instance["rule_sets"] = []
        instance["widest_in_force"] = {"value": "auto-mode", "strength": "likely", "basis": ["settings-file"]}
        instance["dropped_in_starting_mode"]["value"] = {"low": 0, "high": 0}
    agent["widest_in_force"] = product.function("install_widest_in_force")(
        agent["rule_sets"], agent_id=uid, starting_mode=mode
    )
    assert not [p for p in product.function("rollup_problems")(line) if "widest_in_force" in p]


@pytest.mark.unhappy
@pytest.mark.parametrize("problem", ["disagreement", "missing", "understates"])
def test_rollup_problems_rejects_invalid_codex_instance_install_mode(product: Product, problem: str) -> None:
    """A known roll-up requires a common readable mode and must agree with it."""
    line = spec.example(1)
    line["ai_agent"]["uid"] = "codex-cli"
    agent = line["permissions"]["agent"]
    agent.pop("starting_mode", None)
    agent["rule_sets"] = _sets(_set("user", CODEX_RULES))
    mode = _mode("auto")
    first, second = line["run"]["instances"]["value"]
    first["starting_mode"] = second["starting_mode"] = mode
    agent["widest_in_force"] = product.function("install_widest_in_force")(
        agent["rule_sets"], agent_id="codex-cli", starting_mode=mode
    )
    if problem == "disagreement":
        second["starting_mode"] = _mode("manual")
        expected = "run.instances.value[]: instances disagree on the install-wide starting mode"
    elif problem == "missing":
        del first["starting_mode"], second["starting_mode"]
        expected = "permissions.agent.widest_in_force: not the widest group in force over the rule sets"
    else:
        agent["widest_in_force"]["value"] = "interpreter-or-shell"
        expected = "permissions.agent.widest_in_force: not the widest group in force over the rule sets"
    assert expected in product.function("rollup_problems")(line)


@pytest.mark.unhappy
def test_rollup_problems_rejects_arbitrary_rollups_with_an_unrecorded_install_mode(product: Product) -> None:
    """Removing the install-wide mode leaves only its plausible outcomes, never arbitrary rule groups."""
    line = spec.example(1)
    line["ai_agent"]["uid"] = "openclaw"
    agent = line["permissions"]["agent"]
    agent.pop("starting_mode", None)
    agent["rule_sets"] = _sets(_set("user", CODEX_RULES))
    prev = product.function("install_widest_in_force")(
        agent["rule_sets"], agent_id="openclaw", starting_mode=_mode("bypass")
    )
    agent["widest_in_force"] = prev
    check = product.function("rollup_problems")
    problem = "permissions.agent.widest_in_force: not the widest group in force over the rule sets"
    assert problem not in check(line)
    agent["widest_in_force"] = dict(prev, value="no-allow-rules")
    assert problem in check(line)


# --- HL1: Sculptor's in-force answer is the vendor's documentation, from 0.42.0.
_UNDOCUMENTED = {"value": None, "strength": "unknown", "reason": "undocumented-by-vendor"}


@pytest.mark.happy
@pytest.mark.parametrize("version", ["0.42.0", "0.42.1", "1.0.0"])
def test_install_widest_in_force_is_bypass_for_sculptor_from_its_documented_version(
    product: Product, version: str
) -> None:
    """The Claude Code harness approves every tool; the Pi harness is the gap, and no value is wider."""
    answer = product.function("install_widest_in_force")(_UNDOCUMENTED, agent_id="sculptor", version=version)
    assert answer == {
        "value": "bypass-mode",
        "strength": "likely",
        "basis": ["vendor-documentation"],
        "coverage": "partial",
        "missing": ["not-looked-at", "undocumented-by-vendor"],
    }


@pytest.mark.unhappy
@pytest.mark.parametrize("version", ["0.41.9", "0.36.0", None, "nightly", 42])
def test_install_widest_in_force_stays_unknown_for_an_undocumented_sculptor(product: Product, version: object) -> None:
    answer = product.function("install_widest_in_force")(_UNDOCUMENTED, agent_id="sculptor", version=version)
    assert answer == _UNDOCUMENTED


@pytest.mark.unhappy
@pytest.mark.parametrize(("version", "accepted"), [("0.42.0", True), ("0.41.9", False)])
def test_rollup_problems_takes_sculptors_bypass_only_from_its_documented_version(
    product: Product, version: str, accepted: bool
) -> None:
    line = spec.example(1)
    line["ai_agent"].update(uid="sculptor", version=version)
    agent = line["permissions"]["agent"]
    del line["run"]["instances"], agent["rule_sets"], agent["widest_configured"]
    agent["starting_mode"] = _UNDOCUMENTED
    agent["widest_in_force"] = {
        "value": "bypass-mode",
        "strength": "likely",
        "basis": ["vendor-documentation"],
        "coverage": "partial",
        "missing": ["not-looked-at", "undocumented-by-vendor"],
    }
    problems = [p for p in product.function("rollup_problems")(line) if "widest_in_force" in p]
    assert (problems == []) is accepted


# --- An install-wide mode is never narrowed by a mode a rule set carries (Claude Desktop over shared settings).
@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("mode", "carried", "value"),
    [
        ("bypass", "manual", "bypass-mode"),
        ("bypass", "auto", "bypass-mode"),
        ("auto", "accept-edits", "auto-mode"),
        ("auto", "bypass", "bypass-mode"),
        ("manual", "bypass", "bypass-mode"),
        ("manual", "accept-edits", "runs-other-commands"),
    ],
)
def test_install_widest_in_force_takes_the_wider_of_the_install_mode_and_a_rule_sets_mode(
    product: Product, mode: str, carried: str, value: str
) -> None:
    """A wider permission is never reported as narrower: the sessions' mode and the settings' mode both count."""
    rules = _sets(_set("user", {"runs-other-commands": 1}, mode=carried))
    answer = product.function("install_widest_in_force")(rules, agent_id="claude-desktop", starting_mode=_mode(mode))
    assert answer["value"] == value

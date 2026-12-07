"""The product's line validator: what it accepts, and the breaches it reports.

The breaches are Track B's ``MUTATIONS``. Each validator pull request adds the whole kinds of
breach it catches (docs/migration-plan.md, "The line validator, in three pull requests").
"""

from __future__ import annotations

import importlib
import json
import re
from collections.abc import Callable

import pytest

from tests.record import checks, spec
from tests.record.conftest import Product
from tests.record.mutations import MUTATIONS, mutated

# 5a-2: answer objects; common fields and identifiers; vocabulary values and shapes; text limits.
CAUGHT = frozenset(
    {
        "a boolean for a yes/no answer",
        "an unknown answer with a value",
        "an unknown answer without a reason",
        "a null value on an answer that is not unknown",
        "an answer without a strength",
        "an empty basis",
        "a path as a basis",
        "a reason outside the vocabulary",
        "a word standing in for unknown",
        "a not-applicable reason",
        "complete coverage on an answer that is not composite",
        "a machine id of the wrong shape",
        "a missing common field",
        "an upper-case derived id",
        "a value outside its vocabulary",
        "a listening owner outside the vocabulary",
        "a reader state outside the vocabulary",
        "a registry id of the wrong shape",
        "a version of the wrong shape",
        "a team id of the wrong shape",
        "a port outside its range",
        "an ai_app that is not type 0",
        "a rule-set reference of the wrong form",
        "a project reference of the wrong form",
        "a name over the cap",
        "a string over the cap that is not a name",
        "a control character in a name",
        "a last-active time not to the second",
        # 5a-3: coverage of lists and composites; rule groups and starting modes; tool-server names.
        "a list answer without coverage",
        "activity.tool_uses without coverage",
        "partial coverage without missing",
        "widest_configured without coverage",
        "a whole that is not the weakest part",
        "a flag whose basis is not the registry",
        "widest_in_force stronger than its starting mode",
        "permissions.agent.starting_mode beside instances",
        "a dropped range that is not the table's",
        "widest_configured that is not the widest group",
        "a dropped range for a session started in bypass mode",
        "a dropped range for a session whose starting mode is unknown",
        "rule shapes although rule-shapes is omitted",
    }
)
CAUGHT_MUTATIONS = [m for m in MUTATIONS if m[0] in CAUGHT]
HOSTILE = "<script>hostile-marker-7Q</script>"
# A problem: where (a path, or "line"), then the rule, in lower case; never a value from the line.
PROBLEM = re.compile(r"(line|[a-z_*][a-z0-9_*-]*(\.[a-z0-9_*-]+|\[\])*): [a-z0-9 ',;./()\[\]_-]+")


def assert_problem_form(problems: list[str]) -> None:
    """Each problem is a string of the documented form."""
    assert [p for p in problems if not (isinstance(p, str) and PROBLEM.fullmatch(p))] == []


def test_validate_line_breach_list_names_only_known_mutations() -> None:
    """Every label above is a row of MUTATIONS, so a renamed row cannot drop out silently."""
    assert len(CAUGHT_MUTATIONS) == len(CAUGHT) == 41


@pytest.mark.happy
@pytest.mark.parametrize("number", sorted(spec.examples()))
def test_validate_line_accepts_each_document_example(product: Product, number: int) -> None:
    """The validator finds nothing wrong with any worked example."""
    assert product.validate_line(json.dumps(spec.example(number))) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(("label", "number", "change"), CAUGHT_MUTATIONS, ids=[m[0] for m in CAUGHT_MUTATIONS])
def test_validate_line_reports_each_breach(
    product: Product, label: str, number: int, change: Callable[[dict], None]
) -> None:
    """Each broken variant of an example is reported."""
    before = product.validate_line(json.dumps(spec.example(number)))
    problems = product.validate_line(json.dumps(mutated(number, change)))
    assert isinstance(problems, list)
    assert len(problems) > len(before), f"validate_line accepted {label}"
    assert_problem_form(problems)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "text",
    ["", "not json", "[]", '"a string"', "{", "[" * 100_000],
    ids=["empty", "words", "list", "string", "cut", "deep"],
)
def test_validate_line_reports_a_line_that_is_not_one_object(product: Product, text: str) -> None:
    """A line that is not one complete JSON object is reported, not raised."""
    problems = product.validate_line(text)
    assert problems != []
    assert_problem_form(problems)


@pytest.mark.unhappy
@pytest.mark.parametrize("where", ["ai_agent.name", "install.kind.value", "tier_reason"])
def test_validate_line_problems_never_quote_a_value(product: Product, where: str) -> None:
    """A problem names where it is and the rule broken; it never repeats text read from the line."""
    line = spec.example(2)
    *parents, key = where.split(".")
    node = line
    for parent in parents:
        node = node[parent]
    node[key] = HOSTILE + "\u0007" + "x" * 600
    problems = product.validate_line(json.dumps(line))
    assert problems
    assert not [p for p in problems if "hostile-marker" in p or "xxxx" in p]


def _put(line: dict, dotted: str, value: object) -> None:
    *parents, key = dotted.split(".")
    node = line
    for parent in parents:
        node = node[int(parent)] if isinstance(node, list) else node[parent]
    if isinstance(node, list):
        node[int(key)] = value
    else:
        node[key] = value


# Breaches of the same kinds that Track B's list does not hold: (label, example, path, value).
MORE_BREACHES = [
    ("a strength outside the vocabulary", 2, "enabled.strength", "certain"),
    ("a coverage outside the vocabulary", 2, "exposure.listening.coverage", "most"),
    ("an answer object without a value", 2, "install.kind", {"strength": "exact", "basis": ["registry"]}),
    ("a part without its own basis", 1, "credentials.used.value.0.basis", []),
    ("a format of another version", 2, "format", "vigil.record/2.0"),
    ("observed_at with no seconds", 2, "observed_at", "2026-12-01T10:22Z"),
    ("an omitted list that is not a list", 2, "disclosure.omitted", "profile-names"),
    ("an omitted list out of order", 2, "disclosure.omitted", ["server-names", "project-paths"]),
    ("a scan id that is not a version 4 UUID", 2, "scan.uid", "00000000-0000-0000-0000-000000000000"),
    ("a type id outside the vocabulary", 2, "ai_agent.type_id", 7),
    ("a type caption that does not match its id", 2, "ai_agent.type", "Native"),
    ("a list with more entries than the limit", 2, "flags", [{"value": "serves-models"}] * 1001),
    ("a line over the size limit", 2, "tier_reason", "x" * (1024 * 1024)),
    ("an omitted list holding a number", 2, "disclosure.omitted", [1]),
    ("a stand-in word in mixed case", 2, "install.certificate_name.value", "Unknown"),
    ("not-applicable in a plain field", 2, "install.certificate_name.value", "not-applicable"),
    (
        "an answer with a reason and no strength",
        1,
        "install.publisher_confirmed",
        {"value": None, "reason": "unreadable"},
    ),
    ("a missing list with a reason outside the vocabulary", 1, "permissions.agent.projects.missing", ["because"]),
    ("a reason outside the vocabulary on a known answer", 2, "enabled.reason", "because"),
    ("an undetermined part", 1, "credentials.used.value.0.strength", "unknown"),
    ("port 0", 2, "exposure.listening.value.0.port", 0),
    ("a boolean anywhere", 2, "tier_reason", False),
    ("a yes/no answer that is neither", 2, "run.running.value", "maybe"),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("label", "number", "where", "value"), MORE_BREACHES, ids=[b[0] for b in MORE_BREACHES])
def test_validate_line_reports_more_breaches_of_the_same_kinds(
    product: Product, label: str, number: int, where: str, value: object
) -> None:
    """Breaches of the 5a-2 kinds beyond Track B's list are reported too."""
    line = spec.example(number)
    before = product.validate_line(json.dumps(line))
    _put(line, where, value)
    problems = product.validate_line(json.dumps(line))
    assert len(problems) > len(before), f"validate_line accepted {label}"
    assert_problem_form(problems)


@pytest.mark.unhappy
@pytest.mark.parametrize("levels", [13, 400, 950, 5000])
def test_validate_line_reports_a_deeply_nested_line_without_raising(product: Product, levels: int) -> None:
    """A line nested past the limit is reported, never raised, up to and past the parser's own depth."""
    text = json.dumps(spec.example(2))[:-1] + ', "deep": ' + "[" * levels + "]" * levels + "}"
    assert [p for p in product.validate_line(text) if p.startswith("line:")]


def _line_problems(product: Product, text: str) -> list[str]:
    return [p for p in product.validate_line(text) if p.startswith("line:")]


@pytest.mark.happy
def test_validate_line_accepts_a_line_exactly_at_the_size_limit(product: Product) -> None:
    """The limit is the largest allowed size; one byte more is reported."""
    text = json.dumps(spec.example(2))
    exact = text + " " * (1024 * 1024 - len(text.encode("utf-8")))
    assert _line_problems(product, exact) == []
    assert _line_problems(product, exact + " ") != []


@pytest.mark.happy
def test_validate_line_accepts_nesting_exactly_at_the_depth_limit(product: Product) -> None:
    """Twelve levels are allowed, thirteen are not: the line itself is level one, run is two."""
    for lists, allowed in ((10, True), (11, False)):
        line = spec.example(2)
        line["run"]["deep"] = json.loads("[" * lists + "]" * lists)
        assert (_line_problems(product, json.dumps(line)) == []) is allowed


@pytest.mark.happy
def test_validate_line_accepts_a_list_exactly_at_the_entries_limit(product: Product) -> None:
    """A thousand entries are allowed; a thousand and one are not."""
    flag = {"value": "serves-models", "strength": "exact", "basis": ["registry"]}
    for count, allowed in ((1000, True), (1001, False)):
        line = spec.example(2)
        line["flags"] = [flag] * count
        assert (not [p for p in product.validate_line(json.dumps(line)) if "entries" in p]) is allowed


@pytest.mark.happy
@pytest.mark.parametrize("port", [1, 65535])
def test_validate_line_accepts_the_ends_of_the_port_range(product: Product, port: int) -> None:
    """The first and last port are in the range."""
    line = spec.example(2)
    line["exposure"]["listening"]["value"][0]["port"] = port
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.happy
@pytest.mark.parametrize("project", ["~/work/app", "/srv/app", "[omitted]", "p2"])
def test_validate_line_accepts_a_project_path_by_default(product: Product, project: str) -> None:
    """A project field holds the project's path or [omitted] (owner, 2026-12-04); p<N> only until readers move."""
    line = spec.example(1)
    line["run"]["instances"]["value"][0]["project"] = project
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(("caption", "valid"), [("SomeFramework", True), ("", False)])
def test_validate_line_free_framework_caption_is_required_for_type_99(
    product: Product, caption: str, valid: bool
) -> None:
    """Type 99 is a known framework OCSF does not list; its name is the caption, and it is required."""
    line = spec.example(1)
    line["ai_agent"].update({"type_id": 99, "type": caption})
    assert (product.validate_line(json.dumps(line)) == []) is valid


@pytest.mark.unhappy
def test_validate_line_never_shows_a_hostile_map_key(product: Product) -> None:
    """A map key that is not a plain lower-case word is shown as * in a problem."""
    line = spec.example(7)
    readers = line["scan_coverage"]["readers"]
    readers[HOSTILE] = {"state": "maybe"}
    problems = product.validate_line(json.dumps(line))
    assert "scan_coverage.readers.*.state: not a value of the scan_coverage.readers state vocabulary" in problems
    assert_problem_form(problems)


@pytest.mark.happy
@pytest.mark.parametrize(("where", "cap"), [("ai_agent.name", 120), ("tier_reason", 512)])
def test_validate_line_accepts_a_string_exactly_at_its_cap(product: Product, where: str, cap: int) -> None:
    """A name may be 120 characters and tier_reason 512; one more is reported."""
    for length, allowed in ((cap, True), (cap + 1, False)):
        line = spec.example(2)
        _put(line, where, "a" * length)
        assert (product.validate_line(json.dumps(line)) == []) is allowed


@pytest.mark.unhappy
def test_validate_line_omitted_names_must_all_be_strings(product: Product) -> None:
    """disclosure.omitted is a list of names; a number in it is named as that breach."""
    line = spec.example(2)
    line["disclosure"]["omitted"] = [1]
    assert "disclosure.omitted: a sorted list of names from the vocabulary" in product.validate_line(json.dumps(line))


def _answer_paths(line: dict) -> list[str]:
    return sorted(
        path
        for path, node in checks.walk(line)
        if "[]" not in path and isinstance(node, dict) and "strength" in node and "value" in node
    )


@pytest.mark.happy
def test_validate_line_accepts_an_unknown_team_id(product: Product) -> None:
    """A Team ID that could not be read is null with a reason; the shape applies to a known value only."""
    line = spec.example(1)
    line["install"]["team_id"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(("number", "where"), [(1, "ai_agent.uid"), (1, "ai_agent.version"), (7, "scan.tool_version")])
def test_validate_line_still_checks_the_shape_of_a_plain_identifier(product: Product, number: int, where: str) -> None:
    """A plain identifier is not an answer, so null is not a value it may take."""
    line = spec.example(number)
    _put(line, where, None)
    problems = product.validate_line(json.dumps(line))
    assert [p for p in problems if p.startswith(where)]
    assert_problem_form(problems)


@pytest.mark.unhappy
@pytest.mark.parametrize("where", _answer_paths(spec.example(1)))
def test_validate_line_reports_an_answer_without_a_strength(product: Product, where: str) -> None:
    """An answer is bad when it lacks strength, whatever else it carries."""
    line = spec.example(1)
    del checks.dig(line, where)["strength"]
    problems = product.validate_line(json.dumps(line))
    assert problems
    assert_problem_form(problems)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "answer",
    [
        {"value": None, "strength": "exact", "basis": ["code-signature"]},
        {"value": "example456", "strength": "unknown", "reason": "unreadable"},
    ],
    ids=["null-on-a-known-answer", "a-value-on-an-unknown-answer"],
)
def test_validate_line_checks_the_team_id_shape_unless_the_answer_is_unknown_and_null(
    product: Product, answer: dict
) -> None:
    """The shape is skipped only for the null of an unknown answer; any other Team ID value is checked."""
    line = spec.example(1)
    line["install"]["team_id"] = answer
    assert "install.team_id.value: not of the documented shape" in product.validate_line(json.dumps(line))


def _leaf_paths(node: object, prefix: tuple = ()) -> list[tuple]:
    found = [prefix] if prefix else []
    if isinstance(node, dict):
        for key, child in node.items():
            found += _leaf_paths(child, (*prefix, key))
    elif isinstance(node, list):
        for index, child in enumerate(node):
            found += _leaf_paths(child, (*prefix, index))
    return found


@pytest.mark.unhappy
@pytest.mark.parametrize("number", sorted(spec.examples()))
def test_validate_line_never_raises_on_a_container_where_any_field_should_be(product: Product, number: int) -> None:
    """Any field replaced by a container, number, boolean, string or null is reported or accepted, never raised."""
    base = spec.example(number)
    for where in _leaf_paths(base):
        for bad in ([], {}, [["x"]], {"k": [1]}, [{"a": 1}], 0, 7, -1, True, False, "x", "", None):
            line = json.loads(json.dumps(base))
            node = line
            for key in where[:-1]:
                node = node[key]
            node[where[-1]] = bad
            assert isinstance(product.validate_line(json.dumps(line)), list), where


@pytest.mark.unhappy
def test_validate_line_refuses_an_oversized_line_before_parsing_it(product: Product, monkeypatch) -> None:
    """A line one byte over the limit is refused on its size alone; the JSON parser is never called on it."""
    validate = importlib.import_module("vigil.record.validate")
    text = json.dumps(spec.example(2))
    over = text + " " * (1024 * 1024 - len(text.encode("utf-8")) + 1)

    def parse_refused(_text: str) -> object:
        raise AssertionError("an oversized line was parsed")

    monkeypatch.setattr(validate.json, "loads", parse_refused)
    assert product.validate_line(over) == ["line: longer than the line-size limit"]


@pytest.mark.happy
def test_validate_line_parses_a_line_exactly_at_the_size_limit(product: Product) -> None:
    """A line of exactly the limit is parsed and checked like any other: a valid one has no problem at all."""
    text = json.dumps(spec.example(2))
    assert product.validate_line(text + " " * (1024 * 1024 - len(text.encode("utf-8")))) == []


@pytest.mark.unhappy
def test_validate_line_reports_text_that_is_not_utf8_without_raising(product: Product) -> None:
    """A line holding a lone surrogate cannot be UTF-8; it is reported on that alone, not raised."""
    text = json.dumps(spec.example(2))[:-1] + ', "note": "\ud800"}'
    assert product.validate_line(text) == ["line: not utf-8 text"]


class _NoEncode(str):
    """Text that fails if anything encodes it."""

    def encode(self, *args: object, **kwargs: object) -> bytes:
        raise AssertionError("an oversized line was encoded")


@pytest.mark.unhappy
def test_validate_line_refuses_a_line_longer_in_characters_without_encoding_it(product: Product) -> None:
    """More characters than the byte limit is already too long: the line is refused before it is encoded."""
    assert product.validate_line(_NoEncode("x" * (1024 * 1024 + 1))) == ["line: longer than the line-size limit"]
    with pytest.raises(AssertionError, match="was encoded"):
        product.validate_line(_NoEncode("x" * (1024 * 1024)))


@pytest.mark.unhappy
def test_validate_line_counts_the_limit_in_bytes_not_characters(product: Product) -> None:
    """Within the limit in characters but over it in UTF-8 bytes is too long, and refused before parsing."""
    text = json.dumps(spec.example(2))[:-1] + ', "pad": "' + "é" * 600_000 + '"}'
    assert len(text) <= 1024 * 1024 < len(text.encode("utf-8"))
    assert product.validate_line(text) == ["line: longer than the line-size limit"]


@pytest.mark.unhappy
@pytest.mark.parametrize("omitted", [5, 1.5, True, "profile-names", {"profile-names": 1}, [["x"]]])
def test_validate_line_reports_an_omitted_list_that_is_not_a_list(product: Product, omitted: object) -> None:
    """disclosure.omitted of any other JSON type is reported and never raises."""
    line = spec.example(1)
    line["disclosure"]["omitted"] = omitted
    assert "disclosure.omitted: a sorted list of names from the vocabulary" in product.validate_line(json.dumps(line))


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("number", "where"),
    [
        (1, "record_type"),
        (1, "install.kind.value"),
        (1, "run.running.value"),
        (1, "ai_agent.uid"),
        (1, "ai_agent.version"),
        (2, "exposure.listening.value.0.port"),
        (1, "context.user_uid"),
        (7, "scan_coverage.readers.processes.state"),
    ],
)
@pytest.mark.parametrize("container", [[], {}, ["agent"], {"value": "agent"}])
def test_validate_line_reports_a_container_where_a_single_value_belongs(
    product: Product, number: int, where: str, container: object
) -> None:
    """A list or a map in a field that holds one vocabulary value, shape or number is reported."""
    line = spec.example(number)
    _put(line, where, container)
    problems = product.validate_line(json.dumps(line))
    shown = where.replace("value.0", "value[]").replace("readers.processes", "readers.*")
    assert [p for p in problems if p.startswith(shown + ":")], problems
    assert_problem_form(problems)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("where", "shown"),
    [
        ("run", "run.*"),
        ("connections.tool_servers.value.0", "connections.tool_servers.value[].*"),
        ("permissions.agent.rule_sets.value.1.groups", "permissions.agent.rule_sets.value[].groups.*"),
        ("activity.tool_uses.value", "activity.tool_uses.value.*"),
    ],
)
def test_validate_line_never_repeats_a_map_key_the_format_does_not_define(
    product: Product, where: str, shown: str
) -> None:
    """A plain lower-case key that is not a field or vocabulary word is shown as *, never repeated."""
    line = spec.example(1)
    target = line
    for part in where.split("."):
        target = target[int(part)] if isinstance(target, list) else target[part]
    target["acme_internal_project"] = True
    problems = product.validate_line(json.dumps(line))
    assert problems and not [p for p in problems if "acme_internal_project" in p]
    assert [p for p in problems if p.startswith(shown)], problems


@pytest.mark.unhappy
@pytest.mark.parametrize("constant", [float("nan"), float("inf"), float("-inf")], ids=["nan", "inf", "minus-inf"])
def test_validate_line_refuses_nan_and_infinity(product: Product, constant: float) -> None:
    """NaN, Infinity and -Infinity are not JSON; a line holding one is refused when it is parsed."""
    line = spec.example(1)
    line["install"]["copies"]["value"] = constant
    assert product.validate_line(json.dumps(line)) == ["line: holds nan or infinity, which json does not allow"]


@pytest.mark.unhappy
def test_validate_line_refuses_a_number_too_large_to_be_finite(product: Product) -> None:
    """1e999 is valid JSON text, but it parses to infinity, so it is refused like Infinity itself."""
    text = json.dumps(spec.example(1)).replace('"copies": {"value": 1', '"copies": {"value": 1e999', 1)
    assert "1e999" in text
    assert product.validate_line(text) == ["line: holds nan or infinity, which json does not allow"]


# --- item_refused: the registry ids whose item lines the writer built but refused (scan record, line 1).
@pytest.mark.happy
@pytest.mark.parametrize("refused", [[], ["claude-code"], ["claude-code", "codex-cli", "example-agent"]])
def test_validate_line_accepts_item_refused_as_a_sorted_list_of_registry_ids(product: Product, refused: list) -> None:
    """item_refused is a plain sorted list of registry ids, [] when no item line was refused."""
    line = spec.example(7)
    line["item_refused"] = refused
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("refused", "expected"),
    [
        (["codex-cli", "claude-code"], "item_refused: a sorted list of registry ids without repeats"),
        (["claude-code", "claude-code"], "item_refused: a sorted list of registry ids without repeats"),
        (["Claude Code"], "item_refused[]: not of the documented shape"),
        ([7], "item_refused[]: not of the documented shape"),
        ("claude-code", "item_refused: a sorted list of registry ids without repeats"),
        ({"value": []}, "item_refused: a sorted list of registry ids without repeats"),
        (None, "item_refused: a sorted list of registry ids without repeats"),
    ],
    ids=["unsorted", "repeated", "not-an-id", "a-number", "a-string", "an-answer-object", "null"],
)
def test_validate_line_reports_item_refused_that_is_not_a_sorted_list_of_ids(
    product: Product, refused: object, expected: str
) -> None:
    """Out of order, repeated, not an id, or not a plain list: each is reported."""
    line = spec.example(7)
    line["item_refused"] = refused
    assert expected in product.validate_line(json.dumps(line))


@pytest.mark.unhappy
def test_validate_line_reports_a_scan_record_without_item_refused(product: Product) -> None:
    """The scan record always carries item_refused, as [] when none was refused."""
    line = spec.example(7)
    line.pop("item_refused", None)
    assert "item_refused: missing from the scan record" in product.validate_line(json.dumps(line))


@pytest.mark.unhappy
def test_validate_line_reports_item_refused_on_an_item_record(product: Product) -> None:
    """item_refused belongs to the scan record only."""
    line = spec.example(1)
    line["item_refused"] = []
    assert "item_refused: only on the scan record" in product.validate_line(json.dumps(line))


# --- credentials.in_reach: protection and loaded_in_agent may each be unknown with a reason code (owner, 2026-12-03).
_SSH = 1  # the ssh-private-key entry of Example 1's credentials.in_reach


@pytest.mark.happy
@pytest.mark.parametrize("field", ["protection", "loaded_in_agent"])
@pytest.mark.parametrize("reason", ["unreadable", "not-looked-at", "not-looked-at-needs-consent"])
def test_validate_line_accepts_an_in_reach_field_that_is_unknown_with_a_reason(
    product: Product, field: str, reason: str
) -> None:
    """The fact could not be read: the field is an unknown answer, and the entry is still written."""
    line = spec.example(1)
    line["credentials"]["in_reach"]["value"][_SSH][field] = {"value": None, "strength": "unknown", "reason": reason}
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
@pytest.mark.parametrize("field", ["protection", "loaded_in_agent"])
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"value": "yes", "strength": "exact", "basis": ["process-table"]}, "a plain value, or an unknown answer"),
        (["yes"], "a plain value, or an unknown answer"),
        ({"value": None, "strength": "unknown"}, "an unknown answer needs a reason from the vocabulary"),
        (
            {"value": None, "strength": "unknown", "reason": "because"},
            "an unknown answer needs a reason from the vocabulary",
        ),
    ],
    ids=["known-answer", "a-list", "no-reason", "reason-outside-the-vocabulary"],
)
def test_validate_line_reports_an_in_reach_field_that_is_neither_plain_nor_unknown(
    product: Product, field: str, value: object, expected: str
) -> None:
    """Only the unknown form is allowed in place of the plain value; it carries a reason code."""
    line = spec.example(1)
    line["credentials"]["in_reach"]["value"][_SSH][field] = value
    assert [p for p in product.validate_line(json.dumps(line)) if p.endswith(expected)], expected


@pytest.mark.unhappy
@pytest.mark.parametrize("field", ["kind", "count"])
def test_validate_line_keeps_the_other_in_reach_fields_plain(product: Product, field: str) -> None:
    """kind and count are never unknown answers: an entry whose kind or count is unknown is not written."""
    line = spec.example(1)
    line["credentials"]["in_reach"]["value"][_SSH][field] = {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
    }
    assert product.validate_line(json.dumps(line)) != []


# --- Codex's P2 on 7b9e84a.
@pytest.mark.unhappy
@pytest.mark.parametrize("count", ["1", -1, 1.5, True, None])
def test_validate_line_reports_an_in_reach_count_that_is_not_a_whole_number(product: Product, count: object) -> None:
    """An in-reach count is a whole number of zero or more; a string, a negative or a fraction is reported."""
    line = spec.example(1)
    line["credentials"]["in_reach"]["value"][_SSH]["count"] = count
    assert "credentials.in_reach.value[].count: a whole number, 0 or more" in product.validate_line(json.dumps(line))


@pytest.mark.happy
@pytest.mark.parametrize("count", [0, 1, 40])
def test_validate_line_accepts_an_in_reach_count_of_zero_or_more(product: Product, count: int) -> None:
    """Zero is a count: a kind looked for and none found."""
    line = spec.example(1)
    line["credentials"]["in_reach"]["value"][_SSH]["count"] = count
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
@pytest.mark.parametrize("loaded", ["yes", {"value": None, "strength": "unknown", "reason": "unreadable"}])
def test_validate_line_reports_loaded_in_agent_on_an_entry_that_is_not_an_ssh_key(
    product: Product, loaded: object
) -> None:
    """loaded_in_agent is present only on an ssh-private-key entry, in its plain or its unknown form."""
    line = spec.example(1)
    line["credentials"]["in_reach"]["value"][0]["loaded_in_agent"] = loaded
    assert "credentials.in_reach.value[].loaded_in_agent: only on an ssh-private-key entry" in (
        product.validate_line(json.dumps(line))
    )


_I = "run.instances.value.0"


def _list_with_parts(whole: str, *parts: str | None) -> dict:
    """Return example 1 with credentials.used given this strength and one entry per listed part strength."""
    line = spec.example(1)
    used = line["credentials"]["used"]
    template = {key: value for key, value in used["value"][0].items() if key not in ("strength", "basis")}
    used["strength"] = whole
    used["value"] = [
        dict(template) if part is None else {**template, "strength": part, "basis": ["transcript"]} for part in parts
    ]
    return line


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("whole", "parts", "valid"),
    [
        ("likely", ("exact", "likely"), True),
        ("exact", (None, None), True),
        ("likely", ("exact", None), False),
        ("exact", ("exact", "likely"), False),
        ("likely", ("exact", "exact"), False),
    ],
)
def test_validate_line_list_with_one_likely_part_is_likely(
    product: Product, whole: str, parts: tuple[str | None, ...], valid: bool
) -> None:
    """A list is valid only at the weakest strength among its parts, and every entry is a part or none is."""
    baseline = product.validate_line(json.dumps(_list_with_parts("exact", None, None)))
    problems = product.validate_line(json.dumps(_list_with_parts(whole, *parts)))
    assert (len(problems) == len(baseline)) is valid
    assert_problem_form(problems)


def _with_rule_shapes() -> dict:
    """Return example 1 with a valid rule_shapes list on its project rule set (on by default)."""
    line = spec.example(1)
    line["permissions"]["agent"]["rule_sets"]["value"][1]["rule_shapes"] = [
        {"list": "allow", "tool": "shell", "program": "git", "wide": "yes", "count": 39},
        {"list": "allow", "tool": "tool-server", "program": "acme-tickets", "wide": "yes", "count": 1},
        {"list": "deny", "tool": "file", "wide": "no", "count": 5},
    ]
    return line


@pytest.mark.happy
def test_validate_line_accepts_rule_shapes_by_default(product: Product) -> None:
    """A list of shapes that adds up to the rule set's counts is valid with nothing omitted."""
    assert product.validate_line(json.dumps(_with_rule_shapes())) == []


def _omitting(name: str) -> dict:
    line = spec.example(1)
    line["disclosure"]["omitted"] = [name]
    return line


_SHAPES = "permissions.agent.rule_sets.value.1.rule_shapes"
_DROP = object()
_INHERITING = {
    k: v for k, v in spec.example(1)["credentials"]["used"]["value"][0].items() if k not in ("strength", "basis")
}
# Breaches of the 5a-3 kinds beyond Track B's list: (label, line builder, path, value).
RULE_BREACHES = [
    ("missing written without partial coverage", spec.example(1), "exposure.listening.missing", ["unreadable"]),
    (
        "an entry that inherits beside parts",
        _list_with_parts("likely", "exact", "likely"),
        "credentials.used.value.1",
        _INHERITING,
    ),
    ("bypass-mode without a bypass start", spec.example(1), f"{_I}.widest_in_force.value", "bypass-mode"),
    ("a starting mode with no dropped range", spec.example(1), f"{_I}.dropped_in_starting_mode", _DROP),
    ("an exact widest_in_force with an uncertain range", spec.example(1), f"{_I}.widest_in_force.strength", "exact"),
    (
        "widest_in_force that is not the widest left",
        spec.example(1),
        f"{_I}.widest_in_force.value",
        "narrow-rules-only",
    ),
    (
        "widest_configured stronger than its rule sets",
        spec.example(1),
        "permissions.agent.rule_sets.strength",
        "likely",
    ),
    ("group counts that do not add up", spec.example(1), "permissions.agent.rule_sets.value.1.allow", 41),
    (
        "an instance naming a rule set not carried",
        spec.example(1),
        f"{_I}.rule_sets",
        ["user", "project:~/work/payments-api", "local:~/work/payments-api", "local:~/work/other"],
    ),
    ("rule shapes that are not a list of maps", _with_rule_shapes(), _SHAPES, ["allow"]),
    ("a shape with a key it may not carry", _with_rule_shapes(), f"{_SHAPES}.2.text", "x"),
    ("a shape whose list is not allow, ask or deny", _with_rule_shapes(), f"{_SHAPES}.2.list", "maybe"),
    ("a shape whose wide is not yes or no", _with_rule_shapes(), f"{_SHAPES}.2.wide", "some"),
    ("a shape with a count of zero", _with_rule_shapes(), f"{_SHAPES}.2.count", 0),
    ("a tool-server shape naming no carried server", _with_rule_shapes(), f"{_SHAPES}.1.program", "user-defined-9"),
    ("a program that breaks the character rule", _with_rule_shapes(), f"{_SHAPES}.0.program", "git status"),
    ("shapes that do not add up to the counts", _with_rule_shapes(), f"{_SHAPES}.0.count", 38),
    (
        "a server program although server-programs is omitted",
        _omitting("server-programs"),
        "connections.tool_servers.value.0.program",
        "node",
    ),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("label", "line", "where", "value"), RULE_BREACHES, ids=[b[0] for b in RULE_BREACHES])
def test_validate_line_reports_breaches_of_the_rule_and_coverage_kinds(
    product: Product, label: str, line: dict, where: str, value: object
) -> None:
    """Each rule of the 5a-3 kinds that Track B's list does not break is caught on its own."""
    line = json.loads(json.dumps(line))
    before = product.validate_line(json.dumps(line))
    if value is _DROP:
        *parents, key = where.split(".")
        node = line
        for parent in parents:
            node = node[int(parent)] if isinstance(node, list) else node[parent]
        del node[key]
    else:
        _put(line, where, value)
    problems = product.validate_line(json.dumps(line))
    assert len(problems) > len(before), f"validate_line accepted {label}"
    assert_problem_form(problems)


@pytest.mark.happy
def test_validate_line_accepts_an_unknown_widest_in_force(product: Product) -> None:
    """When the rules in force could not be worked out, widest_in_force is unknown and nothing is compared to it."""
    line = spec.example(1)
    line["run"]["instances"]["value"][0]["widest_in_force"] = {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
    }
    assert product.validate_line(json.dumps(line)) == []


def _one_instance(mode: dict, force: dict, dropped: dict | None, rule_sets: list[str]) -> dict:
    """Return example 1 whose one instance has this starting mode, widest_in_force, range and rule sets."""
    line = spec.example(1)
    instance = line["run"]["instances"]["value"][0]
    instance.update({"starting_mode": mode, "widest_in_force": force, "rule_sets": rule_sets})
    instance.pop("dropped_in_starting_mode")
    if dropped is not None:
        instance["dropped_in_starting_mode"] = {"value": dropped, "strength": "likely", "basis": ["settings-file"]}
    return line


def _mode(value: str, strength: str = "exact") -> dict:
    return {"value": value, "strength": strength, "basis": ["settings-file"], "determined_by": "settings-file"}


def _force(value: str, strength: str = "exact") -> dict:
    return {"value": value, "strength": strength, "basis": ["settings-file"]}


def _user_set(allow: int, groups: dict[str, int]) -> dict:
    """Return the user rule set of example 1 with this allow count and these groups."""
    return {"scope": "user", "allow": allow, "ask": 0, "deny": 0, "groups": groups, "default_mode": "not-set"}


def _with_user_set(line: dict, allow: int, groups: dict[str, int]) -> dict:
    line["permissions"]["agent"]["rule_sets"]["value"][0] = _user_set(allow, groups)
    return line


VALID_ROLL_UPS = [
    (
        "an instance counting only the rule sets it names",
        _one_instance(
            _mode("auto", "likely"),
            _force("auto-mode", "likely"),
            {"low": 4, "high": 7},
            ["project:~/work/payments-api"],
        ),
    ),
    (
        "a widest group counted exactly once",
        _with_user_set(
            _one_instance(_mode("auto"), _force("auto-mode"), {"low": 0, "high": 0}, ["user"]),
            1,
            {"bare-tool-name": 1},
        ),
    ),
    (
        "narrow rules only",
        _with_user_set(
            _one_instance(_mode("auto"), _force("auto-mode"), {"low": 0, "high": 0}, ["user"]), 1, {"narrow": 1}
        ),
    ),
    ("no allow rules", _one_instance(_mode("auto"), _force("auto-mode"), {"low": 0, "high": 0}, ["user"])),
    (
        "a mode that sets nothing aside",
        _one_instance(
            _mode("plan"),
            _force("interpreter-or-shell"),
            {"low": 0, "high": 0},
            ["user", "project:~/work/payments-api", "local:~/work/payments-api"],
        ),
    ),
    ("a session started in bypass mode", _one_instance(_mode("bypass"), _force("bypass-mode"), None, ["user"])),
]


@pytest.mark.happy
@pytest.mark.parametrize(("label", "line"), VALID_ROLL_UPS, ids=[v[0] for v in VALID_ROLL_UPS])
def test_validate_line_accepts_instance_roll_ups_that_follow_the_tables(
    product: Product, label: str, line: dict
) -> None:
    """Each starting mode, range and widest_in_force worked out from the rule sets an instance names is valid."""
    assert product.validate_line(json.dumps(line)) == [], label


@pytest.mark.unhappy
def test_validate_line_reports_widest_in_force_stronger_than_its_starting_mode_on_its_own(product: Product) -> None:
    """With nothing else wrong, an exact widest_in_force under a likely starting mode is that one breach."""
    line = _one_instance(
        _mode("plan", "likely"),
        _force("interpreter-or-shell"),
        {"low": 0, "high": 0},
        ["user", "project:~/work/payments-api", "local:~/work/payments-api"],
    )
    assert product.validate_line(json.dumps(line)) == [
        "run.instances.value[].widest_in_force: stronger than the instance's starting_mode"
    ]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("mode", "force"),
    [("bypass", "interpreter-or-shell"), ("plan", "bypass-mode")],
    ids=["bypass-start", "bypass-force"],
)
def test_validate_line_reports_bypass_mode_without_its_pair(product: Product, mode: str, force: str) -> None:
    """bypass-mode is written exactly when the starting mode is bypass."""
    line = _one_instance(_mode(mode), _force(force), None if mode == "bypass" else {"low": 0, "high": 0}, ["user"])
    assert "run.instances.value[].widest_in_force: bypass-mode is written exactly when the starting mode is bypass" in (
        product.validate_line(json.dumps(line))
    )


@pytest.mark.happy
def test_validate_line_accepts_an_unknown_widest_configured_without_coverage(product: Product) -> None:
    """An unknown widest_configured has nothing to compare and needs no coverage."""
    line = spec.example(1)
    line["permissions"]["agent"]["widest_configured"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.happy
def test_validate_line_accepts_other_as_a_program_and_a_server_program_by_default(product: Product) -> None:
    """[other] stands in for a program that breaks the character rule; server-programs lets a program be written."""
    line = _with_rule_shapes()
    shapes = line["permissions"]["agent"]["rule_sets"]["value"][1]["rule_shapes"]
    shapes[0]["count"] = 38
    shapes.append({"list": "allow", "tool": "shell", "program": "[other]", "wide": "no", "count": 1})
    line["connections"]["tool_servers"]["value"][0]["program"] = "node"
    assert product.validate_line(json.dumps(line)) == []


ONE_RULE = [
    (
        "a shape count that is not a number",
        _with_rule_shapes(),
        f"{_SHAPES}.2.count",
        "5",
        f"{_SHAPES.replace('.1.', '.value[].').replace('value.value', 'value')}[].count: a whole number above zero",
    ),
    (
        "an undetermined part",
        _list_with_parts("likely", "likely", "likely"),
        "credentials.used.value.0.strength",
        "unknown",
        "credentials.used.value[]: a part is determined and carries its own basis",
    ),
    (
        "an omitted list given as text",
        _with_rule_shapes(),
        "disclosure.omitted",
        "rule-shapes",
        "disclosure.omitted: a sorted list of names from the vocabulary",
    ),
    (
        "a rule-set group count that is not a number",
        spec.example(1),
        "permissions.agent.rule_sets.value.1.groups.narrow",
        "1",
        "permissions.agent.rule_sets.value[].groups: each count is a whole number, 0 or more",
    ),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("label", "line", "where", "value", "expected"), ONE_RULE, ids=[r[0] for r in ONE_RULE])
def test_validate_line_names_the_one_rule_broken(
    product: Product, label: str, line: dict, where: str, value: object, expected: str
) -> None:
    """A breach the other rules do not also catch is named by its own rule."""
    line = json.loads(json.dumps(line))
    _put(line, where, value)
    assert expected in product.validate_line(json.dumps(line)), label


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "where", ["run.instances.value.0.widest_in_force.strength", "credentials.used.value.0.strength"]
)
def test_validate_line_does_not_raise_on_a_strength_outside_the_vocabulary(product: Product, where: str) -> None:
    """A strength the vocabulary does not hold is reported and ranked last, never raised."""
    line = _list_with_parts("likely", "exact", "likely")
    _put(line, where, "zq-strongest")
    assert "zq-strongest" not in " ".join(product.validate_line(json.dumps(line)))
    assert product.validate_line(json.dumps(line))


@pytest.mark.unhappy
def test_validate_line_checks_every_rule_set_after_a_malformed_shapes_list(product: Product) -> None:
    """A rule_shapes value that is not a list of maps does not stop the rule sets after it being checked."""
    line = _with_rule_shapes()
    sets = line["permissions"]["agent"]["rule_sets"]["value"]
    sets[1]["rule_shapes"] = "not a list"
    sets[2]["rule_shapes"] = []
    problems = product.validate_line(json.dumps(line))
    assert "permissions.agent.rule_sets.value[].rule_shapes: a list of maps" in problems
    assert (
        "permissions.agent.rule_sets.value[].rule_shapes: the allow shapes do not add up to the allow count" in problems
    )


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        (
            {"allow": -5, "groups": {"narrow": -5}},
            "permissions.agent.rule_sets.value[]: allow is a whole number, 0 or more",
        ),
        ({"deny": -1}, "permissions.agent.rule_sets.value[]: deny is a whole number, 0 or more"),
        ({"ask": 1.5}, "permissions.agent.rule_sets.value[]: ask is a whole number, 0 or more"),
        (
            {"allow": 2, "groups": {"narrow": 3, "ungrouped": -1}},
            "permissions.agent.rule_sets.value[].groups: each count is a whole number, 0 or more",
        ),
    ],
    ids=["negative-allow", "negative-deny", "fractional-ask", "negative-group"],
)
def test_validate_line_reports_a_rule_count_below_zero_or_not_whole(
    product: Product, changes: dict, expected: str
) -> None:
    """Rule-set counts are whole numbers of zero or more, even when they add up."""
    line = spec.example(1)
    line["permissions"]["agent"]["rule_sets"]["value"][0].update(changes)
    assert expected in product.validate_line(json.dumps(line))


@pytest.mark.unhappy
@pytest.mark.parametrize("program", ["bin/node", "/usr/local/bin/node", "node --inspect", "", "n" * 41, 7])
def test_validate_line_reports_a_server_program_that_is_not_a_base_name(product: Product, program: object) -> None:
    """A server program is a base name under the character rule, or [other]."""
    line = spec.example(1)
    line["connections"]["tool_servers"]["value"][0]["program"] = program
    assert "connections.tool_servers.value[].program: a base name under the character rule, or [other]" in (
        product.validate_line(json.dumps(line))
    )


@pytest.mark.happy
@pytest.mark.parametrize("program", ["node", "python3", "[other]", "n" * 40])
def test_validate_line_accepts_a_server_program_that_is_a_base_name(product: Product, program: str) -> None:
    """node, python3, a 40-character name and [other] are what server-programs may write."""
    line = spec.example(1)
    line["connections"]["tool_servers"]["value"][0]["program"] = program
    assert product.validate_line(json.dumps(line)) == []


def _auto_instance_over(user: tuple[int, dict[str, int]], project: tuple[int, dict[str, int]] | None, force: str):
    """Return example 1 whose instance, started in auto mode, names the user set and maybe the project set. Its
    widest_in_force is auto-mode (owner, 2026-12-05) whatever group force names; the dropped range is still checked."""
    references = ["user"] if project is None else ["user", "project:~/work/payments-api"]
    line = _with_user_set(
        _one_instance(
            _mode("auto"),
            _force("auto-mode"),
            {"low": user[1].get("interpreter-or-shell", 0), "high": user[1].get("interpreter-or-shell", 0)},
            references,
        ),
        *user,
    )
    if project is not None:
        allow, groups = project
        line["permissions"]["agent"]["rule_sets"]["value"][1].update({"allow": allow, "groups": groups})
    return line


@pytest.mark.happy
@pytest.mark.parametrize(
    ("user", "project", "force"),
    [
        ((2, {"interpreter-or-shell": 2}), None, "no-allow-rules"),
        ((2, {"interpreter-or-shell": 2}), (1, {"narrow": 1}), "narrow-rules-only"),
    ],
    ids=["every-allow-set-aside", "one-narrow-allow-left"],
)
def test_validate_line_falls_back_on_the_allow_rules_left_after_the_certain_drop(
    product: Product, user: tuple, project: tuple | None, force: str
) -> None:
    """When the starting mode sets every counted group aside, the fallback counts only the allow rules that are left."""
    assert product.validate_line(json.dumps(_auto_instance_over(user, project, force))) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (
            {"coverage": "complete"},
            "permissions.agent.widest_configured: coverage and missing are those of the rule sets",
        ),
        (
            {"missing": ["unreadable"]},
            "permissions.agent.widest_configured: coverage and missing are those of the rule sets",
        ),
    ],
    ids=["complete-over-partial-rule-sets", "other-missing-reasons"],
)
def test_validate_line_widest_configured_carries_the_coverage_of_its_rule_sets(
    product: Product, change: dict, expected: str
) -> None:
    """widest_configured is partial, with the same missing reasons, exactly when the rule sets it came from are."""
    line = spec.example(1)
    configured = line["permissions"]["agent"]["widest_configured"]
    configured.update(change)
    if configured.get("coverage") == "complete":
        configured.pop("missing", None)
    assert expected in product.validate_line(json.dumps(line))


# --- AGENTS.md, "Before you mark a branch ready", check 3: nothing read from the machine is repeated.
MARKER = "zq-machine-marker"


@pytest.mark.unhappy
@pytest.mark.parametrize("number", sorted(spec.examples()))
def test_validate_line_never_repeats_a_string_or_key_from_the_line(product: Product, number: int) -> None:
    """Every string in a worked example, and every map key, replaced by a marker: no problem repeats it."""
    base = spec.example(number)
    for where in _leaf_paths(base):
        line = json.loads(json.dumps(base))
        node = line
        for key in where[:-1]:
            node = node[key]
        if isinstance(node[where[-1]], str):
            node[where[-1]] = MARKER
            assert not [p for p in product.validate_line(json.dumps(line)) if MARKER in p], where
        if isinstance(node, dict):
            node[MARKER] = node.pop(where[-1])
            assert not [p for p in product.validate_line(json.dumps(line)) if MARKER in p], where


# --- Check 4: the document's text around the 5a-3 fields, case by case.
@pytest.mark.unhappy
def test_validate_line_reports_a_dropped_range_that_is_not_likely(product: Product) -> None:
    """dropped_in_starting_mode is always likely: it applies a documented rule to rules read from a file."""
    line = spec.example(1)
    line["run"]["instances"]["value"][0]["dropped_in_starting_mode"]["strength"] = "exact"
    assert "run.instances.value[].dropped_in_starting_mode: always likely" in product.validate_line(json.dumps(line))


@pytest.mark.unhappy
@pytest.mark.parametrize("tool", ["file", "web", "subagent", "other"])
def test_validate_line_reports_a_program_on_a_rule_that_is_neither_shell_nor_tool_server(
    product: Product, tool: str
) -> None:
    """For a rule that is not a shell rule and names no tool server, program is absent."""
    line = _with_rule_shapes()
    shape = line["permissions"]["agent"]["rule_sets"]["value"][1]["rule_shapes"][2]
    shape.update({"tool": tool, "program": "x"})
    assert "permissions.agent.rule_sets.value[].rule_shapes[].program: only on a shell or tool-server rule" in (
        product.validate_line(json.dumps(line))
    )


@pytest.mark.happy
def test_validate_line_accepts_an_unknown_widest_in_force_over_a_rule_set_that_was_not_read(product: Product) -> None:
    """A managed rule set that exists but could not be read is referenced, and widest_in_force is unknown."""
    line = spec.example(1)
    instance = line["run"]["instances"]["value"][0]
    instance["rule_sets"] = ["managed", *instance["rule_sets"]]
    instance["widest_in_force"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    line["permissions"]["agent"]["rule_sets"]["missing"] = ["not-looked-at-needs-consent", "unreadable"]
    line["permissions"]["agent"]["widest_configured"]["missing"] = ["not-looked-at-needs-consent", "unreadable"]
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
def test_validate_line_reports_a_known_widest_in_force_over_a_rule_set_that_was_not_read(product: Product) -> None:
    """With a referenced rule set not read, widest_in_force cannot be known."""
    line = spec.example(1)
    instance = line["run"]["instances"]["value"][0]
    instance["rule_sets"] = ["managed", *instance["rule_sets"]]
    line["permissions"]["agent"]["rule_sets"]["missing"] = ["not-looked-at-needs-consent", "unreadable"]
    line["permissions"]["agent"]["widest_configured"]["missing"] = ["not-looked-at-needs-consent", "unreadable"]
    assert f"{_I.replace('.0', '[]')}.widest_in_force: unknown when a rule set it names was not read" in (
        product.validate_line(json.dumps(line))
    )


@pytest.mark.unhappy
def test_validate_line_reports_a_rule_set_reference_not_carried_when_the_rule_sets_are_complete(
    product: Product,
) -> None:
    """A reference to a rule set the record does not carry is allowed only where the rule sets are partial."""
    line = spec.example(4)
    instance = line["run"]["instances"]["value"][0]
    instance["rule_sets"] = ["managed", *instance["rule_sets"]]
    instance["widest_in_force"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert "run.instances.value[].rule_sets: names a rule set the record does not carry" in (
        product.validate_line(json.dumps(line))
    )


@pytest.mark.unhappy
@pytest.mark.parametrize("coverage", ["complete", "partial"])
def test_validate_line_reports_an_unknown_answer_that_carries_coverage(product: Product, coverage: str) -> None:
    """An unknown answer is never composite: it has no value to cover, so it carries no coverage."""
    line = spec.example(1)
    answer = {"value": None, "strength": "unknown", "reason": "unreadable", "coverage": coverage}
    if coverage == "partial":
        answer["missing"] = ["unreadable"]
    line["exposure"]["listening"] = answer
    assert "exposure.listening: an unknown answer carries no coverage" in product.validate_line(json.dumps(line))


@pytest.mark.happy
@pytest.mark.parametrize(
    "answer",
    [
        {"value": [], "strength": "exact", "basis": ["socket-table"], "coverage": "complete"},
        {"value": [], "strength": "exact", "basis": ["socket-table"], "coverage": "partial", "missing": ["unreadable"]},
    ],
    ids=["looked-everywhere-found-none", "none-in-what-was-read"],
)
def test_validate_line_accepts_an_empty_list_under_either_coverage(product: Product, answer: dict) -> None:
    """An empty list is valid with complete coverage and with partial coverage and its reasons."""
    line = spec.example(2)
    line["exposure"]["listening"] = answer
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.happy
def test_validate_line_accepts_a_range_map_without_coverage(product: Product) -> None:
    """A map that is one measurement with named parts, such as the dropped range, is not composite."""
    line = spec.example(1)
    assert "coverage" not in line["run"]["instances"]["value"][0]["dropped_in_starting_mode"]
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.happy
def test_validate_line_accepts_widest_configured_of_narrow_rules_only(product: Product) -> None:
    """widest_configured is narrow-rules-only when only narrow or ungrouped allow rules are counted."""
    line = spec.example(4)
    rule_sets = line["permissions"]["agent"]["rule_sets"]["value"]
    rule_sets[0].update({"allow": 2, "groups": {"narrow": 1, "ungrouped": 1}})
    line["permissions"]["agent"]["widest_configured"]["value"] = "narrow-rules-only"
    for instance in line["run"]["instances"]["value"]:
        if instance.get("widest_in_force", {}).get("value") == "no-allow-rules":
            instance["widest_in_force"]["value"] = "narrow-rules-only"
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.happy
def test_validate_line_counts_bare_tool_names_in_neither_bound(product: Product) -> None:
    """Agent and Monitor rules are dropped in auto mode but share bare-tool-name with rules that stay: 0 and 0."""
    line = _with_user_set(
        _one_instance(_mode("auto"), _force("auto-mode"), {"low": 0, "high": 0}, ["user"]),
        2,
        {"bare-tool-name": 2},
    )
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
def test_validate_line_reports_an_unknown_answer_that_carries_only_missing(product: Product) -> None:
    """missing without coverage on an unknown answer is coverage all the same, and is reported."""
    line = spec.example(1)
    line["exposure"]["listening"] = {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
        "missing": ["unreadable"],
    }
    assert "exposure.listening: an unknown answer carries no coverage" in product.validate_line(json.dumps(line))


@pytest.mark.unhappy
def test_validate_line_checks_every_instance_after_one_with_malformed_references(product: Product) -> None:
    """A first instance whose rule_sets is not a list of names does not stop the next one being checked."""
    line = spec.example(4)
    instances = line["run"]["instances"]["value"]
    second = json.loads(json.dumps(instances[0]))
    second["rule_sets"] = ["managed", *second["rule_sets"]]
    instances[0]["rule_sets"] = [1]
    instances[1:1] = [second]
    problems = product.validate_line(json.dumps(line))
    assert problems.count("run.instances.value[].rule_sets: names a rule set the record does not carry") == 2


# --- Codex's re-review of 0d4f854.
def _managed_unread(line: dict) -> dict:
    """Name an unread managed rule set from the first instance, with the rule sets partial for it."""
    line["run"]["instances"]["value"][0]["rule_sets"] = ["managed", *line["run"]["instances"]["value"][0]["rule_sets"]]
    for field in ("rule_sets", "widest_configured"):
        line["permissions"]["agent"][field]["missing"] = ["not-looked-at-needs-consent", "unreadable"]
    return line


@pytest.mark.happy
def test_validate_line_accepts_bypass_mode_over_a_rule_set_that_was_not_read(product: Product) -> None:
    """A session started in bypass mode is bypass-mode whatever its rule sets: an unread one changes nothing."""
    line = _managed_unread(spec.example(1))
    instance = line["run"]["instances"]["value"][0]
    instance["starting_mode"] = {
        "value": "bypass",
        "strength": "exact",
        "basis": ["process-arguments"],
        "determined_by": "launch-flag",
    }
    instance["widest_in_force"] = {"value": "bypass-mode", "strength": "exact", "basis": ["process-arguments"]}
    instance.pop("dropped_in_starting_mode")
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.happy
def test_validate_line_accepts_a_reference_when_the_rule_sets_could_not_be_read_at_all(product: Product) -> None:
    """With rule_sets unknown, every reference is to a scope not read, and widest_in_force is unknown."""
    line = spec.example(4)
    agent = line["permissions"]["agent"]
    agent["rule_sets"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    agent["widest_configured"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    for instance in line["run"]["instances"]["value"]:
        instance["rule_sets"] = ["managed", *instance["rule_sets"]]
        instance["widest_in_force"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
        if "dropped_in_starting_mode" in instance:
            instance["dropped_in_starting_mode"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
def test_validate_line_reports_a_known_widest_in_force_when_the_rule_sets_could_not_be_read(product: Product) -> None:
    """Rule sets unknown and a known, non-bypass widest_in_force: it cannot be known."""
    line = spec.example(4)
    agent = line["permissions"]["agent"]
    agent["rule_sets"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    agent["widest_configured"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    instance = line["run"]["instances"]["value"][0]
    instance["widest_in_force"] = {"value": "no-allow-rules", "strength": "exact", "basis": ["settings-file"]}
    assert "run.instances.value[].widest_in_force: unknown when a rule set it names was not read" in (
        product.validate_line(json.dumps(line))
    )


@pytest.mark.happy
@pytest.mark.parametrize(
    "name", ["/opt/servers/notes", "My Notes Server", "notes-server", "user-defined-3", "[omitted]"]
)
def test_validate_line_accepts_any_server_name_by_default(product: Product, name: str) -> None:
    """Every tool server keeps its real name (owner, 2026-12-04); no registry check applies."""
    line = spec.example(1)
    line["connections"]["tool_servers"]["value"][0]["name"] = name
    line["connections"]["tool_servers"]["value"][1]["name"] = name
    assert product.validate_line(json.dumps(line), known_server_names=()) == []


@pytest.mark.unhappy
@pytest.mark.parametrize("name", [7, None, ["x"]])
def test_validate_line_reports_a_server_name_that_is_not_text(product: Product, name: object) -> None:
    """A name is text."""
    line = spec.example(1)
    line["connections"]["tool_servers"]["value"][0]["name"] = name
    assert "connections.tool_servers.value[].name: a name is text" in product.validate_line(json.dumps(line))


@pytest.mark.happy
def test_validate_line_accepts_an_unknown_dropped_range_over_a_rule_set_that_was_not_read(product: Product) -> None:
    """With a named rule set unread, the dropped range cannot be counted: it is unknown, as widest_in_force is."""
    line = _managed_unread(spec.example(1))
    instance = line["run"]["instances"]["value"][0]
    instance["widest_in_force"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    instance["dropped_in_starting_mode"] = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert product.validate_line(json.dumps(line)) == []


# --- Machine identity in the scan record (owner, 2026-12-04).
@pytest.mark.happy
def test_validate_line_accepts_example_7_with_its_machine_identity(product: Product) -> None:
    """Example 7 carries the hardware UUID, serial number, host name and account name, and is valid."""
    line = spec.example(7)
    assert line["machine"]["hardware_uuid"] and line["machine"]["serial_number"] and line["machine"]["host_name"]
    assert line["scan"]["account_name"]
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("dotted", "value"),
    [
        ("machine.hardware_uuid", "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"),
        ("machine.hardware_uuid", "not-a-uuid"),
        ("machine.serial_number", "has space"),
        ("machine.serial_number", "X" * 33),
    ],
)
def test_validate_line_reports_machine_identity_of_the_wrong_shape(product: Product, dotted: str, value: str) -> None:
    """The hardware UUID is upper-case as macOS prints it; a serial number is 1 to 32 letters and digits."""
    line = spec.example(7)
    _put(line, dotted, value)
    assert f"{dotted}: not of the documented shape" in product.validate_line(json.dumps(line))


@pytest.mark.unhappy
def test_validate_line_reports_a_scan_record_without_its_hardware_uuid(product: Product) -> None:
    """The scan record always carries the hardware UUID; the other identity fields may be left out."""
    line = spec.example(7)
    del line["machine"]["hardware_uuid"], line["machine"]["serial_number"], line["machine"]["host_name"]
    del line["scan"]["account_name"]
    assert product.validate_line(json.dumps(line)) == ["machine.hardware_uuid: missing from the scan record"]


@pytest.mark.unhappy
@pytest.mark.parametrize("number", [1, 2])
def test_validate_line_reports_machine_identity_on_an_item_record(product: Product, number: int) -> None:
    """Item records do not repeat machine identity; a reader joins them by machine.uid and scan.uid."""
    line = spec.example(number)
    _put(line, "machine.hardware_uuid", spec.identifier_vector()["U"])
    _put(line, "scan.account_name", "example-user")
    problems = product.validate_line(json.dumps(line))
    assert "machine.hardware_uuid: only on the scan record" in problems
    assert "scan.account_name: only on the scan record" in problems


@pytest.mark.unhappy
@pytest.mark.parametrize("name", ["host-name", "user-name"])
def test_validate_line_reports_the_removed_include_names(product: Product, name: str) -> None:
    """host-name and user-name are not omit names: both are machine identity, always written."""
    line = spec.example(7)
    line["disclosure"] = {"omitted": [name], "source": "command-line"}
    problems = product.validate_line(json.dumps(line))
    assert "disclosure.omitted[]: not a value of the disclosure.omitted vocabulary" in problems


# --- The validator holds the writer to each --omit name it can check (owner, 2026-12-04).
@pytest.mark.unhappy
def test_validate_line_reports_a_server_name_written_although_server_names_are_omitted(product: Product) -> None:
    """With server-names omitted, every tool-server name is [omitted]."""
    line = spec.example(1)
    line["disclosure"]["omitted"] = ["server-names"]
    problems = product.validate_line(json.dumps(line))
    assert "connections.tool_servers.value[].name: [omitted] when server-names is omitted" in problems
    for server in line["connections"]["tool_servers"]["value"]:
        server["name"] = "[omitted]"
    assert "connections.tool_servers.value[].name: [omitted] when server-names is omitted" not in (
        product.validate_line(json.dumps(line))
    )


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "path",
    [
        "run.instances.value.0.project",
        "run.instances.value.0.rule_sets.1",
        "permissions.agent.rule_sets.value.1.project",
        "credentials.in_settings.value.0.project",
    ],
)
def test_validate_line_reports_a_project_path_written_although_project_paths_are_omitted(
    product: Product, path: str
) -> None:
    """With project-paths omitted, a project field is [omitted] and a reference is scope:[omitted]."""
    line = spec.example(1)
    line["disclosure"]["omitted"] = ["evidence", "project-paths"]
    for instance in line["run"]["instances"]["value"]:
        instance["project"] = "[omitted]"
        instance["rule_sets"] = ["user", "project:[omitted]", "local:[omitted]"]
    for entry in line["permissions"]["agent"]["rule_sets"]["value"] + line["credentials"]["in_settings"]["value"]:
        if "project" in entry:
            entry["project"] = "[omitted]"
    assert product.validate_line(json.dumps(line)) == []
    *parents, key = path.split(".")
    node = line
    for part in parents:
        node = node[int(part)] if part.isdigit() else node[part]
    node[int(key) if key.isdigit() else key] = "local:~/work/payments-api" if "rule_sets" in path else "~/work/x"
    assert any("when project-paths is omitted" in problem for problem in product.validate_line(json.dumps(line)))


# --- LEGACY_FORMS: accepted only until the readers and the writer move (owner, 2026-12-04).
@pytest.mark.happy
@pytest.mark.parametrize("included", [[], ["profile-names", "server-names"]])
def test_validate_line_accepts_a_former_included_list_in_place_of_omitted(product: Product, included: list) -> None:
    """A sorted list of former include names stands in for disclosure.omitted until the writer moves."""
    line = spec.example(2)
    line["disclosure"] = {"included": included, "source": "command-line" if included else "default"}
    assert product.validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "included", [["server-names", "profile-names"], ["evidence"], ["host-name"], [1], ["a", "a"], "profile-names"]
)
def test_validate_line_reports_a_former_included_list_out_of_its_form(product: Product, included: object) -> None:
    """A former list must be sorted former include names without repeats; the problem is named once."""
    line = spec.example(2)
    line["disclosure"] = {"included": included, "source": "command-line"}
    problems = product.validate_line(json.dumps(line))
    assert "disclosure.included: a sorted list of the former include names (LEGACY_FORMS)" in problems


@pytest.mark.unhappy
def test_validate_line_reports_a_line_with_neither_omitted_nor_a_former_included_list(product: Product) -> None:
    """Every line carries disclosure.omitted."""
    line = spec.example(2)
    line["disclosure"] = {"source": "default"}
    assert "disclosure.omitted: missing; every line carries it" in product.validate_line(json.dumps(line))


@pytest.mark.happy
@pytest.mark.parametrize("length", [121, 1024])
def test_validate_line_accepts_a_path_up_to_the_path_cap(product: Product, length: int) -> None:
    """A project path, a rule-set reference and an evidence file may run to 1,024 characters."""
    line = spec.example(1)
    project = "~/" + "p" * (length - 2)
    for instance in line["run"]["instances"]["value"]:
        instance["project"] = project
    line["permissions"]["agent"]["rule_sets"]["evidence"] = [{"file": "~/" + "e" * (length - 2), "line": 1}]
    problems = product.validate_line(json.dumps(line))
    assert not [problem for problem in problems if "longer than its cap" in problem]


@pytest.mark.unhappy
def test_validate_line_reports_a_path_past_the_path_cap(product: Product) -> None:
    """Past 1,024 characters a path is over its cap."""
    line = spec.example(1)
    line["run"]["instances"]["value"][0]["project"] = "~/" + "p" * 1023
    line["permissions"]["agent"]["rule_sets"]["evidence"] = [{"file": "~/" + "e" * 1023, "line": 1}]
    problems = product.validate_line(json.dumps(line))
    assert "run.instances.value[].project: longer than its cap" in problems
    assert "permissions.agent.rule_sets.evidence[].file: longer than its cap" in problems


@pytest.mark.happy
def test_validate_line_accepts_scope_references_when_project_paths_are_omitted(product: Product) -> None:
    """managed, user and user-local name no project, so they stand as written when project-paths is omitted."""
    line = spec.example(1)
    line["disclosure"]["omitted"] = ["evidence", "project-paths"]
    for instance in line["run"]["instances"]["value"]:
        instance["rule_sets"] = ["managed", "user", "user-local", "local:[omitted]"]
    problems = product.validate_line(json.dumps(line))
    assert not [problem for problem in problems if problem.startswith("run.instances.value[].rule_sets[]: [omitted]")]


# --- possible_tools: the unlisted-tool sweep (owner, 2026-12-04).
@pytest.mark.unhappy
def test_validate_line_reports_a_possible_tool_signal_outside_its_vocabulary(product: Product) -> None:
    """A possible tool's signal is one of the three the sweep has."""
    line = spec.example(7)
    line["possible_tools"]["value"][0]["signal"] = "rumour"
    assert "possible_tools.value[].signal: not a value of the possible_tools.signal vocabulary" in (
        product.validate_line(json.dumps(line))
    )


@pytest.mark.unhappy
def test_validate_line_reports_a_possible_tool_name_written_although_unrecognised_names_are_omitted(
    product: Product,
) -> None:
    """With unrecognised-names omitted, a possible tool's name is [omitted]."""
    line = spec.example(7)
    line["disclosure"]["omitted"] = ["unrecognised-names"]
    message = "possible_tools.value[].name: [omitted] when unrecognised-names is omitted"
    assert message in product.validate_line(json.dumps(line))
    line["possible_tools"]["value"][0]["name"] = "[omitted]"
    assert message not in product.validate_line(json.dumps(line))


@pytest.mark.unhappy
def test_validate_line_keeps_the_machine_names_on_the_scan_record_only() -> None:
    """The computer name and local host name are machine identity: on an item line they are a problem."""
    from vigil.record import validate_line

    line = spec.example(1)
    line["machine"] = {"computer_name": "Example Mac", "local_host_name": "Example-Mac"}
    problems = validate_line(json.dumps(line))
    assert "machine.computer_name: only on the scan record" in problems
    assert "machine.local_host_name: only on the scan record" in problems


# --- permissions.agent.sandbox_network (reviewer, 2026-12-06): whether the agent's sandbox lets commands reach the
# network (Codex: sandbox_workspace_write.network_access, claims X5).
@pytest.mark.happy
@pytest.mark.parametrize("value", ["allowed", "blocked"])
def test_validate_line_accepts_a_sandbox_network_answer(value: str) -> None:
    from vigil.record import validate_line

    line = spec.example(1)
    line["permissions"]["agent"]["sandbox_network"] = {"value": value, "strength": "likely", "basis": ["settings-file"]}
    assert validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
def test_validate_line_rejects_a_sandbox_network_value_outside_its_vocabulary() -> None:
    from vigil.record import validate_line

    line = spec.example(1)
    line["permissions"]["agent"]["sandbox_network"] = {
        "value": "open",
        "strength": "likely",
        "basis": ["settings-file"],
    }
    assert any(p.startswith("permissions.agent.sandbox_network.value") for p in validate_line(json.dumps(line)))

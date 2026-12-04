"""Evidence on answers: where each answer was read, never what the file said ('Evidence' in the record format)."""

from __future__ import annotations

import json
import re

import pytest

from tests.record import spec
from tests.record.conftest import Product

_SSH = 1  # the ssh-private-key entry of Example 1's credentials.in_reach
_RULES = "permissions.agent.rule_sets.evidence[]"
_KEY = "credentials.in_reach.value[].evidence[]"
_HOME = "/" + "Users" + "/someone"  # built here so no fixture holds a home path


def _worked() -> dict:
    """The format's evidence worked example: one rule and one SSH key."""
    block = re.search(r"```json\n(.*?)\n```", spec.section("Evidence"), flags=re.DOTALL)
    assert block is not None
    return json.loads(block.group(1))


def _with_evidence(rule: object = None, key: object = None) -> dict:
    """Example 1 carrying the worked example's evidence, or the evidence given."""
    worked, line = _worked(), spec.example(1)
    line["permissions"]["agent"]["rule_sets"]["evidence"] = (
        worked["permissions"]["agent"]["rule_sets"]["evidence"] if rule is None else rule
    )
    line["credentials"]["in_reach"]["value"][_SSH]["evidence"] = (
        worked["credentials"]["in_reach"]["value"][0]["evidence"] if key is None else key
    )
    return line


def _problems(product: Product, line: dict) -> list[str]:
    return product.validate_line(json.dumps(line))


@pytest.mark.happy
def test_evidence_worked_example_validates_inside_example_1(product: Product) -> None:
    """The worked example's rule and SSH key evidence, put into Example 1, give no problem."""
    worked = _worked()
    assert worked["credentials"]["in_reach"]["value"][0]["kind"] == "ssh-private-key"
    assert _problems(product, _with_evidence()) == []


@pytest.mark.happy
@pytest.mark.parametrize(
    "entry",
    [
        {"file": "/Library/Application Support/ExampleCoder/managed-settings.json", "line": 3},
        {"file": "~/work/p/.example-coder/settings.json", "line": 1, "shape": {"tool": "file"}},
        {"file": "~/.example-coder/settings.json", "line": 2, "shape": {"tool": "shell", "program": "[other]"}},
        {
            "file": "~/.example-coder/settings.json",
            "line": 9,
            "shape": {"tool": "tool-server", "program": "user-defined-1"},
        },
        {"file": "~/.example-coder/settings.json"},
    ],
    ids=["outside-home", "file-tool", "other-program", "tool-server", "file-only"],
)
def test_evidence_accepts_each_documented_form(product: Product, entry: dict) -> None:
    """A path outside home in full, a home path under ~, a line, and a shape in the reduced form."""
    assert _problems(product, _with_evidence(rule=[entry])) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "file",
    [
        _HOME + "/.example-coder/settings.json",
        "/var/root/.example-coder/settings.json",
        ".example-coder/settings.json",
        "~someone/.example-coder/settings.json",
        "~/a/../b/settings.json",
        7,
        None,
    ],
    ids=["home-in-full", "root-home", "relative", "other-user", "dot-dot", "number", "null"],
)
def test_evidence_reports_a_file_that_is_not_a_path_with_home_as_tilde(product: Product, file: object) -> None:
    """A home folder written out, a relative path, ~name, a .. part, or no text at all is reported."""
    line = _with_evidence(rule=[{"file": file, "line": 7}])
    assert f"{_RULES}.file: a path, the home folder written as ~" in _problems(product, line)


@pytest.mark.unhappy
def test_evidence_reports_a_missing_file(product: Product) -> None:
    """Every evidence entry names its file."""
    line = _with_evidence(rule=[{"line": 7}])
    assert f"{_RULES}.file: a path, the home folder written as ~" in _problems(product, line)


@pytest.mark.unhappy
@pytest.mark.parametrize("number", [0, -1, "7", 1.5, True, None])
def test_evidence_reports_a_line_that_is_not_a_whole_number_of_one_or_more(product: Product, number: object) -> None:
    """Lines count from 1."""
    line = _with_evidence(rule=[{"file": "~/.example-coder/settings.json", "line": number}])
    assert f"{_RULES}.line: a whole number, 1 or more" in _problems(product, line)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "extra", [{"rule": "Bash(git push:*)"}, {"text": "x"}, {"value": "x"}], ids=["rule", "text", "value"]
)
def test_evidence_reports_a_key_other_than_file_line_and_shape(product: Product, extra: dict) -> None:
    """No key can carry rule text or file text: only file, line and shape are allowed."""
    line = _with_evidence(rule=[{"file": "~/.example-coder/settings.json", "line": 7, **extra}])
    assert f"{_RULES}: keys are file, line and shape only" in _problems(product, line)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "shape",
    [
        {"tool": "shell", "program": "git", "args": "push"},
        {"tool": "shell"},
        {"tool": "file", "program": "cat"},
        {"tool": "terminal", "program": "git"},
        {"tool": "shell", "program": "git push origin"},
        {"tool": "shell", "program": "p" * 41},
        {"program": "git"},
        "shell git",
        ["shell", "git"],
    ],
    ids=[
        "extra-key",
        "shell-without-program",
        "program-on-file",
        "unknown-tool",
        "arguments",
        "too-long",
        "no-tool",
        "text",
        "list",
    ],
)
def test_evidence_reports_a_shape_outside_the_reduced_form(product: Product, shape: object) -> None:
    """A shape is a tool from the vocabulary and, for shell and tool-server rules only, one program name."""
    line = _with_evidence(rule=[{"file": "~/.example-coder/settings.json", "line": 7, "shape": shape}])
    assert f"{_RULES}.shape: tool and program only, in the reduced form" in _problems(product, line)


@pytest.mark.unhappy
def test_evidence_reports_a_tool_server_program_that_is_not_a_server_in_the_record(product: Product) -> None:
    """A tool-server shape names the server as connections.tool_servers does, so no real name leaks by default."""
    shape = {"tool": "tool-server", "program": "acme-billing"}
    line = _with_evidence(rule=[{"file": "~/.example-coder/settings.json", "line": 7, "shape": shape}])
    assert f"{_RULES}.shape.program: not a tool-server name in this record" in _problems(product, line)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "entry",
    [{"file": "~/.ssh/id_example", "line": 1}, {"file": "~/.ssh/id_example", "shape": {"tool": "file"}}],
    ids=["line", "shape"],
)
def test_evidence_reports_a_line_or_shape_on_a_credential(product: Product, entry: dict) -> None:
    """Credential evidence carries the file only."""
    assert f"{_KEY}: a credential entry carries file only" in _problems(product, _with_evidence(key=[entry]))


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "evidence", [{"file": "~/x"}, "~/x", [], [7], [["~/x"]]], ids=["map", "text", "empty", "number", "nested"]
)
def test_evidence_reports_evidence_that_is_not_a_list_of_entries(product: Product, evidence: object) -> None:
    """Evidence is a non-empty list of objects."""
    assert "permissions.agent.rule_sets.evidence: a list of {file, line, shape} objects" in _problems(
        product, _with_evidence(rule=evidence)
    )


@pytest.mark.unhappy
def test_evidence_reports_evidence_outside_an_answer_or_a_credential_entry(product: Product) -> None:
    """Evidence sits on an answer object or a credentials.in_reach entry, nowhere else."""
    line = _with_evidence()
    line["permissions"]["agent"]["evidence"] = [{"file": "~/.example-coder/settings.json"}]
    assert "permissions.agent.evidence: only on an answer or a credential entry" in _problems(product, line)


@pytest.mark.unhappy
def test_evidence_reports_evidence_on_a_line_that_omits_it(product: Product) -> None:
    """With --omit evidence, the line records the omission and carries no evidence anywhere."""
    line = _with_evidence()
    line["disclosure"]["omitted"] = ["evidence"]
    problems = _problems(product, line)
    assert "permissions.agent.rule_sets.evidence: left out when disclosure.omitted names evidence" in problems
    assert "credentials.in_reach.value[].evidence: left out when disclosure.omitted names evidence" in problems


@pytest.mark.happy
def test_evidence_accepts_a_line_that_omits_evidence_and_carries_none(product: Product) -> None:
    """Example 1 with --omit evidence recorded is valid."""
    line = spec.example(1)
    line["disclosure"]["omitted"] = ["evidence"]
    assert _problems(product, line) == []


@pytest.mark.unhappy
@pytest.mark.parametrize("omitted", ["evidence", ["rule-text"], ["evidence", "evidence"], [7], {"evidence": 1}])
def test_evidence_reports_an_omitted_list_that_is_not_sorted_vocabulary_names(
    product: Product, omitted: object
) -> None:
    """disclosure.omitted is a sorted list of names from its vocabulary, without repeats."""
    line = spec.example(1)
    line["disclosure"]["omitted"] = omitted
    assert "disclosure.omitted: a sorted list of names from the vocabulary" in _problems(product, line)


@pytest.mark.unhappy
@pytest.mark.parametrize("bad", [[], {}, 0, "", None, True, [[[]]], {"file": {"file": []}}])
def test_evidence_never_raises_on_any_value_at_any_evidence_key(product: Product, bad: object) -> None:
    """Every evidence key holding a container or scalar of the wrong kind gives problems, not an exception."""
    for key in ("file", "line", "shape"):
        line = _with_evidence(rule=[{"file": "~/x", "line": 1, key: bad}], key=[{"file": bad}])
        assert isinstance(_problems(product, line), list)
    shaped = _with_evidence(rule=[{"file": "~/x", "line": 1, "shape": {"tool": bad, "program": bad}}])
    assert _problems(product, shaped)


@pytest.mark.unhappy
def test_evidence_problems_never_repeat_the_path_read(product: Product) -> None:
    """A reported file is named by its field path, never by the path it holds."""
    secret = _HOME + "/clients/acme-secret-project/.example-coder/settings.json"
    problems = _problems(product, _with_evidence(rule=[{"file": secret, "line": 1}]))
    assert problems and not any("acme-secret-project" in p or "someone" in p for p in problems)


@pytest.mark.happy
def test_evidence_problems_finds_nothing_in_the_worked_example() -> None:
    """The checker alone, on Example 1 with the worked example's evidence, finds nothing."""
    from vigil.record.evidence import evidence_problems

    assert evidence_problems(_with_evidence(), lambda key: key) == []


@pytest.mark.unhappy
def test_evidence_problems_names_keys_only_through_the_shown_function() -> None:
    """A key read from the machine reaches a problem only as the caller's shown function writes it."""
    from vigil.record.evidence import evidence_problems

    line = {"permissions": {"acme-secret-server": {"evidence": [{"file": "~/x"}]}}, "disclosure": {"omitted": 7}}
    assert evidence_problems(line, lambda key: "*" if "secret" in key else key) == [
        "disclosure.omitted: a sorted list of names from the vocabulary",
        "permissions.*.evidence: only on an answer or a credential entry",
    ]


@pytest.mark.unhappy
def test_evidence_reports_every_holder_after_a_misplaced_or_malformed_one(product: Product) -> None:
    """One misplaced and one malformed evidence field do not hide the problems of the others."""
    line = _with_evidence(rule={"file": "~/x"}, key=[{"file": "~/.ssh/id_example", "line": 1}])
    line["permissions"]["agent"]["evidence"] = [{"file": "~/x"}]
    line["permissions"]["agent"]["managed_settings"]["evidence"] = "~/x"
    line["run"]["running"]["evidence"] = [{"file": "relative"}]
    problems = _problems(product, line)
    assert {
        "permissions.agent.evidence: only on an answer or a credential entry",
        "permissions.agent.rule_sets.evidence: a list of {file, line, shape} objects",
        "permissions.agent.managed_settings.evidence: a list of {file, line, shape} objects",
        f"{_KEY}: a credential entry carries file only",
        "run.running.evidence[].file: a path, the home folder written as ~",
    } <= set(problems)


@pytest.mark.unhappy
def test_evidence_reports_every_misplaced_holder(product: Product) -> None:
    """Two evidence fields outside any answer are each reported, and so is a bad one after them."""
    line = _with_evidence(key=[{"file": "~/.ssh/id_example", "shape": {"tool": "file"}}])
    line["permissions"]["agent"]["evidence"] = [{"file": "~/x"}]
    line["run"]["evidence"] = [{"file": "~/x"}]
    line["permissions"]["agent"]["managed_settings"]["evidence"] = [{"file": "relative"}]
    problems = _problems(product, line)
    assert {
        "permissions.agent.evidence: only on an answer or a credential entry",
        "run.evidence: only on an answer or a credential entry",
        "permissions.agent.managed_settings.evidence[].file: a path, the home folder written as ~",
        f"{_KEY}: a credential entry carries file only",
    } <= set(problems)


# --- Owner's rulings, 2026-12-04.
@pytest.mark.unhappy
@pytest.mark.parametrize("field", ["tool_uses", "active_days"])
def test_evidence_reports_evidence_on_an_activity_answer(product: Product, field: str) -> None:
    """Activity answers carry no evidence: a transcript's path is never written."""
    line = _with_evidence()
    line["activity"][field]["evidence"] = [{"file": "~/.example-coder/transcripts/one.jsonl"}]
    assert f"activity.{field}.evidence: activity answers carry no evidence" in _problems(product, line)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "file",
    [
        "~/.example-coder/projects/-" + "Users" + "-someone-work-acme/settings.json",
        "~/.example-coder/projects/-" + "home" + "-someone-acme/settings.json",
        "-" + "Users" + "-someone-acme/settings.json",
    ],
    ids=["macos-home", "linux-home", "leading"],
)
def test_evidence_reports_a_path_holding_an_encoded_home_folder(product: Product, file: str) -> None:
    """A folder named after an absolute path (-Users-<name>-...) carries the user name; it is reported."""
    line = _with_evidence(rule=[{"file": file, "line": 1}])
    assert f"{_RULES}.file: a path, the home folder written as ~" in _problems(product, line)


@pytest.mark.happy
@pytest.mark.parametrize("name", ["id_ed25519", "id_rsa_work", "deploy-key"])
def test_evidence_accepts_an_ssh_key_file_name(product: Product, name: str) -> None:
    """SSH key file names are allowed in credential evidence."""
    assert _problems(product, _with_evidence(key=[{"file": f"~/.ssh/{name}"}])) == []


@pytest.mark.happy
def test_evidence_accepts_credential_evidence_on_the_whole_in_settings_answer(product: Product) -> None:
    """Evidence for credentials found in settings sits on the whole answer, file only."""
    line = _with_evidence()
    line["credentials"]["in_settings"]["evidence"] = [{"file": "~/work/p/.example-coder/settings.local.json"}]
    assert _problems(product, line) == []


@pytest.mark.unhappy
def test_evidence_reports_evidence_on_an_in_settings_entry(product: Product) -> None:
    """An in_settings entry is not an answer; its evidence belongs on the whole answer."""
    line = _with_evidence()
    line["credentials"]["in_settings"]["value"][0]["evidence"] = [{"file": "~/x"}]
    assert "credentials.in_settings.value[].evidence: only on an answer or a credential entry" in _problems(
        product, line
    )


# --- Codex's P2 on d359bf2: a home folder hidden behind a non-canonical path.
@pytest.mark.unhappy
@pytest.mark.parametrize(
    "file",
    [
        "/" + _HOME + "/.example-coder/settings.json",
        "/." + _HOME + "/.example-coder/settings.json",
        "/./." + _HOME + "/.example-coder/settings.json",
        "/" + "Users" + "//someone/.example-coder/settings.json",
        "/Library/./Application Support/ExampleCoder/managed-settings.json",
        "~/./.example-coder/settings.json",
        "~//.example-coder/settings.json",
        "~/.example-coder/settings.json/",
    ],
    ids=[
        "double-slash",
        "dot",
        "two-dots",
        "slash-after-users",
        "dot-outside-home",
        "tilde-dot",
        "tilde-double",
        "trailing",
    ],
)
def test_evidence_reports_a_path_that_is_not_in_canonical_form(product: Product, file: str) -> None:
    """Repeated slashes and . parts are refused, so no home folder hides behind them; the path is not repeated."""
    problems = _problems(product, _with_evidence(rule=[{"file": file, "line": 1}]))
    assert f"{_RULES}.file: a path, the home folder written as ~" in problems
    assert not any("someone" in p or "Users" in p for p in problems)

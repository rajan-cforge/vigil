"""Evidence records locate settings without returning their contents."""

from __future__ import annotations

import json

import pytest

from tests.record.spec import example
from vigil.readers.antigravity_cli_permissions import read_antigravity_cli_permissions
from vigil.readers.claude_code import read_claude_code_rules
from vigil.readers.claude_code_modes import read_claude_code_modes
from vigil.readers.codex import read_codex
from vigil.readers.grok_build_permissions import read_grok_build_permissions
from vigil.record import validate_line
from vigil.registry import Agent, Tri, TriValue

_MARKER = "invented-private-value"


def _settings(home, relative, text):
    path = home / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _assert_valid(answers):
    item = example(1)
    for field, answer in answers.items():
        if field in ("permissions.agent.rule_sets", "permissions.agent.sandbox", "permissions.agent.starting_mode"):
            item["permissions"]["agent"][field.rsplit(".", 1)[-1]] = answer
    assert not any(".evidence" in problem for problem in validate_line(json.dumps(item)))
    assert _MARKER not in repr(answers)


@pytest.mark.happy
def test_read_claude_code_rules_and_read_claude_code_modes_locate_settings(tmp_path):
    path = _settings(
        tmp_path,
        ".claude/settings.json",
        '{\n "permissions": {\n "allow": [\n "Bash(git invented-private-value)"\n ],\n'
        ' "defaultMode": "plan"\n },\n "sandbox": {"enabled": true}\n}',
    )
    rules = read_claude_code_rules(user_path=path, home=tmp_path)
    modes = read_claude_code_modes(user_path=path)
    assert rules["permissions.agent.rule_sets"]["evidence"] == [
        {"file": "~/.claude/settings.json", "line": 4, "shape": {"tool": "shell", "program": "git"}},
        {"file": "~/.claude/settings.json", "line": 6},
    ]
    assert modes["permissions.agent.sandbox"]["evidence"] == [{"file": "~/.claude/settings.json", "line": 8}]
    _assert_valid({**rules, **modes})


@pytest.mark.happy
def test_read_antigravity_cli_permissions_locates_rules_mode_and_sandbox(tmp_path):
    path = _settings(
        tmp_path,
        ".gemini/antigravity-cli/settings.json",
        '{\n "agentMode": "plan",\n "enableTerminalSandbox": true,\n "permissions": {"allow": [\n'
        ' "command(git invented-private-value)"\n ]}\n}',
    )
    answers = read_antigravity_cli_permissions(settings_path=path, home=tmp_path)
    file = "~/.gemini/antigravity-cli/settings.json"
    assert answers["permissions.agent.rule_sets"]["evidence"] == [
        {"file": file, "line": 2},
        {"file": file, "line": 5, "shape": {"tool": "shell", "program": "git"}},
    ]
    assert answers["permissions.agent.sandbox"]["evidence"] == [{"file": file, "line": 3}]
    _assert_valid(answers)


@pytest.mark.happy
def test_read_grok_build_permissions_locates_terminal_rules_and_sandbox(tmp_path):
    permissions = _settings(
        tmp_path, ".cursor/permissions.json", '{\n "terminalAllowlist": [\n "git invented-private-value"\n ]\n}'
    )
    sandbox = _settings(tmp_path, ".cursor/sandbox.json", '{\n "enabled": true\n}')
    answers = read_grok_build_permissions(user_permissions_path=permissions, user_sandbox_path=sandbox)
    assert answers["permissions.agent.rule_sets"]["evidence"] == [
        {"file": "~/.cursor/permissions.json", "line": 3, "shape": {"tool": "shell", "program": "git"}},
    ]
    assert answers["permissions.agent.sandbox"]["evidence"] == [{"file": "~/.cursor/sandbox.json", "line": 2}]
    _assert_valid(answers)


@pytest.mark.happy
def test_read_codex_locates_the_settings_used_for_sandbox_and_mode(tmp_path):
    path = _settings(
        tmp_path,
        ".codex/config.toml",
        'sandbox_mode = "read-only"\napproval_policy = "on-request"\nopaque = "invented-private-value"\n',
    )
    agent = Agent(id="codex-cli", name="Fixture agent", known=True, installed=TriValue(Tri.YES))
    absent = tmp_path / "absent"
    answers = read_codex(
        agent,
        user=path,
        system=absent,
        profile=absent,
        managed=absent,
        legacy_managed=absent,
        trusted_projects=(),
    )
    assert answers["permissions.agent.sandbox"]["evidence"] == [{"file": "~/.codex/config.toml", "line": 1}]
    assert answers["permissions.agent.starting_mode"]["evidence"] == [
        {"file": "~/.codex/config.toml", "line": 1},
        {"file": "~/.codex/config.toml", "line": 2},
    ]
    _assert_valid(answers)

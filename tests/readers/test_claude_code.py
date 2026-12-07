"""Tests for vigil.readers.claude_code (managed and user settings rule reader)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.readers.evidence_helpers import without_evidence
from vigil.readers import claude_code, rules
from vigil.readers.claude_code import (
    MANAGED_SETTINGS_PATH,
    default_claude_code_paths,
    read_claude_code_rules,
)
from vigil.record.vocab import in_vocabulary


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.happy
def test_default_claude_code_paths_returns_documented_locations(tmp_path: Path) -> None:
    managed, user = default_claude_code_paths(tmp_path)
    assert managed == MANAGED_SETTINGS_PATH
    assert managed == Path("/Library/Application Support/ClaudeCode/managed-settings.json")
    assert user == tmp_path / ".claude" / "settings.json"


@pytest.mark.unhappy
def test_default_claude_code_paths_rejects_non_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_claude_code_paths("synthetic-home")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_claude_code_rules_both_files_missing(tmp_path: Path) -> None:
    result = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
    )
    assert set(result) == {
        "permissions.agent.projects",
        "permissions.agent.rule_sets",
        "permissions.agent.widest_configured",
    }
    assert result["permissions.agent.projects"] == {
        "value": None,
        "strength": "unknown",
        "reason": "not-looked-at",
    }
    assert result["permissions.agent.rule_sets"] == {
        "value": [],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    assert result["permissions.agent.widest_configured"] == {
        "value": "no-allow-rules",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }


@pytest.mark.happy
def test_read_claude_code_rules_reads_managed_and_user_without_leaking_text(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    user = tmp_path / ".claude" / "settings.json"
    sentinel_rule = "Bash(FOO=1 python3 *)"
    sentinel_narrow = "Bash(git status --unique-marker)"
    _write_json(
        managed,
        {
            "permissions": {
                "defaultMode": "acceptEdits",
                "allow": ["Bash(git *)", sentinel_narrow],
                "ask": ["Bash(rm *)"],
                "deny": ["Bash(sudo *)"],
            }
        },
    )
    _write_json(
        user,
        {
            "permissions": {
                "defaultMode": "auto",
                "allow": [sentinel_rule, "Bash(node *)", "Read", "mcp__docs"],
            }
        },
    )

    result = read_claude_code_rules(managed_path=managed, user_path=user)
    rule_sets = result["permissions.agent.rule_sets"]
    widest = result["permissions.agent.widest_configured"]

    assert without_evidence(rule_sets) == {
        "value": [
            {
                "scope": "managed",
                "allow": 2,
                "ask": 1,
                "deny": 1,
                "groups": {"runs-other-commands": 1, "narrow": 1},
                "default_mode": "accept-edits",
            },
            {
                "scope": "user",
                "allow": 4,
                "ask": 0,
                "deny": 0,
                "groups": {"interpreter-or-shell": 2, "bare-tool-name": 1, "whole-tool-server": 1},
                "default_mode": "auto",
            },
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    assert without_evidence(widest) == {
        "value": "interpreter-or-shell",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    for entry in rule_sets["value"]:
        assert "project" not in entry
        assert sum(entry["groups"].values()) == entry["allow"]
        assert in_vocabulary("rule scope", entry["scope"])
        assert in_vocabulary("rule-set default_mode", entry["default_mode"])

    # INV-A: serialized output contains no rule text, no paths, and no server names.
    dumped = json.dumps(result)
    assert "unique-marker" not in dumped
    assert "python3" not in json.dumps(without_evidence(result))
    assert "mcp__docs" not in dumped
    assert str(tmp_path) not in json.dumps(without_evidence(result))


@pytest.mark.happy
@pytest.mark.parametrize(
    ("raw_mode", "expected"),
    [
        ("default", "manual"),
        ("manual", "manual"),
        ("acceptEdits", "accept-edits"),
        ("plan", "plan"),
        ("auto", "auto"),
        ("dontAsk", "dont-ask"),
        ("bypassPermissions", "bypass"),
        ("futureModeName", "other"),
    ],
)
def test_read_claude_code_rules_maps_default_modes(tmp_path: Path, raw_mode: str, expected: str) -> None:
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"permissions": {"defaultMode": raw_mode}})
    result = read_claude_code_rules(managed_path=tmp_path / "missing.json", user_path=user)
    entries = result["permissions.agent.rule_sets"]["value"]
    assert entries == [
        {
            "scope": "user",
            "allow": 0,
            "ask": 0,
            "deny": 0,
            "groups": {},
            "default_mode": expected,
        }
    ]
    assert result["permissions.agent.widest_configured"]["value"] == "no-allow-rules"


@pytest.mark.happy
def test_read_claude_code_rules_file_without_permissions_key(tmp_path: Path) -> None:
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"model": "sonnet"})
    result = read_claude_code_rules(managed_path=tmp_path / "missing.json", user_path=user)
    assert result["permissions.agent.rule_sets"]["value"] == [
        {
            "scope": "user",
            "allow": 0,
            "ask": 0,
            "deny": 0,
            "groups": {},
            "default_mode": "not-set",
        }
    ]
    assert result["permissions.agent.widest_configured"]["value"] == "no-allow-rules"


@pytest.mark.unhappy
def test_read_claude_code_rules_unreadable_single_file_is_unknown(tmp_path: Path) -> None:
    user_dir = tmp_path / ".claude" / "settings.json"
    user_dir.mkdir(parents=True)
    result = read_claude_code_rules(managed_path=tmp_path / "missing.json", user_path=user_dir)
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert result["permissions.agent.rule_sets"] == expected
    assert result["permissions.agent.widest_configured"] == expected


@pytest.mark.unhappy
def test_read_claude_code_rules_invalid_utf8_and_json_are_unknown(tmp_path: Path) -> None:
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    res_utf8 = read_claude_code_rules(managed_path=tmp_path / "missing.json", user_path=bad_utf8)
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert res_utf8["permissions.agent.rule_sets"] == expected
    assert res_utf8["permissions.agent.widest_configured"] == expected

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    res_json = read_claude_code_rules(managed_path=tmp_path / "missing.json", user_path=bad_json)
    assert res_json["permissions.agent.rule_sets"] == expected
    assert res_json["permissions.agent.widest_configured"] == expected


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "payload",
    [
        42,
        True,
        "a-string",
        ["not", "an", "object"],
        None,
        {"permissions": 42},
        {"permissions": True},
        {"permissions": "not-a-dict"},
        {"permissions": ["list"]},
        {"permissions": None},
        {"permissions": {"allow": 42}},
        {"permissions": {"allow": True}},
        {"permissions": {"allow": "not-a-list"}},
        {"permissions": {"allow": {"bad": 1}}},
        {"permissions": {"allow": None}},
        {"permissions": {"allow": [123]}},
        {"permissions": {"allow": [True]}},
        {"permissions": {"allow": [["nested"]]}},
        {"permissions": {"allow": [{"nested": 1}]}},
        {"permissions": {"allow": [None]}},
        {"permissions": {"ask": {"bad": True}}},
        {"permissions": {"deny": [None]}},
        {"permissions": {"defaultMode": 42}},
        {"permissions": {"defaultMode": True}},
        {"permissions": {"defaultMode": ["auto"]}},
        {"permissions": {"defaultMode": {"mode": "auto"}}},
        {"permissions": {"defaultMode": None}},
    ],
)
def test_read_claude_code_rules_malformed_schema_is_unknown(tmp_path: Path, payload: object) -> None:
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, payload)
    result = read_claude_code_rules(managed_path=tmp_path / "missing.json", user_path=user)
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert result["permissions.agent.rule_sets"] == expected
    assert result["permissions.agent.widest_configured"] == expected


@pytest.mark.happy
def test_read_claude_code_rules_merges_managed_dropins_in_alphabetical_order(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    dropins = tmp_path / "managed-settings.d"
    _write_json(
        managed,
        {
            "permissions": {
                "defaultMode": "default",
                "allow": ["Bash(git *)", "Bash(find . -name x)"],
                "ask": ["Bash(rm *)"],
                "deny": ["Bash(sudo *)"],
            }
        },
    )
    _write_json(
        dropins / "10-first.json",
        {
            "permissions": {
                "defaultMode": "plan",
                "allow": ["Bash(git *)", "Bash(python3 *)"],
                "deny": ["Bash(curl *)"],
            }
        },
    )
    _write_json(
        dropins / "20-second.json",
        {
            "permissions": {
                "defaultMode": "auto",
                "allow": ["Read(//synthetic/dev/**)"],
                "ask": ["Bash(rm *)", "Bash(ssh *)"],
            }
        },
    )
    # Hidden dot-files and non-JSON files in managed-settings.d are ignored.
    _write_json(dropins / ".hidden.json", {"permissions": {"allow": ["Bash(*)"]}})
    (dropins / "README.txt").write_text("ignored", encoding="utf-8")

    result = read_claude_code_rules(
        managed_path=managed,
        user_path=tmp_path / ".claude" / "settings.json",
        home=Path("/synthetic/dev"),
    )
    assert without_evidence(result["permissions.agent.rule_sets"]) == {
        "value": [
            {
                "scope": "managed",
                "allow": 4,
                "ask": 2,
                "deny": 2,
                "groups": {
                    "runs-other-commands": 1,
                    "ungrouped": 1,
                    "interpreter-or-shell": 1,
                    "file-rule-on-home-or-credential-location": 1,
                },
                "default_mode": "auto",
            }
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    assert without_evidence(result["permissions.agent.widest_configured"]) == {
        "value": "interpreter-or-shell",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }


@pytest.mark.happy
def test_read_claude_code_rules_dropins_only_without_base_file(tmp_path: Path) -> None:
    dropins = tmp_path / "managed-settings.d"
    _write_json(dropins / "05-only.json", {"permissions": {"allow": ["Read"]}})
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"permissions": {"allow": ["Read(//synthetic/dev/**)"]}})
    result = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        home=Path("/synthetic/dev"),
    )
    assert result["permissions.agent.rule_sets"]["value"] == [
        {
            "scope": "managed",
            "allow": 1,
            "ask": 0,
            "deny": 0,
            "groups": {"bare-tool-name": 1},
            "default_mode": "not-set",
        },
        {
            "scope": "user",
            "allow": 1,
            "ask": 0,
            "deny": 0,
            "groups": {"file-rule-on-home-or-credential-location": 1},
            "default_mode": "not-set",
        },
    ]
    assert result["permissions.agent.widest_configured"]["value"] == "file-rule-on-home-or-credential-location"


@pytest.mark.happy
def test_read_claude_code_rules_explicit_utf8_encoding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    user = tmp_path / ".claude" / "settings.json"
    user.parent.mkdir(parents=True, exist_ok=True)
    user.write_bytes('{"note": "caf\u00e9", "permissions": {"allow": ["Read"]}}'.encode("utf-8"))
    orig_read_text = Path.read_text

    def strict_read_text(self: Path, encoding: str | None = None, errors: str | None = None) -> str:
        return orig_read_text(self, encoding="ascii" if encoding is None else encoding, errors=errors)

    monkeypatch.setattr(Path, "read_text", strict_read_text)
    result = read_claude_code_rules(managed_path=tmp_path / "missing.json", user_path=user)
    assert result["permissions.agent.widest_configured"]["value"] == "bare-tool-name"


@pytest.mark.unhappy
def test_read_claude_code_rules_unreadable_dropin_dir_is_unknown(tmp_path: Path) -> None:
    # Placing a regular file at managed-settings.d triggers OSError on iterdir().
    (tmp_path / "managed-settings.d").write_text("not a dir", encoding="utf-8")
    result = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
    )
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert result["permissions.agent.rule_sets"] == expected
    assert result["permissions.agent.widest_configured"] == expected


@pytest.mark.unhappy
def test_read_claude_code_rules_unreadable_dropin_file_marks_partial_unreadable(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    _write_json(managed, {"permissions": {"allow": ["Bash(git *)"]}})
    dropins = tmp_path / "managed-settings.d"
    dropins.mkdir()
    (dropins / "10-broken.json").write_text("{broken", encoding="utf-8")
    result = read_claude_code_rules(managed_path=managed, user_path=tmp_path / ".claude" / "settings.json")
    assert result["permissions.agent.rule_sets"]["value"] == [
        {
            "scope": "managed",
            "allow": 1,
            "ask": 0,
            "deny": 0,
            "groups": {"runs-other-commands": 1},
            "default_mode": "not-set",
        }
    ]
    assert result["permissions.agent.rule_sets"]["missing"] == ["not-looked-at", "unreadable"]
    assert without_evidence(result["permissions.agent.widest_configured"]) == {
        "value": "runs-other-commands",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at", "unreadable"],
    }


@pytest.mark.unhappy
def test_read_claude_code_rules_one_readable_one_unreadable(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    managed.write_text("{broken", encoding="utf-8")
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"permissions": {"allow": ["Read"]}})

    result = read_claude_code_rules(managed_path=managed, user_path=user)
    assert without_evidence(result["permissions.agent.rule_sets"]) == {
        "value": [
            {
                "scope": "user",
                "allow": 1,
                "ask": 0,
                "deny": 0,
                "groups": {"bare-tool-name": 1},
                "default_mode": "not-set",
            }
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at", "unreadable"],
    }
    assert without_evidence(result["permissions.agent.widest_configured"]) == {
        "value": "bare-tool-name",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at", "unreadable"],
    }


@pytest.mark.happy
def test_read_claude_code_rules_reads_projects_and_locals_in_caller_order(tmp_path: Path) -> None:
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"permissions": {"allow": ["Read"]}})
    proj_alpha = tmp_path / "repos" / "alpha-secret-name"
    proj_beta = tmp_path / "repos" / "beta-secret-name"
    proj_empty = tmp_path / "repos" / "gamma-empty"
    proj_empty.mkdir(parents=True)

    _write_json(
        proj_alpha / ".claude" / "settings.json",
        {
            "permissions": {
                "defaultMode": "acceptEdits",
                "allow": ["Bash(git *)", "Bash(find . -name x)", "Read(//synthetic/dev/)"],
                "deny": ["Bash(rm *)"],
            }
        },
    )
    _write_json(
        proj_alpha / ".claude" / "settings.local.json",
        {
            "permissions": {
                "allow": ["Bash(python3 *)", "Read(//synthetic/dev/**)"],
                "ask": ["Bash(curl *)"],
            }
        },
    )
    _write_json(
        proj_beta / ".claude" / "settings.local.json",
        {"permissions": {"allow": ["Bash(*)"], "defaultMode": "plan"}},
    )

    # Number projects in exact caller order (not sorted), deduplicating repeated entries by first appearance.
    result = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        home=Path("/synthetic/dev"),
        project_dirs=[proj_beta, proj_alpha, proj_empty, proj_beta],
    )
    assert result["permissions.agent.projects"] == {
        "value": {"known": 3, "read": 3},
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    assert without_evidence(result["permissions.agent.rule_sets"]) == {
        "value": [
            {
                "scope": "user",
                "allow": 1,
                "ask": 0,
                "deny": 0,
                "groups": {"bare-tool-name": 1},
                "default_mode": "not-set",
            },
            {
                "scope": "local",
                "project": "p1",
                "allow": 1,
                "ask": 0,
                "deny": 0,
                "groups": {"unrestricted-shell": 1},
                "default_mode": "plan",
            },
            {
                "scope": "project",
                "project": "p2",
                "allow": 3,
                "ask": 0,
                "deny": 1,
                "groups": {
                    "runs-other-commands": 1,
                    "ungrouped": 1,
                    "file-rule-on-home-or-credential-location": 1,
                },
                "default_mode": "accept-edits",
            },
            {
                "scope": "local",
                "project": "p2",
                "allow": 2,
                "ask": 1,
                "deny": 0,
                "groups": {
                    "interpreter-or-shell": 1,
                    "file-rule-on-home-or-credential-location": 1,
                },
                "default_mode": "not-set",
            },
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    assert without_evidence(result["permissions.agent.widest_configured"]) == {
        "value": "unrestricted-shell",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }

    # Passing alpha first numbers alpha as p1 and beta as p2.
    alpha_first = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        home=Path("/synthetic/dev"),
        project_dirs=[proj_alpha, proj_beta, proj_empty],
    )
    proj_scopes = [
        (entry["scope"], entry["project"])
        for entry in alpha_first["permissions.agent.rule_sets"]["value"]
        if "project" in entry
    ]
    assert proj_scopes == [("project", "p1"), ("local", "p1"), ("local", "p2")]

    # INV-A: no project path or rule text leaks into serialized output.
    dumped = json.dumps(without_evidence(result))
    assert "alpha-secret-name" not in dumped
    assert "beta-secret-name" not in dumped
    assert "gamma-empty" not in dumped
    assert str(tmp_path) not in dumped


@pytest.mark.happy
def test_read_claude_code_rules_wildcard_mcp_rule_is_whole_tool_server(tmp_path: Path) -> None:
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"permissions": {"allow": ["mcp__*"]}})
    result = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[],
    )
    assert result["permissions.agent.rule_sets"]["value"] == [
        {
            "scope": "user",
            "allow": 1,
            "ask": 0,
            "deny": 0,
            "groups": {"whole-tool-server": 1},
            "default_mode": "not-set",
        }
    ]
    assert result["permissions.agent.widest_configured"]["value"] == "whole-tool-server"


@pytest.mark.happy
def test_read_claude_code_rules_empty_project_list_is_complete(tmp_path: Path) -> None:
    result = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
    )
    assert result["permissions.agent.projects"] == {
        "value": {"known": 0, "read": 0},
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    assert result["permissions.agent.rule_sets"] == {
        "value": [],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    assert result["permissions.agent.widest_configured"] == {
        "value": "no-allow-rules",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }


@pytest.mark.unhappy
def test_read_claude_code_rules_partial_project_unreadable_updates_counts_and_missing(tmp_path: Path) -> None:
    proj_a = tmp_path / "repos" / "a-proj"
    proj_b = tmp_path / "repos" / "b-proj"
    _write_json(proj_a / ".claude" / "settings.json", {"permissions": {"allow": ["Bash(git *)"]}})
    (proj_a / ".claude" / "settings.local.json").write_text("{broken", encoding="utf-8")
    _write_json(proj_b / ".claude" / "settings.json", {"permissions": {"allow": ["Bash(python3 *)"]}})

    result = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[proj_a, proj_b],
    )
    assert result["permissions.agent.projects"] == {
        "value": {"known": 2, "read": 1},
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    assert without_evidence(result["permissions.agent.rule_sets"]) == {
        "value": [
            {
                "scope": "project",
                "project": "p1",
                "allow": 1,
                "ask": 0,
                "deny": 0,
                "groups": {"runs-other-commands": 1},
                "default_mode": "not-set",
            },
            {
                "scope": "project",
                "project": "p2",
                "allow": 1,
                "ask": 0,
                "deny": 0,
                "groups": {"interpreter-or-shell": 1},
                "default_mode": "not-set",
            },
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    assert without_evidence(result["permissions.agent.widest_configured"]) == {
        "value": "interpreter-or-shell",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }


@pytest.mark.unhappy
def test_read_claude_code_rules_all_projects_unreadable_and_no_other_sets(tmp_path: Path) -> None:
    proj_bad = tmp_path / "repos" / "bad-proj"
    proj_bad.parent.mkdir(parents=True)
    proj_bad.write_text("not a directory", encoding="utf-8")

    result = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[proj_bad],
    )
    assert result["permissions.agent.projects"] == {
        "value": {"known": 1, "read": 0},
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    expected_unknown = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert result["permissions.agent.rule_sets"] == expected_unknown
    assert result["permissions.agent.widest_configured"] == expected_unknown


@pytest.mark.unhappy
def test_read_claude_code_rules_managed_unreadable_keeps_projects_complete(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    managed.write_text("{broken", encoding="utf-8")
    proj = tmp_path / "repos" / "good-proj"
    _write_json(proj / ".claude" / "settings.json", {"permissions": {"allow": ["Read"]}})

    result = read_claude_code_rules(
        managed_path=managed,
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[proj],
    )
    assert result["permissions.agent.projects"] == {
        "value": {"known": 1, "read": 1},
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    assert result["permissions.agent.rule_sets"]["coverage"] == "partial"
    assert result["permissions.agent.rule_sets"]["missing"] == ["unreadable"]
    assert without_evidence(result["permissions.agent.widest_configured"]) == {
        "value": "bare-tool-name",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }


@pytest.mark.unhappy
def test_read_claude_code_rules_malformed_rule_is_ungrouped_and_keeps_reading(tmp_path: Path) -> None:
    user = tmp_path / ".claude" / "settings.json"
    _write_json(
        user,
        {
            "permissions": {
                "allow": ["Bash(git", "Bash(python3 *)", "mcp__docs__search", "Read(//**)"],
            }
        },
    )
    result = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[],
    )
    assert without_evidence(result["permissions.agent.rule_sets"]) == {
        "value": [
            {
                "scope": "user",
                "allow": 4,
                "ask": 0,
                "deny": 0,
                "groups": {
                    "ungrouped": 2,
                    "interpreter-or-shell": 1,
                    "file-rule-on-home-or-credential-location": 1,
                },
                "default_mode": "not-set",
            }
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    assert without_evidence(result["permissions.agent.widest_configured"]) == {
        "value": "interpreter-or-shell",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }


@pytest.mark.unhappy
def test_read_claude_code_rules_deeply_nested_file_is_unreadable(tmp_path: Path) -> None:
    user = tmp_path / ".claude" / "settings.json"
    user.parent.mkdir(parents=True, exist_ok=True)
    depth = 100_000
    user.write_text('{"permissions": ' + "[" * depth + "]" * depth + "}", encoding="utf-8")
    result = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[],
    )
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert result["permissions.agent.rule_sets"] == expected
    assert result["permissions.agent.widest_configured"] == expected


@pytest.mark.unhappy
def test_read_claude_code_rules_oversized_file_is_unreadable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    user = tmp_path / ".claude" / "settings.json"
    raw = '{"permissions": {"allow": ["Read"]}}'
    user.parent.mkdir(parents=True, exist_ok=True)
    user.write_text(raw, encoding="utf-8")

    monkeypatch.setattr(claude_code, "_MAX_SETTINGS_BYTES", len(raw))
    at_limit = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[],
    )
    assert at_limit["permissions.agent.widest_configured"]["value"] == "bare-tool-name"

    monkeypatch.setattr(claude_code, "_MAX_SETTINGS_BYTES", len(raw) - 1)
    over_limit = read_claude_code_rules(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[],
    )
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert over_limit["permissions.agent.rule_sets"] == expected
    assert over_limit["permissions.agent.widest_configured"] == expected


@pytest.mark.happy
def test_read_claude_code_rules_repeats_nothing_read_from_machine(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    proj = tmp_path / "repos" / "sentinel-project-dir"
    _write_json(
        proj / ".claude" / "settings.json",
        {
            "extraKeySentinel": "extraValSentinel",
            "permissions": {
                "defaultMode": "modeSentinelValue",
                "additionalDirectories": ["/synthetic/extraPermSentinel"],
                "allow": ["Bash(git status --ruleSentinel)", "Bash(brokenSentinel", "mcp__serverSentinel__tool"],
                "ask": ["Bash(askSentinel)"],
                "deny": ["Bash(denySentinel)"],
            },
        },
    )
    result = read_claude_code_rules(
        managed_path=tmp_path / "managedSentinel.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[proj],
    )
    captured = capsys.readouterr()
    combined = json.dumps(result) + captured.out + captured.err
    payload = json.dumps(without_evidence(result)) + captured.out + captured.err
    assert "sentinel-project-dir" not in payload
    assert "managedSentinel" not in payload
    for sentinel in (
        "extraKeySentinel",
        "extraValSentinel",
        "extraPermSentinel",
        "modeSentinelValue",
        "ruleSentinel",
        "brokenSentinel",
        "serverSentinel",
        "askSentinel",
        "denySentinel",
        str(tmp_path),
    ):
        assert sentinel not in combined


@pytest.mark.happy
def test_read_claude_code_rules_streams_past_env_token_and_classifies_rules_without_buffering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    token_value = "".join(["sk", "-ant-synthetic-", "0" * 32])
    payload_base = {
        "permissions": {
            "defaultMode": "acceptEdits",
            "allow": [
                "Bash(sudo *)",
                "Bash(bash --rcfile x -c *)",
                "Bash(bash -o posix -c *)",
                "Bash(git status)",
            ],
            "ask": ["Bash(rm *)"],
            "deny": ["Bash(curl *)"],
        }
    }
    payload_with_env = {
        "env": {
            "ANTHROPIC_AUTH_TOKEN": token_value,
            "OTHER_SECRET": "x" * 16_384,
        },
        **payload_base,
    }
    plain_path = tmp_path / "plain.json"
    env_path = tmp_path / "with_env.json"
    _write_json(plain_path, payload_base)
    _write_json(env_path, payload_with_env)

    orig_fdopen = os.fdopen
    fdopen_bufferings: list[int] = []

    def spy_fdopen(fd: int, mode: str = "r", buffering: int = -1, *args: object, **kwargs: object) -> object:
        fdopen_bufferings.append(buffering)
        return orig_fdopen(fd, mode, buffering, *args, **kwargs)

    def forbid_read_text(self: Path, *args: object, **kwargs: object) -> str:
        raise AssertionError("claude_code must stream via _json_stream, not Path.read_text")

    def forbid_json_loads(*args: object, **kwargs: object) -> object:
        raise AssertionError("claude_code must stream via _json_stream, not json.loads")

    def forbid_group_allow_rule(*args: object, **kwargs: object) -> str:
        raise AssertionError("claude_code must classify via _rule_stream, not rules.group_allow_rule")

    monkeypatch.setattr(os, "fdopen", spy_fdopen)
    monkeypatch.setattr(Path, "read_text", forbid_read_text)
    monkeypatch.setattr(json, "loads", forbid_json_loads)
    monkeypatch.setattr(rules, "group_allow_rule", forbid_group_allow_rule)
    monkeypatch.delattr(claude_code, "group_allow_rule", raising=False)

    res_plain = read_claude_code_rules(managed_path=None, user_path=plain_path, project_dirs=[])
    res_env = read_claude_code_rules(managed_path=None, user_path=env_path, project_dirs=[])

    assert without_evidence(res_env) == without_evidence(res_plain)
    assert fdopen_bufferings == [0, 0]
    assert res_env["permissions.agent.rule_sets"]["value"] == [
        {
            "scope": "user",
            "allow": 4,
            "ask": 1,
            "deny": 1,
            "groups": {
                "destructive-privileged-or-network": 1,
                "unrestricted-shell": 2,
                "narrow": 1,
            },
            "default_mode": "accept-edits",
        }
    ]
    assert res_env["permissions.agent.widest_configured"]["value"] == "unrestricted-shell"
    captured = capsys.readouterr()
    combined = json.dumps(res_env) + captured.out + captured.err
    assert token_value not in combined
    assert "ANTHROPIC_AUTH_TOKEN" not in combined
    assert "rcfile" not in combined


@pytest.mark.unhappy
def test_read_claude_code_rules_deeply_nested_unknown_key_and_trailing_tokens_are_unreadable(tmp_path: Path) -> None:
    nested = tmp_path / "nested_env.json"
    depth = 100
    body = '{"env": ' + "[" * depth + "]" * depth + ', "permissions": {"allow": ["Read"]}}'
    nested.write_text(body, encoding="utf-8")
    res_nested = read_claude_code_rules(managed_path=None, user_path=nested, project_dirs=[])
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert res_nested["permissions.agent.rule_sets"] == expected
    assert res_nested["permissions.agent.widest_configured"] == expected

    trailing = tmp_path / "trailing.json"
    trailing.write_text('{"permissions": {"allow": ["Read"]}} trailing', encoding="utf-8")
    res_trailing = read_claude_code_rules(managed_path=None, user_path=trailing, project_dirs=[])
    assert res_trailing["permissions.agent.rule_sets"] == expected
    assert res_trailing["permissions.agent.widest_configured"] == expected


@pytest.mark.happy
def test_read_claude_code_rules_duplicate_keys_last_wins(tmp_path: Path) -> None:
    user = tmp_path / ".claude" / "settings.json"
    user.parent.mkdir(parents=True, exist_ok=True)
    user.write_text(
        '{"permissions": {"allow": ["Bash(*)"], "defaultMode": "auto"}, '
        '"permissions": {"allow": ["Read"], "allow": ["Bash(git status)"], '
        '"ask": ["Bash(rm *)"], "ask": [], "deny": ["Bash(a)"], "deny": ["Bash(b)", "Bash(b)"], '
        '"defaultMode": "plan"}}',
        encoding="utf-8",
    )
    result = read_claude_code_rules(managed_path=None, user_path=user, project_dirs=[])
    assert result["permissions.agent.rule_sets"]["value"] == [
        {
            "scope": "user",
            "allow": 1,
            "ask": 0,
            "deny": 1,
            "groups": {"narrow": 1},
            "default_mode": "plan",
        }
    ]


@pytest.mark.happy
def test_read_claude_code_rules_managed_path_none_opens_no_managed_files_and_records_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"permissions": {"allow": ["Bash(git status)"]}})

    def forbid_iterdir(self: Path):
        raise AssertionError(f"unexpected iterdir on {self}")

    monkeypatch.setattr(Path, "iterdir", forbid_iterdir)

    result = read_claude_code_rules(managed_path=None, user_path=user, project_dirs=[])
    assert result["permissions.agent.projects"] == {
        "value": {"known": 0, "read": 0},
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    assert without_evidence(result["permissions.agent.rule_sets"]) == {
        "value": [
            {"scope": "user", "allow": 1, "ask": 0, "deny": 0, "groups": {"narrow": 1}, "default_mode": "not-set"}
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    assert without_evidence(result["permissions.agent.widest_configured"]) == {
        "value": "narrow-rules-only",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }

    # Both managed_path=None and project_dirs=None -> single deduplicated "not-looked-at"
    both_none = read_claude_code_rules(managed_path=None, user_path=tmp_path / "absent.json")
    assert both_none["permissions.agent.rule_sets"]["missing"] == ["not-looked-at"]
    assert both_none["permissions.agent.widest_configured"]["missing"] == ["not-looked-at"]


@pytest.mark.unhappy
def test_read_claude_code_rules_rejects_non_path_arguments(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match=r"^managed_path must be a Path or None$"):
        read_claude_code_rules(managed_path="not-a-path", user_path=tmp_path / "u.json")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^user_path must be a Path$"):
        read_claude_code_rules(managed_path=tmp_path / "m.json", user_path="not-a-path")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^home must be a Path or None$"):
        read_claude_code_rules(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            home="/synthetic/dev",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match=r"^project_dirs must be a sequence of Path instances or None$"):
        read_claude_code_rules(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            project_dirs="/synthetic/project",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match=r"^project_dirs must be a sequence of Path instances or None$"):
        read_claude_code_rules(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            project_dirs=[tmp_path, "not-a-path"],  # type: ignore[list-item]
        )
    with pytest.raises(TypeError, match=r"^project_dirs must be a sequence of Path instances or None$"):
        read_claude_code_rules(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            project_dirs=123,  # type: ignore[arg-type]
        )

"""Tests for vigil.readers.claude_code (managed and user settings rule reader)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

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
    assert set(result) == {"permissions.agent.rule_sets", "permissions.agent.widest_configured"}
    assert result["permissions.agent.rule_sets"] == {
        "value": [],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["no-reader"],
    }
    assert result["permissions.agent.widest_configured"] == {
        "value": "no-allow-rules",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["no-reader"],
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

    assert rule_sets == {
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
        "missing": ["no-reader"],
    }
    assert widest == {
        "value": "interpreter-or-shell",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["no-reader"],
    }
    for entry in rule_sets["value"]:
        assert "project" not in entry
        assert sum(entry["groups"].values()) == entry["allow"]
        assert in_vocabulary("rule scope", entry["scope"])
        assert in_vocabulary("rule-set default_mode", entry["default_mode"])

    # INV-A: serialized output contains no rule text, no paths, and no server names.
    dumped = json.dumps(result)
    assert "unique-marker" not in dumped
    assert "python3" not in dumped
    assert "mcp__docs" not in dumped
    assert str(tmp_path) not in dumped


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
        ["not", "an", "object"],
        {"permissions": "not-a-dict"},
        {"permissions": {"allow": "not-a-list"}},
        {"permissions": {"allow": [123]}},
        {"permissions": {"ask": {"bad": True}}},
        {"permissions": {"deny": [None]}},
        {"permissions": {"defaultMode": 42}},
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
    assert result["permissions.agent.rule_sets"] == {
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
        "missing": ["no-reader"],
    }
    assert result["permissions.agent.widest_configured"] == {
        "value": "interpreter-or-shell",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["no-reader"],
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
    assert result["permissions.agent.rule_sets"]["missing"] == ["no-reader", "unreadable"]
    assert result["permissions.agent.widest_configured"] == {
        "value": "runs-other-commands",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["no-reader", "unreadable"],
    }


@pytest.mark.unhappy
def test_read_claude_code_rules_one_readable_one_unreadable(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    managed.write_text("{broken", encoding="utf-8")
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"permissions": {"allow": ["Read"]}})

    result = read_claude_code_rules(managed_path=managed, user_path=user)
    assert result["permissions.agent.rule_sets"] == {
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
        "missing": ["no-reader", "unreadable"],
    }
    assert result["permissions.agent.widest_configured"] == {
        "value": "bare-tool-name",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["no-reader", "unreadable"],
    }


@pytest.mark.unhappy
def test_read_claude_code_rules_rejects_non_path_arguments(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match=r"^managed_path and user_path must be Path instances$"):
        read_claude_code_rules(managed_path="not-a-path", user_path=tmp_path / "u.json")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^managed_path and user_path must be Path instances$"):
        read_claude_code_rules(managed_path=tmp_path / "m.json", user_path="not-a-path")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^home must be a Path or None$"):
        read_claude_code_rules(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            home="/synthetic/dev",  # type: ignore[arg-type]
        )

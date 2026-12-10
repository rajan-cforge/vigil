from __future__ import annotations

import json

import pytest

_PREFIX = "permissions.agent."
_USER = ".cursor/cli-config.json"
_PROJECT = ".cursor/cli.json"


def _write(root, name, document):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
    return path


@pytest.mark.happy
def test_read_cursor_cli_reads_both_scopes_with_reduced_shapes(tmp_path):
    from vigil.readers.cursor_cli import read_cursor_cli

    first, second = tmp_path / "z-first", tmp_path / "a-second"
    _write(
        tmp_path,
        _USER,
        {
            "approvalMode": "allowlist",
            "sandbox": {"mode": "enabled", "networkAccess": "disabled"},
            "permissions": {
                "allow": [
                    "Shell(git invented-private-value*)",
                    "Shell(git invented-private-value*)",
                    "Read(~/.ssh/invented-private-file)",
                    "WebFetch(invented-private-host)",
                    "Mcp(invented-private-server:*)",
                    "invented-private-tool",
                ],
                "deny": ["Write(invented-private-location)"],
            },
            "invented-private-key": "invented-private-token",
        },
    )
    _write(
        first,
        _PROJECT,
        {
            "approvalMode": "auto-review",
            "sandbox": {"mode": "disabled", "networkAccess": "enabled"},
            "permissions": {"allow": ["Shell(*)", "Shell(invented-private-program)"], "deny": []},
        },
    )
    _write(second, _PROJECT, {"approvalMode": "unrestricted", "permissions": {"allow": [], "deny": []}})
    answers = read_cursor_cli(home=tmp_path, project_dirs=(first, second, first))
    assert answers[_PREFIX + "starting_mode"]["value"] == "bypass"
    assert answers[_PREFIX + "sandbox"]["value"] == "some-sessions"
    assert answers[_PREFIX + "sandbox_network"]["value"] == "blocked"
    assert answers[_PREFIX + "widest_configured"]["value"] == "unrestricted-shell"
    rules = answers[_PREFIX + "rule_sets"]
    assert rules["strength"] == "likely"
    user, project_one, project_two = rules["value"]
    assert user["default_mode"] == "manual"
    assert [project_one["project"], project_two["project"]] == ["p1", "p2"]
    assert [project_one["default_mode"], project_two["default_mode"]] == ["auto", "bypass"]
    assert user["allow"] == 5
    assert user["deny"] == 1
    assert user["groups"]["file-rule-on-home-or-credential-location"] == 1
    assert user["groups"]["whole-tool-server"] == 1
    assert {"list": "allow", "tool": "shell", "program": "git", "wide": "yes", "count": 1} in user["rule_shapes"]
    assert {"list": "deny", "tool": "file", "wide": "no", "count": 1} in user["rule_shapes"]
    assert {"list": "allow", "tool": "shell", "program": "[other]", "wide": "no", "count": 1} in project_one[
        "rule_shapes"
    ]
    assert "invented-private" not in json.dumps(answers)
    assert str(tmp_path) not in json.dumps(answers)


@pytest.mark.happy
def test_read_cursor_cli_reports_allowed_network_and_explicit_empty_rules(tmp_path):
    from vigil.readers.cursor_cli import read_cursor_cli

    _write(
        tmp_path,
        _USER,
        {
            "approvalMode": "allowlist",
            "sandbox": {"mode": "enabled", "networkAccess": "enabled"},
            "permissions": {"allow": [], "deny": []},
        },
    )
    answers = read_cursor_cli(home=tmp_path, project_dirs=(tmp_path / "missing",))
    assert answers[_PREFIX + "starting_mode"]["value"] == "manual"
    assert answers[_PREFIX + "sandbox"]["value"] == "on"
    assert answers[_PREFIX + "sandbox_network"]["value"] == "allowed"
    assert answers[_PREFIX + "widest_configured"]["value"] == "no-allow-rules"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "document",
    ["{", "[]", '{"value": 0, "value": 1}', "[" * 70 + "]" * 70, " " * (1024 * 1024 + 1)],
)
def test_read_cursor_cli_unreadable_documents(tmp_path, document):
    from vigil.readers.cursor_cli import read_cursor_cli

    _write(tmp_path, _USER, document)
    assert all(
        answer == {"value": None, "strength": "unknown", "reason": "unreadable"}
        for answer in read_cursor_cli(home=tmp_path, project_dirs=()).values()
    )


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("settings", "field"),
    [
        ({"approvalMode": None}, "starting_mode"),
        ({"approvalMode": True}, "starting_mode"),
        ({"sandbox": 1}, "sandbox"),
        ({"sandbox": {"mode": []}}, "sandbox"),
        ({"sandbox": {"networkAccess": {}}}, "sandbox_network"),
        ({"permissions": "wrong"}, "rule_sets"),
        ({"permissions": {"allow": {}}}, "rule_sets"),
        ({"permissions": {"deny": [True]}}, "rule_sets"),
        ({"permissions": {"deny": [" "]}}, "rule_sets"),
    ],
)
def test_read_cursor_cli_wrong_types_are_unreadable(tmp_path, settings, field):
    from vigil.readers.cursor_cli import read_cursor_cli

    _write(tmp_path, _USER, settings)
    answer = read_cursor_cli(home=tmp_path, project_dirs=())[_PREFIX + field]
    assert answer["strength"] == "unknown"
    assert answer["reason"] == "unreadable"


@pytest.mark.unhappy
def test_read_cursor_cli_marks_missing_skipped_and_unrecognized_settings(tmp_path):
    from vigil.readers.cursor_cli import read_cursor_cli

    missing = read_cursor_cli(home=tmp_path)
    assert missing[_PREFIX + "starting_mode"]["reason"] == "not-looked-at"
    _write(
        tmp_path,
        _USER,
        {"approvalMode": "invented-private-mode", "sandbox": {"mode": "disabled", "networkAccess": "enabled"}},
    )
    unknown = read_cursor_cli(home=tmp_path, project_dirs=())
    assert unknown[_PREFIX + "starting_mode"]["reason"] == "undocumented-by-vendor"
    assert unknown[_PREFIX + "sandbox"]["value"] == "off"
    assert unknown[_PREFIX + "sandbox_network"]["reason"] == "cannot-be-known-from-disk"
    assert "invented-private" not in json.dumps(unknown)
    (tmp_path / _USER).unlink()
    (tmp_path / _USER).symlink_to(_write(tmp_path, "unlisted.json", {"approvalMode": "unrestricted"}))
    assert read_cursor_cli(home=tmp_path, project_dirs=())[_PREFIX + "starting_mode"]["reason"] == "not-looked-at"


@pytest.mark.unhappy
def test_read_cursor_cli_keeps_unreadable_and_unspecified_scope_gaps(tmp_path):
    from vigil.readers.cursor_cli import read_cursor_cli

    project = tmp_path / "project"
    _write(
        tmp_path,
        _USER,
        {
            "approvalMode": "allowlist",
            "sandbox": {"mode": "enabled", "networkAccess": "allowlist"},
            "permissions": {"allow": ["Shell(*)"]},
        },
    )
    _write(project, _PROJECT, "{")
    answers = read_cursor_cli(home=tmp_path, project_dirs=(project,))
    assert answers[_PREFIX + "rule_sets"]["value"][0]["allow"] == 1
    assert answers[_PREFIX + "rule_sets"]["missing"] == [
        "held-in-vendor-account",
        "undocumented-by-vendor",
        "unreadable",
    ]
    assert answers[_PREFIX + "sandbox_network"]["reason"] == "unreadable"
    assert "not-looked-at" in read_cursor_cli(home=tmp_path)[_PREFIX + "starting_mode"]["missing"]


@pytest.mark.unhappy
def test_read_cursor_cli_does_not_equate_restricted_egress_with_blocked(tmp_path):
    from vigil.readers.cursor_cli import read_cursor_cli

    _write(tmp_path, _USER, {"sandbox": {"mode": "enabled", "networkAccess": "allowlist"}})
    assert read_cursor_cli(home=tmp_path, project_dirs=())[_PREFIX + "sandbox_network"]["reason"] == (
        "cannot-be-known-from-disk"
    )


@pytest.mark.unhappy
def test_read_cursor_cli_does_not_infer_empty_allowlist_from_missing_scope(tmp_path):
    from vigil.readers.cursor_cli import read_cursor_cli

    project = tmp_path / "project"
    _write(tmp_path, _USER, {"permissions": {}})
    _write(project, _PROJECT, {"approvalMode": "allowlist", "permissions": {"deny": []}})
    answers = read_cursor_cli(home=tmp_path, project_dirs=(project,))
    assert answers[_PREFIX + "widest_configured"]["reason"] == "undocumented-by-vendor"
    assert "undocumented-by-vendor" in answers[_PREFIX + "starting_mode"]["missing"]


@pytest.mark.happy
def test_read_cursor_cli_reduced_shapes_pass_the_record_writer(tmp_path):
    from tests.record.test_record_write import _agent, _lines, _machine, _scan_fields
    from vigil.readers.cursor_cli import read_cursor_cli
    from vigil.record import write_record

    _write(
        tmp_path,
        _USER,
        {
            "approvalMode": "allowlist",
            "sandbox": {"mode": "enabled", "networkAccess": "disabled"},
            "permissions": {"allow": ["Shell(*)", "Mcp(invented-private-server:*)"], "deny": []},
        },
    )
    uid, entry, fields = _agent(1)
    fields["run.instances"] = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    fields.update(read_cursor_cli(home=tmp_path, project_dirs=()))
    path = write_record(_machine((uid, entry, fields)), _scan_fields(), {uid: fields}, tmp_path)
    scan, record = _lines(path)
    assert scan["item_refused"] == []
    assert record["permissions"]["agent"]["starting_mode"]["value"] == "manual"
    assert "invented-private-server" not in repr(record)

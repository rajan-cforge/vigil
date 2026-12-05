"""Tests for vigil.readers.claude_code_modes (managed_settings, bypass, and sandbox)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.readers.evidence_helpers import without_evidence
from vigil.readers import claude_code_modes
from vigil.readers.claude_code_modes import (
    MANAGED_SETTINGS_PATH,
    REMOTE_SETTINGS_RELPATH,
    USER_SETTINGS_RELPATH,
    default_claude_code_mode_paths,
    read_claude_code_modes,
)
from vigil.record.vocab import in_vocabulary


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.happy
def test_default_claude_code_mode_paths_returns_documented_paths(tmp_path: Path) -> None:
    managed, user, remote = default_claude_code_mode_paths(tmp_path)
    assert managed == MANAGED_SETTINGS_PATH
    assert managed == Path("/Library/Application Support/ClaudeCode/managed-settings.json")
    assert user == tmp_path / USER_SETTINGS_RELPATH
    assert user == tmp_path / ".claude" / "settings.json"
    assert remote == tmp_path / REMOTE_SETTINGS_RELPATH
    assert remote == tmp_path / ".claude" / "remote-settings.json"


@pytest.mark.unhappy
def test_default_claude_code_mode_paths_rejects_non_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_claude_code_mode_paths("synthetic-home")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_claude_code_modes_unmanaged_defaults_record_vendor_and_mdm_gaps(tmp_path: Path) -> None:
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"skipDangerousModePermissionPrompt": True})
    result = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert without_evidence(result) == {
        "permissions.agent.managed_settings": {
            "value": "no",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account", "not-looked-at"],
        },
        "permissions.agent.sandbox": {
            "value": "off",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["not-looked-at"],
        },
        "permissions.agent.bypass_available": {
            "value": "yes",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["not-looked-at"],
        },
        "permissions.agent.bypass_previously_accepted": {
            "value": "yes",
            "strength": "exact",
            "basis": ["settings-file"],
        },
    }
    assert in_vocabulary("yes/no answers", result["permissions.agent.managed_settings"]["value"])
    assert in_vocabulary("permissions.agent.sandbox", result["permissions.agent.sandbox"]["value"])
    assert in_vocabulary("yes/no answers", result["permissions.agent.bypass_available"]["value"])
    assert in_vocabulary("yes/no answers", result["permissions.agent.bypass_previously_accepted"]["value"])


@pytest.mark.happy
def test_read_claude_code_modes_missing_user_and_omitted_optional_paths(tmp_path: Path) -> None:
    result = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
    )
    assert result["permissions.agent.managed_settings"] == {
        "value": "no",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account", "not-looked-at"],
    }
    assert without_evidence(result["permissions.agent.sandbox"]) == {
        "value": "off",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    assert without_evidence(result["permissions.agent.bypass_available"]) == {
        "value": "yes",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    assert without_evidence(result["permissions.agent.bypass_previously_accepted"]) == {
        "value": "no",
        "strength": "exact",
        "basis": ["settings-file"],
    }

    user_on = tmp_path / ".claude" / "settings-on.json"
    _write_json(user_on, {"sandbox": {"enabled": True}})
    res_on = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user_on,
    )
    assert without_evidence(res_on["permissions.agent.sandbox"]) == {
        "value": "on",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }


@pytest.mark.happy
def test_read_claude_code_modes_managed_dropins_and_user_precedence(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    dropins = tmp_path / "managed-settings.d"
    _write_json(
        managed,
        {
            "permissions": {"disableBypassPermissionsMode": "allow", "allow": ["Bash(*)"]},
            "sandbox": {"enabled": False, "autoAllowBashIfSandboxed": True},
        },
    )
    _write_json(
        dropins / "10-lock.json",
        {
            "permissions": {"disableBypassPermissionsMode": "disable"},
            "sandbox": {"enabled": True},
        },
    )
    _write_json(dropins / "20-extra.json", {"other": 1})
    (dropins / ".hidden.json").write_text("{corrupt-ignored", encoding="utf-8")
    (dropins / "notes.txt").write_text("ignored", encoding="utf-8")

    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"skipDangerousModePermissionPrompt": False, "sandbox": {"enabled": False}})
    proj = tmp_path / "repo"
    _write_json(proj / ".claude" / "settings.local.json", {"sandbox": {"enabled": False}})

    result = read_claude_code_modes(
        managed_path=managed,
        user_path=user,
        project_dirs=[proj],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert without_evidence(result) == {
        "permissions.agent.managed_settings": {
            "value": "yes",
            "strength": "exact",
            "basis": ["settings-file"],
        },
        "permissions.agent.sandbox": {
            "value": "on",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["not-looked-at"],
        },
        "permissions.agent.bypass_available": {
            "value": "no",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["not-looked-at"],
        },
        "permissions.agent.bypass_previously_accepted": {
            "value": "no",
            "strength": "exact",
            "basis": ["settings-file"],
        },
    }

    # Drop-in alone (without base managed-settings.json) still activates managed settings.
    dropin_only_dir = tmp_path / "dropin-only" / "managed-settings.d"
    _write_json(dropin_only_dir / "10.json", {"sandbox": {"enabled": True}})
    dropin_only = read_claude_code_modes(
        managed_path=tmp_path / "dropin-only" / "managed-settings.json",
        user_path=user,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert dropin_only["permissions.agent.managed_settings"]["value"] == "yes"
    assert dropin_only["permissions.agent.sandbox"]["value"] == "on"

    # Managed sandbox object without an `enabled` key does not override user sandbox.enabled=True.
    managed_no_enabled = tmp_path / "no-enabled" / "managed-settings.json"
    _write_json(managed_no_enabled, {"sandbox": {"autoAllowBashIfSandboxed": True}})
    user_sb_on = tmp_path / "no-enabled" / "user-settings.json"
    _write_json(user_sb_on, {"sandbox": {"enabled": True}})
    keep_user_sb = read_claude_code_modes(
        managed_path=managed_no_enabled,
        user_path=user_sb_on,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert keep_user_sb["permissions.agent.sandbox"]["value"] == "on"


@pytest.mark.happy
def test_read_claude_code_modes_remote_managed_outranks_mdm_and_local_managed(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    _write_json(managed, {"permissions": {"disableBypassPermissionsMode": "disable"}, "sandbox": {"enabled": True}})
    remote = tmp_path / ".claude" / "remote-settings.json"
    _write_json(remote, {"sandbox": {"enabled": False}})

    result = read_claude_code_modes(
        managed_path=managed,
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=remote,
    )
    assert result["permissions.agent.managed_settings"] == {
        "value": "yes",
        "strength": "exact",
        "basis": ["settings-file"],
    }
    assert without_evidence(result["permissions.agent.sandbox"]) == {
        "value": "off",
        "strength": "exact",
        "basis": ["settings-file"],
    }
    assert without_evidence(result["permissions.agent.bypass_available"]) == {
        "value": "yes",
        "strength": "exact",
        "basis": ["settings-file"],
    }

    _write_json(remote, {"permissions": {"disableBypassPermissionsMode": "disable"}})
    remote_disables = read_claude_code_modes(
        managed_path=managed,
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=remote,
    )
    assert without_evidence(remote_disables["permissions.agent.bypass_available"]) == {
        "value": "no",
        "strength": "exact",
        "basis": ["settings-file"],
    }


@pytest.mark.happy
def test_read_claude_code_modes_sandbox_on_and_some_sessions_across_projects(tmp_path: Path) -> None:
    remote = tmp_path / ".claude" / "remote-settings.json"
    _write_json(remote, {"otherPolicy": True})
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"sandbox": {"enabled": False}})
    proj_a = tmp_path / "repo-a"
    proj_b = tmp_path / "repo-b"
    _write_json(proj_a / ".claude" / "settings.json", {"sandbox": {"enabled": True}})
    _write_json(proj_b / ".claude" / "settings.json", {"sandbox": {"enabled": True}})
    _write_json(proj_b / ".claude" / "settings.local.json", {"sandbox": {"enabled": False}})

    mixed = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[proj_a, proj_b, proj_a],
        remote_managed_path=remote,
    )
    assert without_evidence(mixed["permissions.agent.sandbox"]) == {
        "value": "some-sessions",
        "strength": "exact",
        "basis": ["settings-file"],
    }

    _write_json(user, {"sandbox": {"enabled": True}})
    _write_json(proj_b / ".claude" / "settings.local.json", {"sandbox": {"enabled": True}})
    all_on = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[proj_a, proj_b],
        remote_managed_path=remote,
    )
    assert without_evidence(all_on["permissions.agent.sandbox"]) == {
        "value": "on",
        "strength": "exact",
        "basis": ["settings-file"],
    }

    proj_bad = tmp_path / "repo-unreadable"
    (proj_bad / ".claude").mkdir(parents=True)
    (proj_bad / ".claude" / "settings.local.json").write_text("{broken", encoding="utf-8")
    _write_json(user, {"sandbox": {"enabled": False}})
    mixed_with_gap = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[proj_bad, proj_a],
        remote_managed_path=remote,
    )
    assert without_evidence(mixed_with_gap["permissions.agent.sandbox"]) == {
        "value": "some-sessions",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    mixed_with_two_gaps = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[proj_bad, proj_a],
        remote_managed_path=tmp_path / ".claude" / "no-remote.json",
    )
    assert without_evidence(mixed_with_two_gaps["permissions.agent.sandbox"]) == {
        "value": "some-sessions",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["unreadable", "not-looked-at"],
    }

    # Local settings override project settings back to user default; empty settings inherit base.
    _write_json(proj_b / ".claude" / "settings.local.json", {"sandbox": {"enabled": False}})
    proj_empty = tmp_path / "repo-empty"
    _write_json(proj_empty / ".claude" / "settings.json", {})
    _write_json(proj_empty / ".claude" / "settings.local.json", {})
    local_override_off = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[proj_b, proj_empty],
        remote_managed_path=remote,
    )
    assert without_evidence(local_override_off["permissions.agent.sandbox"]) == {
        "value": "off",
        "strength": "exact",
        "basis": ["settings-file"],
    }

    # Local-only override (no project settings.json) turns sandbox into some-sessions.
    proj_local_only = tmp_path / "repo-local-only"
    _write_json(proj_local_only / ".claude" / "settings.local.json", {"sandbox": {"enabled": True}})
    local_only_mixed = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[proj_local_only],
        remote_managed_path=remote,
    )
    assert local_only_mixed["permissions.agent.sandbox"]["value"] == "some-sessions"


@pytest.mark.happy
def test_read_claude_code_modes_user_disable_bypass_and_empty_managed_file(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    _write_json(managed, {})
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"permissions": {"disableBypassPermissionsMode": "disable"}})
    result = read_claude_code_modes(
        managed_path=managed,
        user_path=user,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert result["permissions.agent.managed_settings"] == {
        "value": "no",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account", "not-looked-at"],
    }
    assert without_evidence(result["permissions.agent.bypass_available"]) == {
        "value": "no",
        "strength": "exact",
        "basis": ["settings-file"],
    }


@pytest.mark.happy
def test_read_claude_code_modes_skips_credentials_and_repeats_nothing_from_machine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    user = tmp_path / ".claude" / "settings.json"
    sentinel_marker = "INVENTED_FIXTURE_MARKER_999"
    long_key = "k" * 65
    long_escape_key = "a" * 62 + "\\n" + "b"
    long_mode = "x" * 32
    _write_json(
        user,
        {
            "env": {
                "FIXTURE_ITEM": sentinel_marker,
                "z": "y",
                "ESCAPED": 'a\\"b\\n\\u0041\\t\\/\\b\\f\\r',
                "NUMS": [-1, 0, 9, 3.14e-2, True, False, None, [], {}],
            },
            "maxnum": int("9" * 64),
            long_key: "skipped-long-key-value",
            long_escape_key: "skipped-escape-key-value",
            "permissions": {
                "allow": [f"Bash(echo {sentinel_marker})"],
                "disableBypassPermissionsMode": long_mode,
            },
            "sandbox": {"enabled": True, "extra": {"nested": [1, 2, 3]}},
            "skipDangerousModePermissionPrompt": True,
        },
    )

    real_loads = json.loads

    def guarded_loads(s: object, *args: object, **kwargs: object) -> object:
        assert sentinel_marker not in str(s)
        assert "skipped-long-key-value" not in str(s)
        assert "skipped-escape-key-value" not in str(s)
        assert long_key not in str(s)
        assert s not in (b'"y"', b'"z"')
        return real_loads(s, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(json, "loads", guarded_loads)

    real_fdopen = os.fdopen
    fdopen_bufferings: list[int] = []

    def spy_fdopen(fd: int, mode: str = "r", buffering: int = -1, *args: object, **kwargs: object) -> object:
        fdopen_bufferings.append(buffering)
        return real_fdopen(fd, mode, buffering, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "fdopen", spy_fdopen)

    result = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert fdopen_bufferings == [0]
    assert result["permissions.agent.sandbox"]["value"] == "on"
    assert result["permissions.agent.bypass_available"]["value"] == "yes"
    assert result["permissions.agent.bypass_previously_accepted"]["value"] == "yes"

    # Valid JSON \uXXXX escapes in both keys and skipped string values, and exact mode-string/depth bounds.
    escaped_user = tmp_path / ".claude" / "escaped-settings.json"
    escaped_user.write_bytes(
        b'{"\\u0073andbox": {"enabled": true}, "permissions": {"disableBypassPermissionsMode": "disable",'
        b' "ok": {"d": 1}}, "note": "\\u0041\\n\\t\\"\\\\/\\b\\f\\r", "arr": [[1]], "obj": {"k": {"v": 1}}}'
    )
    monkeypatch.setattr(claude_code_modes, "_MAX_MODE_STR_BYTES", len("disable"))
    monkeypatch.setattr(claude_code_modes, "_MAX_JSON_DEPTH", 3)
    escaped_res = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=escaped_user,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert escaped_res["permissions.agent.sandbox"]["value"] == "on"
    assert escaped_res["permissions.agent.bypass_available"]["value"] == "no"

    too_deep_sub = tmp_path / ".claude" / "deep-sub.json"
    too_deep_sub.write_bytes(b'{"permissions": {"x": {"y": {"z": 1}}}}')
    assert (
        read_claude_code_modes(
            managed_path=tmp_path / "managed-settings.json",
            user_path=too_deep_sub,
            project_dirs=[],
            remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        )["permissions.agent.sandbox"]["reason"]
        == "unreadable"
    )
    too_deep_arr = tmp_path / ".claude" / "deep-arr.json"
    too_deep_arr.write_bytes(b'{"a": [[[1]]]}')
    assert (
        read_claude_code_modes(
            managed_path=tmp_path / "managed-settings.json",
            user_path=too_deep_arr,
            project_dirs=[],
            remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        )["permissions.agent.sandbox"]["reason"]
        == "unreadable"
    )
    too_deep_obj = tmp_path / ".claude" / "deep-obj.json"
    too_deep_obj.write_bytes(b'{"a": {"b": {"c": {"d": 1}}}}')
    assert (
        read_claude_code_modes(
            managed_path=tmp_path / "managed-settings.json",
            user_path=too_deep_obj,
            project_dirs=[],
            remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        )["permissions.agent.sandbox"]["reason"]
        == "unreadable"
    )

    captured = capsys.readouterr()
    combined = json.dumps(result) + captured.out + captured.err
    for sentinel in (sentinel_marker, long_key, long_mode, "FIXTURE_ITEM", str(tmp_path)):
        assert sentinel not in combined


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\xff\xfe",
        b"{broken",
        b"[]",
        b"42",
        b"true",
        b'"str"',
        b"null",
        b'{"a": 1} trailing',
        b'{"a": "unterminated',
        b'{"a": "bad\x01ctrl"}',
        b'{"a": "\\q"}',
        b'{"a": "\\u12"}',
        b'{"a": "\\uZZZZ"}',
        b'{"a": 01}',
        b'{"a": :}',
        b'{"a": ' + b"1" * 65 + b"}",
        b'{"a": trux}',
        b'{"a": truee}',
        b'{"a": [1,]}',
        b'{"a": 1,}',
        b'{"a" 1}',
        b'{"a": [1 2]}',
        b'{"a": }',
        b'{"a": "' + b"a" * 80 + b"\\",
        b'{"permissions": 42}',
        b'{"permissions": true}',
        b'{"permissions": "str"}',
        b'{"permissions": []}',
        b'{"permissions": null}',
        b'{"permissions": {"disableBypassPermissionsMode": 42}}',
        b'{"permissions": {"disableBypassPermissionsMode": true}}',
        b'{"permissions": {"disableBypassPermissionsMode": []}}',
        b'{"permissions": {"disableBypassPermissionsMode": {}}}',
        b'{"permissions": {"disableBypassPermissionsMode": null}}',
        b'{"sandbox": 42}',
        b'{"sandbox": true}',
        b'{"sandbox": "on"}',
        b'{"sandbox": []}',
        b'{"sandbox": null}',
        b'{"sandbox": {"enabled": 1}}',
        b'{"sandbox": {"enabled": "yes"}}',
        b'{"sandbox": {"enabled": []}}',
        b'{"sandbox": {"enabled": {}}}',
        b'{"sandbox": {"enabled": null}}',
        b'{"skipDangerousModePermissionPrompt": 1}',
        b'{"skipDangerousModePermissionPrompt": "yes"}',
        b'{"skipDangerousModePermissionPrompt": []}',
        b'{"skipDangerousModePermissionPrompt": {}}',
        b'{"skipDangerousModePermissionPrompt": null}',
        b'{"a": ' + b"[" * 100 + b"]" * 100 + b"}",
        b'{"a": ' + b'{"b":' * 70 + b"1" + b"}" * 70 + b"}",
        b'{"' + b"k" * 2 + b'\\x": 1}',
        b'{"\xff": 1}',
    ],
)
def test_read_claude_code_modes_bad_json_never_raises_and_gives_unreadable(tmp_path: Path, raw: bytes) -> None:
    user = tmp_path / ".claude" / "settings.json"
    user.parent.mkdir(parents=True, exist_ok=True)
    user.write_bytes(raw)
    result = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert result["permissions.agent.sandbox"] == expected
    assert result["permissions.agent.bypass_available"] == expected
    assert result["permissions.agent.bypass_previously_accepted"] == expected


@pytest.mark.unhappy
def test_read_claude_code_modes_oversized_and_non_regular_files_are_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    user_dir = tmp_path / ".claude" / "settings.json"
    user_dir.mkdir(parents=True)
    res_dir = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user_dir,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert res_dir["permissions.agent.bypass_previously_accepted"] == expected

    fifo_path = tmp_path / "settings.fifo"
    os.mkfifo(fifo_path)
    res_fifo = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=fifo_path,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert res_fifo["permissions.agent.bypass_previously_accepted"] == expected

    unreadable_open = tmp_path / "no-perm.json"
    unreadable_open.write_text("{}", encoding="utf-8")
    real_open = os.open

    def fail_open(path: object, flags: int, *args: object) -> int:
        assert flags & os.O_NONBLOCK
        if path == unreadable_open:
            raise PermissionError("denied")
        return real_open(path, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", fail_open)
    res_perm = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=unreadable_open,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert res_perm["permissions.agent.bypass_previously_accepted"] == expected
    monkeypatch.setattr(os, "open", real_open)

    user_file = tmp_path / "user.json"
    raw = '{"skipDangerousModePermissionPrompt": true}'
    user_file.write_text(raw, encoding="utf-8")
    monkeypatch.setattr(claude_code_modes, "_MAX_SETTINGS_BYTES", len(raw))
    at_cap = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user_file,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert at_cap["permissions.agent.bypass_previously_accepted"]["value"] == "yes"

    monkeypatch.setattr(claude_code_modes, "_MAX_SETTINGS_BYTES", len(raw) - 1)
    over_cap = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user_file,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert over_cap["permissions.agent.bypass_previously_accepted"] == expected


@pytest.mark.unhappy
def test_read_claude_code_modes_unreadable_managed_remote_and_project_files(tmp_path: Path) -> None:
    (tmp_path / "managed-settings.d").write_text("not a dir", encoding="utf-8")
    res_dropin = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert res_dropin["permissions.agent.managed_settings"] == expected
    assert res_dropin["permissions.agent.bypass_available"] == expected
    assert res_dropin["permissions.agent.sandbox"] == expected

    bad_managed = tmp_path / "corrupt-managed" / "managed-settings.json"
    bad_managed.parent.mkdir(parents=True)
    bad_managed.write_text("{broken", encoding="utf-8")
    res_bad_managed = read_claude_code_modes(
        managed_path=bad_managed,
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert res_bad_managed["permissions.agent.managed_settings"] == expected
    assert res_bad_managed["permissions.agent.bypass_available"] == expected
    assert res_bad_managed["permissions.agent.sandbox"] == expected

    bad_remote = tmp_path / "remote-bad.json"
    bad_remote.write_text("{broken", encoding="utf-8")
    res_remote = read_claude_code_modes(
        managed_path=tmp_path / "other" / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=bad_remote,
    )
    assert res_remote["permissions.agent.managed_settings"] == expected
    assert res_remote["permissions.agent.bypass_available"] == expected
    assert res_remote["permissions.agent.sandbox"] == expected

    # Unreadable remote outranks file-based managed disable_bypass -> bypass_available unknown.
    managed_disable = tmp_path / "managed-with-bad-remote" / "managed-settings.json"
    _write_json(managed_disable, {"permissions": {"disableBypassPermissionsMode": "disable"}})
    res_remote_over_local = read_claude_code_modes(
        managed_path=managed_disable,
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=bad_remote,
    )
    assert res_remote_over_local["permissions.agent.managed_settings"]["value"] == "yes"
    assert res_remote_over_local["permissions.agent.bypass_available"] == expected
    assert res_remote_over_local["permissions.agent.sandbox"] == expected

    proj_bad = tmp_path / "repo-bad"
    (proj_bad / ".claude").mkdir(parents=True)
    (proj_bad / ".claude" / "settings.json").write_text("{broken", encoding="utf-8")
    res_proj = read_claude_code_modes(
        managed_path=tmp_path / "other" / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[proj_bad],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
    )
    assert res_proj["permissions.agent.sandbox"] == expected
    assert res_proj["permissions.agent.bypass_available"]["value"] == "yes"


@pytest.mark.happy
def test_read_claude_code_modes_managed_path_none_opens_no_managed_files_and_records_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"skipDangerousModePermissionPrompt": True})

    def forbid_iterdir(self: Path):
        raise AssertionError(f"unexpected iterdir on {self}")

    real_open = os.open
    opened: list[Path] = []

    def spy_open(path: object, flags: int, *args: object) -> int:
        if isinstance(path, Path):
            opened.append(path)
        return real_open(path, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "iterdir", forbid_iterdir)
    monkeypatch.setattr(os, "open", spy_open)

    result = read_claude_code_modes(managed_path=None, user_path=user, project_dirs=[])
    assert opened == [user]
    assert without_evidence(result) == {
        "permissions.agent.managed_settings": {"value": None, "strength": "unknown", "reason": "not-looked-at"},
        "permissions.agent.sandbox": {
            "value": "off",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["not-looked-at"],
        },
        "permissions.agent.bypass_available": {
            "value": "yes",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["not-looked-at"],
        },
        "permissions.agent.bypass_previously_accepted": {
            "value": "yes",
            "strength": "exact",
            "basis": ["settings-file"],
        },
    }

    # With remote managed settings present, remote outranks omitted local managed_path.
    remote = tmp_path / ".claude" / "remote-settings.json"
    _write_json(remote, {"sandbox": {"enabled": True}})
    with_remote = read_claude_code_modes(managed_path=None, user_path=user, project_dirs=[], remote_managed_path=remote)
    assert with_remote["permissions.agent.managed_settings"] == {
        "value": "yes",
        "strength": "exact",
        "basis": ["settings-file"],
    }
    assert without_evidence(with_remote["permissions.agent.sandbox"]) == {
        "value": "on",
        "strength": "exact",
        "basis": ["settings-file"],
    }


@pytest.mark.unhappy
def test_read_claude_code_modes_validates_argument_types(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match=r"^managed_path must be a Path or None$"):
        read_claude_code_modes(managed_path="x", user_path=tmp_path / "u.json")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^user_path must be a Path$"):
        read_claude_code_modes(managed_path=tmp_path / "m.json", user_path="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^remote_managed_path must be a Path or None$"):
        read_claude_code_modes(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            remote_managed_path="x",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match=r"^project_dirs must be a sequence of Path instances or None$"):
        read_claude_code_modes(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            project_dirs="x",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match=r"^project_dirs must be a sequence of Path instances or None$"):
        read_claude_code_modes(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            project_dirs=b"x",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match=r"^project_dirs must be a sequence of Path instances or None$"):
        read_claude_code_modes(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            project_dirs=123,  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match=r"^project_dirs must be a sequence of Path instances or None$"):
        read_claude_code_modes(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            project_dirs=["x"],  # type: ignore[list-item]
        )

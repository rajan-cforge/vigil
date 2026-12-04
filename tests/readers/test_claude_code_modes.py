"""Tests for vigil.readers.claude_code_modes (managed_settings, bypass, and sandbox)."""

from __future__ import annotations

import json
import plistlib
from pathlib import Path

import pytest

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
def test_read_claude_code_modes_unmanaged_defaults_match_example_1(tmp_path: Path) -> None:
    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"skipDangerousModePermissionPrompt": True})
    result = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(tmp_path / "ManagedPreferences" / "com.anthropic.claudecode.plist",),
    )
    assert result == {
        "permissions.agent.managed_settings": {
            "value": "no",
            "strength": "exact",
            "basis": ["settings-file", "preferences-file"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account"],
        },
        "permissions.agent.sandbox": {
            "value": "off",
            "strength": "exact",
            "basis": ["settings-file"],
        },
        "permissions.agent.bypass_available": {
            "value": "yes",
            "strength": "exact",
            "basis": ["settings-file"],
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
def test_read_claude_code_modes_missing_user_and_optional_paths_record_gaps(tmp_path: Path) -> None:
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
    assert result["permissions.agent.sandbox"] == {
        "value": "off",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    assert result["permissions.agent.bypass_available"] == {
        "value": "yes",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    assert result["permissions.agent.bypass_previously_accepted"] == {
        "value": "no",
        "strength": "exact",
        "basis": ["settings-file"],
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
    _write_json(dropins / ".hidden.json", {"sandbox": {"enabled": False}})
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
        managed_prefs_paths=(),
    )
    assert result == {
        "permissions.agent.managed_settings": {
            "value": "yes",
            "strength": "exact",
            "basis": ["settings-file", "preferences-file"],
        },
        "permissions.agent.sandbox": {
            "value": "on",
            "strength": "exact",
            "basis": ["settings-file"],
        },
        "permissions.agent.bypass_available": {
            "value": "no",
            "strength": "exact",
            "basis": ["settings-file"],
        },
        "permissions.agent.bypass_previously_accepted": {
            "value": "no",
            "strength": "exact",
            "basis": ["settings-file"],
        },
    }


@pytest.mark.happy
def test_read_claude_code_modes_remote_managed_outranks_local_managed(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    _write_json(managed, {"permissions": {"disableBypassPermissionsMode": "disable"}, "sandbox": {"enabled": True}})
    remote = tmp_path / ".claude" / "remote-settings.json"
    _write_json(remote, {"sandbox": {"enabled": False}})

    result = read_claude_code_modes(
        managed_path=managed,
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=remote,
        managed_prefs_paths=(),
    )
    assert result["permissions.agent.managed_settings"]["value"] == "yes"
    assert result["permissions.agent.sandbox"] == {
        "value": "off",
        "strength": "exact",
        "basis": ["settings-file"],
    }
    assert result["permissions.agent.bypass_available"] == {
        "value": "yes",
        "strength": "exact",
        "basis": ["settings-file"],
    }


@pytest.mark.happy
def test_read_claude_code_modes_sandbox_on_and_some_sessions_across_projects(tmp_path: Path) -> None:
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
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(),
    )
    assert mixed["permissions.agent.sandbox"] == {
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
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(),
    )
    assert all_on["permissions.agent.sandbox"] == {
        "value": "on",
        "strength": "exact",
        "basis": ["settings-file"],
    }


@pytest.mark.happy
def test_read_claude_code_modes_user_disable_bypass_and_empty_managed_files(tmp_path: Path) -> None:
    managed = tmp_path / "managed-settings.json"
    _write_json(managed, {})
    empty_bplist = tmp_path / "empty_bin.plist"
    empty_bplist.write_bytes(plistlib.dumps({}, fmt=plistlib.FMT_BINARY))
    empty_xplist = tmp_path / "empty_xml.plist"
    empty_xplist.write_bytes(plistlib.dumps({}, fmt=plistlib.FMT_XML))

    user = tmp_path / ".claude" / "settings.json"
    _write_json(user, {"permissions": {"disableBypassPermissionsMode": "disable"}})
    result = read_claude_code_modes(
        managed_path=managed,
        user_path=user,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(empty_bplist, empty_xplist),
    )
    assert result["permissions.agent.managed_settings"] == {
        "value": "no",
        "strength": "exact",
        "basis": ["settings-file", "preferences-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account"],
    }
    assert result["permissions.agent.bypass_available"] == {
        "value": "no",
        "strength": "exact",
        "basis": ["settings-file"],
    }


@pytest.mark.happy
@pytest.mark.parametrize("fmt", [plistlib.FMT_BINARY, plistlib.FMT_XML])
def test_read_claude_code_modes_present_mdm_plist_sets_managed_yes_and_leaves_policy_unknown(
    tmp_path: Path, fmt: plistlib.PlistFormat
) -> None:
    pref = tmp_path / "com.anthropic.claudecode.plist"
    # Include >15 entries in binary case to exercise extended dict count marker (0x0F).
    payload = {f"policyKey{i}": f"policyVal{i}" for i in range(16)}
    pref.write_bytes(plistlib.dumps(payload, fmt=fmt))

    result = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(pref,),
    )
    assert result["permissions.agent.managed_settings"] == {
        "value": "yes",
        "strength": "exact",
        "basis": ["settings-file", "preferences-file"],
    }
    assert result["permissions.agent.bypass_available"] == {
        "value": None,
        "strength": "unknown",
        "reason": "not-looked-at",
    }
    assert result["permissions.agent.sandbox"] == {
        "value": None,
        "strength": "unknown",
        "reason": "not-looked-at",
    }


@pytest.mark.happy
def test_read_claude_code_modes_skips_credentials_and_repeats_nothing_from_machine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    user = tmp_path / ".claude" / "settings.json"
    sentinel_secret = "INVENTED_FIXTURE_MARKER_999"
    long_key = "k" * 80
    long_mode = "x" * 32
    _write_json(
        user,
        {
            "env": {
                "FIXTURE_ITEM": sentinel_secret,
                "ESCAPED": 'a\\"b\\n\\u0041\\t\\/\\b\\f\\r',
                "NUMS": [-1, 0, 3.14e-2, True, False, None, []],
            },
            long_key: "skipped-long-key-value",
            "permissions": {
                "allow": [f"Bash(echo {sentinel_secret})"],
                "disableBypassPermissionsMode": long_mode,
            },
            "sandbox": {"enabled": True, "extra": {"nested": [1, 2, 3]}},
            "skipDangerousModePermissionPrompt": True,
        },
    )

    real_loads = json.loads

    def guarded_loads(s: object, *args: object, **kwargs: object) -> object:
        assert sentinel_secret not in str(s)
        assert "skipped-long-key-value" not in str(s)
        assert long_key not in str(s)
        return real_loads(s, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(json, "loads", guarded_loads)

    result = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(),
    )
    assert result["permissions.agent.sandbox"]["value"] == "on"
    assert result["permissions.agent.bypass_available"]["value"] == "yes"
    assert result["permissions.agent.bypass_previously_accepted"]["value"] == "yes"

    captured = capsys.readouterr()
    combined = json.dumps(result) + captured.out + captured.err
    for sentinel in (sentinel_secret, long_key, long_mode, "FIXTURE_ITEM", str(tmp_path)):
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
        b'{"' + b"k" * 2 + b'\\x": 1}',
        b'{"a": "\\uD800"}',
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
        managed_prefs_paths=(),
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
        managed_prefs_paths=(),
    )
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert res_dir["permissions.agent.bypass_previously_accepted"] == expected

    user_file = tmp_path / "user.json"
    raw = '{"skipDangerousModePermissionPrompt": true}'
    user_file.write_text(raw, encoding="utf-8")
    monkeypatch.setattr(claude_code_modes, "_MAX_SETTINGS_BYTES", len(raw))
    at_cap = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user_file,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(),
    )
    assert at_cap["permissions.agent.bypass_previously_accepted"]["value"] == "yes"

    monkeypatch.setattr(claude_code_modes, "_MAX_SETTINGS_BYTES", len(raw) - 1)
    over_cap = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=user_file,
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(),
    )
    assert over_cap["permissions.agent.bypass_previously_accepted"] == expected


@pytest.mark.unhappy
def test_read_claude_code_modes_unreadable_managed_dropin_and_project_files(tmp_path: Path) -> None:
    (tmp_path / "managed-settings.d").write_text("not a dir", encoding="utf-8")
    res_dropin = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(),
    )
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert res_dropin["permissions.agent.managed_settings"] == expected
    assert res_dropin["permissions.agent.bypass_available"] == expected
    assert res_dropin["permissions.agent.sandbox"] == expected

    proj_bad = tmp_path / "repo-bad"
    (proj_bad / ".claude").mkdir(parents=True)
    (proj_bad / ".claude" / "settings.json").write_text("{broken", encoding="utf-8")
    res_proj = read_claude_code_modes(
        managed_path=tmp_path / "other" / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[proj_bad],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(),
    )
    assert res_proj["permissions.agent.sandbox"] == expected
    assert res_proj["permissions.agent.bypass_available"]["value"] == "yes"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "bad_plist",
    [
        b"not a plist",
        b"bplist00short",
        b"bplist00" + b"\x00" * 32,
        plistlib.dumps(["not", "a", "dict"], fmt=plistlib.FMT_BINARY),
        plistlib.dumps(["not", "a", "dict"], fmt=plistlib.FMT_XML),
        b"<?xml version='1.0'?><plist><dict><broken",
        b"<plist>" + b" " * 70000 + b"</plist>",
    ],
)
def test_read_claude_code_modes_bad_mdm_plist_is_unreadable(tmp_path: Path, bad_plist: bytes) -> None:
    pref = tmp_path / "com.anthropic.claudecode.plist"
    pref.write_bytes(bad_plist)
    result = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(pref,),
    )
    expected = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert result["permissions.agent.managed_settings"] == expected
    assert result["permissions.agent.bypass_available"] == expected
    assert result["permissions.agent.sandbox"] == expected


@pytest.mark.unhappy
def test_read_claude_code_modes_bad_mdm_plist_dir_is_unreadable(tmp_path: Path) -> None:
    pref_dir = tmp_path / "com.anthropic.claudecode.plist"
    pref_dir.mkdir()
    result = read_claude_code_modes(
        managed_path=tmp_path / "managed-settings.json",
        user_path=tmp_path / ".claude" / "settings.json",
        project_dirs=[],
        remote_managed_path=tmp_path / ".claude" / "remote-settings.json",
        managed_prefs_paths=(pref_dir,),
    )
    assert result["permissions.agent.managed_settings"] == {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
    }


@pytest.mark.unhappy
def test_read_claude_code_modes_validates_argument_types(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match=r"^managed_path and user_path must be Path instances$"):
        read_claude_code_modes(managed_path="x", user_path=tmp_path / "u.json")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^managed_path and user_path must be Path instances$"):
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
    with pytest.raises(TypeError, match=r"^managed_prefs_paths must be a sequence of Path instances or None$"):
        read_claude_code_modes(
            managed_path=tmp_path / "m.json",
            user_path=tmp_path / "u.json",
            managed_prefs_paths=["x"],  # type: ignore[list-item]
        )

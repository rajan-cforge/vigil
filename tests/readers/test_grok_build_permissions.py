"""Tests for vigil.readers.grok_build_permissions (C1-C3, C6-C7, R11)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.readers.evidence_helpers import without_evidence
from tests.record.spec import example
from vigil.readers.grok_build_permissions import (
    PROJECT_PERMISSIONS_RELPATH,
    PROJECT_SANDBOX_RELPATH,
    USER_PERMISSIONS_RELPATH,
    USER_SANDBOX_RELPATH,
    default_grok_build_permission_paths,
    group_grok_build_mcp_rule,
    group_grok_build_terminal_rule,
    read_grok_build_permissions,
)
from vigil.record import validate_line


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.happy
def test_default_grok_build_permission_paths_returns_documented_paths(tmp_path: Path) -> None:
    perm, sbox = default_grok_build_permission_paths(tmp_path)
    assert perm == tmp_path / USER_PERMISSIONS_RELPATH == tmp_path / ".cursor" / "permissions.json"
    assert sbox == tmp_path / USER_SANDBOX_RELPATH == tmp_path / ".cursor" / "sandbox.json"
    assert PROJECT_PERMISSIONS_RELPATH == Path(".cursor/permissions.json")
    assert PROJECT_SANDBOX_RELPATH == Path(".cursor/sandbox.json")


@pytest.mark.unhappy
def test_default_grok_build_permission_paths_rejects_non_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_grok_build_permission_paths("home")  # type: ignore[arg-type]


@pytest.mark.happy
@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ("*", "unrestricted-shell"),
        ("**", "unrestricted-shell"),
        (":*", "unrestricted-shell"),
        ("python3 *", "interpreter-or-shell"),
        ("sudo *", "destructive-privileged-or-network"),
        ("env *", "interpreter-or-shell"),
        ("nice *", "runs-other-commands"),
        ("bash --rcfile x -c *", "unrestricted-shell"),
        ("bash -o posix -c *", "unrestricted-shell"),
        ("git *", "runs-other-commands"),
        ("npm *", "package-runner-or-installer"),
        ("git status", "narrow"),
        ("echo hi", "ungrouped"),
    ],
)
def test_group_grok_build_terminal_rule_classifies_commands(rule: str, expected: str) -> None:
    assert group_grok_build_terminal_rule(rule) == expected


@pytest.mark.unhappy
def test_group_grok_build_terminal_rule_handles_empty_and_bad_type() -> None:
    assert group_grok_build_terminal_rule("   ") == "ungrouped"
    with pytest.raises(TypeError, match=r"^rule must be a string$"):
        group_grok_build_terminal_rule(123)  # type: ignore[arg-type]


@pytest.mark.happy
@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ("*", "whole-tool-server"),
        ("**", "whole-tool-server"),
        ("mcp__*", "whole-tool-server"),
        ("github", "whole-tool-server"),
        ("github/*", "whole-tool-server"),
        ("github:*", "whole-tool-server"),
        ("github__*", "whole-tool-server"),
        ("github/list_prs", "ungrouped"),
        ("github:list_prs", "ungrouped"),
        ("github__list_prs", "ungrouped"),
    ],
)
def test_group_grok_build_mcp_rule_classifies_mcp_allowlist(rule: str, expected: str) -> None:
    assert group_grok_build_mcp_rule(rule) == expected


@pytest.mark.unhappy
def test_group_grok_build_mcp_rule_handles_empty_and_bad_type() -> None:
    assert group_grok_build_mcp_rule("   ") == "ungrouped"
    with pytest.raises(TypeError, match=r"^rule must be a string$"):
        group_grok_build_mcp_rule(123)  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_grok_build_permissions_absent_files_give_honest_absence(tmp_path: Path) -> None:
    result = read_grok_build_permissions(
        user_permissions_path=tmp_path / ".cursor" / "permissions.json",
        user_sandbox_path=tmp_path / ".cursor" / "sandbox.json",
        project_dirs=[],
    )
    assert result == {
        "permissions.agent.managed_settings": {
            "value": None,
            "strength": "unknown",
            "reason": "held-in-vendor-account",
        },
        "permissions.agent.starting_mode": {"value": None, "strength": "unknown", "reason": "undocumented-by-vendor"},
        "permissions.agent.bypass_available": {
            "value": "yes",
            "strength": "exact",
            "basis": ["vendor-documentation"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account"],
        },
        "permissions.agent.bypass_previously_accepted": {
            "value": None,
            "strength": "unknown",
            "reason": "undocumented-by-vendor",
        },
        "permissions.agent.sandbox": {
            "value": None,
            "strength": "unknown",
            "reason": "undocumented-by-vendor",
        },
        "permissions.agent.projects": {
            "value": {"known": 0, "read": 0},
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "complete",
        },
        "permissions.agent.rule_sets": {
            "value": [],
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account", "undocumented-by-vendor"],
        },
        "permissions.agent.widest_configured": {
            "value": "no-allow-rules",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account", "undocumented-by-vendor"],
        },
    }

    omitted = read_grok_build_permissions(
        user_permissions_path=tmp_path / ".cursor" / "permissions.json",
        user_sandbox_path=tmp_path / ".cursor" / "sandbox.json",
    )
    assert omitted["permissions.agent.projects"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    assert without_evidence(omitted["permissions.agent.sandbox"]) == {
        "value": None,
        "strength": "unknown",
        "reason": "undocumented-by-vendor",
    }
    assert omitted["permissions.agent.rule_sets"]["missing"] == [
        "held-in-vendor-account",
        "not-looked-at",
        "undocumented-by-vendor",
    ]

    # Single allowlist key only (e.g. mcpAllowlist without terminalAllowlist) MUST record IDE fallback gap!
    mcp_only = tmp_path / "mcp-only.json"
    _write_json(mcp_only, {"mcpAllowlist": ["github"]})
    res_mcp_only = read_grok_build_permissions(
        user_permissions_path=mcp_only,
        user_sandbox_path=tmp_path / "no-sbox.json",
        project_dirs=[],
    )
    assert without_evidence(res_mcp_only["permissions.agent.widest_configured"]) == {
        "value": "whole-tool-server",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account", "undocumented-by-vendor"],
    }


@pytest.mark.happy
def test_read_grok_build_permissions_reads_user_project_sandbox_and_validates(tmp_path: Path) -> None:
    user_perm = tmp_path / ".cursor" / "permissions.json"
    user_sbox = tmp_path / ".cursor" / "sandbox.json"
    _write_json(
        user_perm,
        {
            "terminalAllowlist": ["git status", "git status", "node *"],
            "mcpAllowlist": ["github", "github", "github/get_pr"],
            "autoRun": {
                "allow_instructions": "allow running unit tests",
                "block_instructions": ["never push", "never push"],
                "extra": 1,
            },
            "ignored": [1, 2],
        },
    )
    _write_json(user_sbox, {"enabled": False, "network": False, "network_policy": "default", "extra": 1})

    p1 = tmp_path / "repo-b"
    p2 = tmp_path / "repo-a"
    _write_json(
        p1 / ".cursor" / "permissions.json",
        {
            "terminalAllowlist": ["*"],
            "autoRun": {"allow_instructions": ["run lint", ""], "block_instructions": "no deploy"},
        },
    )
    _write_json(
        p1 / ".cursor" / "sandbox.json",
        {
            "type": "workspace_readwrite",
            "additionalReadPaths": ["/synthetic/r"],
            "network": "deny",
            "privateTmp": True,
            "read": {"allow": ["/synthetic/r"]},
        },
    )
    _write_json(p2 / ".cursor" / "sandbox.json", {"enabled": True, "network": {"allowlist": []}})

    result = read_grok_build_permissions(
        user_permissions_path=user_perm,
        user_sandbox_path=user_sbox,
        project_dirs=[p1, p2, p1],
    )
    assert without_evidence(result["permissions.agent.sandbox"]) == {
        "value": "some-sessions",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account"],
    }
    assert result["permissions.agent.projects"] == {
        "value": {"known": 2, "read": 2},
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    assert without_evidence(result["permissions.agent.rule_sets"]) == {
        "value": [
            {
                "scope": "user",
                "allow": 5,
                "ask": 0,
                "deny": 1,
                "groups": {"narrow": 1, "interpreter-or-shell": 1, "whole-tool-server": 1, "ungrouped": 2},
                "default_mode": "not-set",
            },
            {
                "scope": "project",
                "project": "p1",
                "allow": 2,
                "ask": 0,
                "deny": 1,
                "groups": {"unrestricted-shell": 1, "ungrouped": 1},
                "default_mode": "not-set",
            },
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account"],
    }
    assert result["permissions.agent.widest_configured"]["value"] == "unrestricted-shell"

    record = example(4)
    record["run"].pop("instances", None)
    record["permissions"]["agent"]["managed_settings"] = result["permissions.agent.managed_settings"]
    record["permissions"]["agent"]["starting_mode"] = result["permissions.agent.starting_mode"]
    record["permissions"]["agent"]["bypass_available"] = result["permissions.agent.bypass_available"]
    record["permissions"]["agent"]["sandbox"] = result["permissions.agent.sandbox"]
    record["permissions"]["agent"]["projects"] = result["permissions.agent.projects"]
    record["permissions"]["agent"]["rule_sets"] = result["permissions.agent.rule_sets"]
    record["permissions"]["agent"]["widest_configured"] = result["permissions.agent.widest_configured"]
    assert validate_line(json.dumps(record)) == []

    # Sandbox explicit on, explicit insecure_none -> off, and reach-only sandbox -> unknown
    on_sbox = tmp_path / "on-sbox.json"
    _write_json(on_sbox, {"enabled": True})
    on_res = read_grok_build_permissions(
        user_permissions_path=tmp_path / "no-p.json", user_sandbox_path=on_sbox, project_dirs=[p2]
    )
    assert on_res["permissions.agent.sandbox"]["value"] == "on"
    on_omitted = read_grok_build_permissions(user_permissions_path=tmp_path / "no-p.json", user_sandbox_path=on_sbox)
    assert on_omitted["permissions.agent.sandbox"]["missing"] == ["held-in-vendor-account", "not-looked-at"]

    off_sbox = tmp_path / "off-sbox.json"
    _write_json(off_sbox, {"type": "insecure_none"})
    off_res = read_grok_build_permissions(
        user_permissions_path=tmp_path / "no-p.json", user_sandbox_path=off_sbox, project_dirs=[]
    )
    assert off_res["permissions.agent.sandbox"]["value"] == "off"

    reach_sbox = tmp_path / "reach-sbox.json"
    _write_json(reach_sbox, {"type": "workspace_readwrite", "additionalReadPaths": ["/synthetic/r"]})
    reach_res = read_grok_build_permissions(
        user_permissions_path=tmp_path / "no-p.json", user_sandbox_path=reach_sbox, project_dirs=[]
    )
    assert without_evidence(reach_res["permissions.agent.sandbox"]) == {
        "value": None,
        "strength": "unknown",
        "reason": "undocumented-by-vendor",
    }


@pytest.mark.happy
def test_read_grok_build_permissions_never_buffers_or_repeats_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "INVENTED_GROK_PERM_666"
    perm = tmp_path / "permissions.json"
    _write_json(
        perm,
        {
            "terminalAllowlist": [f"echo {marker}"],
            "mcpAllowlist": [f"srv-{marker}/tool"],
            "autoRun": {"allow_instructions": f"allow {marker}", "block_instructions": f"block {marker}"},
        },
    )
    real_fdopen = os.fdopen
    bufferings: list[int] = []

    def spy_fdopen(fd: int, mode: str = "r", buffering: int = -1, *args: object, **kwargs: object) -> object:
        bufferings.append(buffering)
        return real_fdopen(fd, mode, buffering, *args, **kwargs)  # type: ignore[arg-type]

    def fail_classifier(*_args: object, **_kwargs: object) -> str:
        pytest.fail("reader must classify rules from stream state without materializing rule text")

    import vigil.readers.grok_build_permissions as gb_mod

    monkeypatch.setattr(gb_mod, "group_grok_build_terminal_rule", fail_classifier)
    monkeypatch.setattr(gb_mod, "group_grok_build_mcp_rule", fail_classifier)
    monkeypatch.setattr(os, "fdopen", spy_fdopen)
    result = read_grok_build_permissions(
        user_permissions_path=perm, user_sandbox_path=tmp_path / "no-sbox.json", project_dirs=[]
    )
    assert bufferings == [0]
    captured = capsys.readouterr()
    combined = json.dumps(result) + captured.out + captured.err
    assert marker not in combined
    assert str(tmp_path) not in json.dumps(without_evidence(result)) + captured.out + captured.err


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\xff\xfe",
        b"{broken",
        b"[]",
        b'{"terminalAllowlist": 1}',
        b'{"terminalAllowlist": [1]}',
        b'{"mcpAllowlist": 1}',
        b'{"mcpAllowlist": [1]}',
        b'{"autoRun": []}',
        b'{"autoRun": {"allow_instructions": 1}}',
        b'{"autoRun": {"allow_instructions": [1]}}',
        b'{"autoRun": {"block_instructions": 1}}',
        b'{"a": ' + b"[" * 80 + b"]" * 80 + b"}",
    ],
)
def test_read_grok_build_permissions_bad_permissions_never_raise(tmp_path: Path, raw: bytes) -> None:
    bad = tmp_path / "bad.json"
    bad.write_bytes(raw)
    result = read_grok_build_permissions(
        user_permissions_path=bad, user_sandbox_path=tmp_path / "no-sbox.json", project_dirs=[]
    )
    unr = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert result["permissions.agent.rule_sets"] == unr
    assert result["permissions.agent.widest_configured"] == unr


@pytest.mark.unhappy
def test_read_grok_build_permissions_bad_sandbox_project_fifo_oversize_and_args(tmp_path: Path) -> None:
    p = tmp_path / "x.json"
    with pytest.raises(TypeError):
        read_grok_build_permissions(user_permissions_path="x", user_sandbox_path=p)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_grok_build_permissions(user_permissions_path=p, user_sandbox_path="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_grok_build_permissions(user_permissions_path=p, user_sandbox_path=p, project_dirs="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_grok_build_permissions(user_permissions_path=p, user_sandbox_path=p, project_dirs=["x"])  # type: ignore[list-item]

    unr = {"value": None, "strength": "unknown", "reason": "unreadable"}
    for bad_sb_raw in (
        b'{"enabled": "yes"}',
        b'{"type": 123}',
        b'{"read": ["/synthetic/a"]}',
        b'{"write": "bad"}',
        b'{"filesystem": []}',
        b'{"additionalReadPaths": "not-array"}',
        b'{"additionalReadPaths": [1]}',
        b'{"network": 123}',
        b'{"network_policy": true}',
        b'{"privateTmp": "yes"}',
    ):
        bad_sbox = tmp_path / "bad-sbox.json"
        bad_sbox.write_bytes(bad_sb_raw)
        assert (
            read_grok_build_permissions(
                user_permissions_path=tmp_path / "no-p.json", user_sandbox_path=bad_sbox, project_dirs=[]
            )["permissions.agent.sandbox"]
            == unr
        )

    fifo = tmp_path / "s.fifo"
    os.mkfifo(fifo)
    assert (
        read_grok_build_permissions(user_permissions_path=fifo, user_sandbox_path=fifo, project_dirs=[])[
            "permissions.agent.sandbox"
        ]
        == unr
    )

    # Project unreadable alongside readable user + mixed sandbox with unreadable project sandbox
    user_perm = tmp_path / "up.json"
    _write_json(user_perm, {"terminalAllowlist": ["git status", "x" * 9000]})
    proj_bad = tmp_path / "proj-bad"
    (proj_bad / ".cursor").mkdir(parents=True)
    (proj_bad / ".cursor" / "permissions.json").write_text("{broken", encoding="utf-8")
    (proj_bad / ".cursor" / "sandbox.json").write_text("{broken", encoding="utf-8")
    proj_ok = tmp_path / "proj-ok"
    _write_json(proj_ok / ".cursor" / "sandbox.json", {"enabled": True})

    res_mix = read_grok_build_permissions(
        user_permissions_path=user_perm,
        user_sandbox_path=tmp_path / "no-sbox.json",
        project_dirs=[proj_bad, proj_ok],
    )
    assert res_mix["permissions.agent.projects"] == {
        "value": {"known": 2, "read": 1},
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    assert res_mix["permissions.agent.rule_sets"]["missing"] == [
        "held-in-vendor-account",
        "undocumented-by-vendor",
        "unreadable",
    ]
    assert without_evidence(res_mix["permissions.agent.sandbox"]) == unr

    # Explicit user sandbox off + unreadable project + explicit project on -> some-sessions with unreadable gap
    u_off = tmp_path / "u-off-sbox.json"
    _write_json(u_off, {"enabled": False})
    res_diff_unr = read_grok_build_permissions(
        user_permissions_path=user_perm,
        user_sandbox_path=u_off,
        project_dirs=[proj_bad, proj_ok],
    )
    assert without_evidence(res_diff_unr["permissions.agent.sandbox"]) == {
        "value": "some-sessions",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account", "unreadable"],
    }

    # Project sandbox unreadable with no diff -> sandbox unknown/unreadable
    res_unr_sb = read_grok_build_permissions(
        user_permissions_path=tmp_path / "no-p.json",
        user_sandbox_path=tmp_path / "no-sbox.json",
        project_dirs=[proj_bad],
    )
    assert without_evidence(res_unr_sb["permissions.agent.sandbox"]) == unr


@pytest.mark.happy
def test_read_grok_build_permissions_wired_into_scan_product_answers(tmp_path: Path) -> None:
    from vigil.discovery import Roots
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    home = tmp_path / "home"
    perm_path, sbox_path = default_grok_build_permission_paths(home)
    _write_json(perm_path, {"terminalAllowlist": ["python3 *"], "mcpAllowlist": []})
    _write_json(sbox_path, {"enabled": True})
    agent = Agent(id="cursor", name="Grok Build", known=True, installed=TriValue(Tri.YES))
    roots = Roots(home=home, applications=(), brew=tmp_path / "brew")
    readers: dict[str, dict[str, object]] = {}
    ans = product_answers(agent, {"now": 1_700_000_000, "project_dirs": []}, roots, readers)
    assert ans["permissions.agent.sandbox"]["value"] == "on"
    assert ans["permissions.agent.widest_configured"]["value"] == "interpreter-or-shell"
    assert ans["permissions.agent.projects"]["value"] == {"known": 0, "read": 0}
    assert readers["agent-settings"] == {"state": "ran"}


@pytest.mark.unhappy
def test_read_grok_build_permissions_scan_wiring_records_reader_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.discovery import Roots
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    def boom(**_kwargs: object) -> dict[str, object]:
        raise RuntimeError("boom")

    monkeypatch.setattr(_readers, "read_grok_build_permissions", boom)
    agent = Agent(id="cursor", name="Grok Build", known=True, installed=TriValue(Tri.YES))
    roots = Roots(home=tmp_path / "home", applications=(), brew=tmp_path / "brew")
    readers: dict[str, dict[str, object]] = {}
    ans = _readers.product_answers(agent, {"now": 0}, roots, readers)
    assert ans["permissions.agent.widest_configured"] == {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert ans["permissions.agent.sandbox"] == {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert readers["agent-settings"] == {"state": "failed", "reason": "unreadable"}

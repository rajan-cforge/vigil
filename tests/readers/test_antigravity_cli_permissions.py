"""Tests for vigil.readers.antigravity_cli_permissions (AG2-AG6, AG10)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.readers.evidence_helpers import without_evidence
from tests.record.spec import example
from vigil.readers.antigravity_cli_permissions import (
    SETTINGS_RELPATH,
    default_antigravity_cli_settings_path,
    group_antigravity_allow_rule,
    read_antigravity_cli_permissions,
)
from vigil.record import validate_line


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.happy
def test_default_antigravity_cli_settings_path_returns_documented_path(tmp_path: Path) -> None:
    assert SETTINGS_RELPATH == Path(".gemini/antigravity-cli/settings.json")
    assert default_antigravity_cli_settings_path(tmp_path) == tmp_path / ".gemini" / "antigravity-cli" / "settings.json"


@pytest.mark.unhappy
def test_default_antigravity_cli_settings_path_rejects_non_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_antigravity_cli_settings_path("home")  # type: ignore[arg-type]


@pytest.mark.happy
@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ("command(*)", "unrestricted-shell"),
        ("command(**)", "unrestricted-shell"),
        ("command(:*)", "unrestricted-shell"),
        ("command(regex:.*)", "unrestricted-shell"),
        ("command(regex:.+)", "unrestricted-shell"),
        ("command(regex:^git status$)", "ungrouped"),
        ("command(python3 *)", "interpreter-or-shell"),
        ("command(sudo *)", "destructive-privileged-or-network"),
        ("command(bash --rcfile x -c *)", "unrestricted-shell"),
        ("command(bash -o posix -c *)", "unrestricted-shell"),
        ("command(git status)", "narrow"),
        ("unsandboxed(*)", "unrestricted-shell"),
        ("unsandboxed(node *)", "interpreter-or-shell"),
        ("read_file(~/.ssh/*)", "file-rule-on-home-or-credential-location"),
        ("read_file(~/.ssh/(x))", "file-rule-on-home-or-credential-location"),
        ("  read_file ( ~/.ssh/(x) )  ", "file-rule-on-home-or-credential-location"),
        ("write_file(/synthetic/home/*)", "file-rule-on-home-or-credential-location"),
        ("write_file(/**)", "file-rule-on-home-or-credential-location"),
        ("read_file(/synthetic/work/app.py)", "ungrouped"),
        ("mcp(*)", "whole-tool-server"),
        ("mcp(github)", "whole-tool-server"),
        ("mcp(github/*)", "whole-tool-server"),
        ("mcp(github:*)", "whole-tool-server"),
        ("mcp(github/list_prs)", "ungrouped"),
        ("mcp(github:list_prs)", "ungrouped"),
        ("read_url(https://example.invalid/*)", "ungrouped"),
        ("execute_url(https://example.invalid/*)", "ungrouped"),
    ],
)
def test_group_antigravity_allow_rule_classifies_ag4_actions(rule: str, expected: str) -> None:
    assert group_antigravity_allow_rule(rule, home=Path("/synthetic/home")) == expected


@pytest.mark.unhappy
def test_group_antigravity_allow_rule_handles_malformed_and_bad_types() -> None:
    for malformed in (
        "",
        "command(",
        "command(foo) extra",
        "bad action(foo)",
        "unknown(foo)",
        "mcp()",
        "read_file()",
        "unsandboxed(regex:^ls$)",
    ):
        assert group_antigravity_allow_rule(malformed) == "ungrouped"
    with pytest.raises(TypeError, match=r"^rule must be a string$"):
        group_antigravity_allow_rule(123)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^home must be a Path or None$"):
        group_antigravity_allow_rule("command(*)", home="/synthetic/home")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_antigravity_cli_permissions_absent_file_gives_sparse_defaults(tmp_path: Path) -> None:
    result = read_antigravity_cli_permissions(settings_path=tmp_path / "absent.json")
    assert result == {
        "permissions.agent.managed_settings": {
            "value": None,
            "strength": "unknown",
            "reason": "held-in-vendor-account",
        },
        "permissions.agent.sandbox": {
            "value": None,
            "strength": "unknown",
            "reason": "not-looked-at",
        },
        "permissions.agent.bypass_available": {
            "value": "yes",
            "strength": "exact",
            "basis": ["settings-file", "vendor-documentation"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account"],
        },
        "permissions.agent.trusted_projects": {"value": 0, "strength": "exact", "basis": ["settings-file"]},
        "permissions.agent.rule_sets": {
            "value": [],
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["undocumented-by-vendor"],
        },
        "permissions.agent.widest_configured": {
            "value": "no-allow-rules",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["undocumented-by-vendor"],
        },
        "credentials.in_settings": {
            "value": [],
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "complete",
        },
    }


@pytest.mark.happy
def test_read_antigravity_cli_permissions_parses_settings_rules_modes_proxy_and_validates(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    _write_json(
        settings,
        {
            "agentMode": "accept-edits",
            "toolPermission": "always-proceed",
            "enableTerminalSandbox": True,
            "allowNonWorkspaceAccess": False,
            "trustedWorkspaces": ["/synthetic/ws1", "/synthetic/ws2"],
            "sandboxProxy": {"host": "proxy.invalid", "username": "u", "password": "p"},
            "permissions": {
                "allow": ["command(python3 *)", "command(python3 *)", "mcp(docs)", "write_file(~/.aws/*)"],
                "ask": ["command(rm *)"],
                "deny": ["command(sudo *)", "command(sudo *)"],
                "extra": 1,
            },
            "ignored": {"nested": [1, True, None, "x"]},
        },
    )
    result = read_antigravity_cli_permissions(settings_path=settings, home=Path("/synthetic/home"))
    assert result["permissions.agent.sandbox"]["value"] == "on"
    assert result["permissions.agent.trusted_projects"] == {"value": 2, "strength": "exact", "basis": ["settings-file"]}
    assert without_evidence(result["permissions.agent.rule_sets"]) == {
        "value": [
            {
                "scope": "user",
                "allow": 3,
                "ask": 1,
                "deny": 1,
                "groups": {
                    "interpreter-or-shell": 1,
                    "whole-tool-server": 1,
                    "file-rule-on-home-or-credential-location": 1,
                },
                "default_mode": "bypass",
            }
        ],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["undocumented-by-vendor"],
    }
    assert result["permissions.agent.widest_configured"]["value"] == "interpreter-or-shell"
    assert result["credentials.in_settings"] == {
        "value": [{"kind": "password-like-in-settings", "count": 1, "scope": "user"}],
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }

    record = example(4)
    record["permissions"]["agent"]["managed_settings"] = result["permissions.agent.managed_settings"]
    record["permissions"]["agent"]["sandbox"] = result["permissions.agent.sandbox"]
    record["permissions"]["agent"]["bypass_available"] = result["permissions.agent.bypass_available"]
    record["permissions"]["agent"]["trusted_projects"] = result["permissions.agent.trusted_projects"]
    record["permissions"]["agent"]["rule_sets"] = result["permissions.agent.rule_sets"]
    record["permissions"]["agent"]["widest_configured"] = result["permissions.agent.widest_configured"]
    record["credentials"]["in_settings"] = result["credentials.in_settings"]
    assert validate_line(json.dumps(record)) == []

    # Check mode precedence, empty-string manual mode, Auto vs non-Auto sandbox, and allowNonWorkspaceAccess
    unk_nla = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    likely_off = {
        "value": "off",
        "strength": "likely",
        "basis": ["settings-file", "vendor-documentation"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account"],
    }
    for tp, am, exp_mode, exp_sbx in (
        ("strict", "auto", "manual", likely_off),
        ("request-review", "auto", "auto", unk_nla),
        ("proceed-in-sandbox", "plan", "plan", likely_off),
        ("request-review", "default", "manual", likely_off),
        ("request-review", "", "manual", likely_off),
        ("request-review", "future-mode", "other", unk_nla),
        (None, None, "not-set", unk_nla),
    ):
        p = tmp_path / f"mode-{tp}-{am}.json"
        doc: dict[str, object] = {}
        if tp is not None:
            doc["toolPermission"] = tp
        if am is not None:
            doc["agentMode"] = am
        _write_json(p, doc)
        r = read_antigravity_cli_permissions(settings_path=p)
        assert r["permissions.agent.rule_sets"]["value"][0]["default_mode"] == exp_mode  # type: ignore[index]
        assert without_evidence(r["permissions.agent.sandbox"]) == exp_sbx

    # Explicit enableTerminalSandbox=False under Auto mode yields exact off
    auto_off = tmp_path / "auto-off.json"
    _write_json(auto_off, {"agentMode": "auto", "enableTerminalSandbox": False})
    assert without_evidence(read_antigravity_cli_permissions(settings_path=auto_off)["permissions.agent.sandbox"]) == {
        "value": "off",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account"],
    }

    non_ws = tmp_path / "non-ws.json"
    _write_json(non_ws, {"allowNonWorkspaceAccess": True})
    r_nws = read_antigravity_cli_permissions(settings_path=non_ws)
    assert r_nws["permissions.agent.widest_configured"]["value"] == "file-rule-on-home-or-credential-location"

    # Boolean allowNonWorkspaceAccess with already-wider unrestricted-shell + oversized rule (> 8192 chars)
    wider_nws = tmp_path / "wider-nws.json"
    _write_json(
        wider_nws,
        {
            "allowNonWorkspaceAccess": True,
            "sandboxProxy": {"username": "", "password": ""},
            "permissions": {"allow": ["command(*)", "read_url(" + "a" * 9000 + ")"]},
        },
    )
    r_wider = read_antigravity_cli_permissions(settings_path=wider_nws)
    assert r_wider["permissions.agent.widest_configured"]["value"] == "unrestricted-shell"
    assert r_wider["credentials.in_settings"]["value"] == []


@pytest.mark.happy
def test_read_antigravity_cli_permissions_never_buffers_proxy_secrets_or_repeats_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "INVENTED_AG_SECRET_555"
    settings = tmp_path / "settings.json"
    _write_json(
        settings,
        {
            "sandboxProxy": {"username": marker, "password": f"pw-{marker}"},
            "trustedWorkspaces": [f"/synthetic/ws-{marker}"],
            "permissions": {"allow": [f"command(git status --{marker})"]},
        },
    )
    real_fdopen = os.fdopen
    bufferings: list[int] = []

    def spy_fdopen(fd: int, mode: str = "r", buffering: int = -1, *args: object, **kwargs: object) -> object:
        bufferings.append(buffering)
        return real_fdopen(fd, mode, buffering, *args, **kwargs)  # type: ignore[arg-type]

    def fail_string_classifier(*_args: object, **_kwargs: object) -> str:
        pytest.fail("reader must classify rules from stream state without materializing rule text")

    import vigil.readers.antigravity_cli_permissions as ag_mod

    monkeypatch.setattr(ag_mod, "group_antigravity_allow_rule", fail_string_classifier)
    monkeypatch.setattr(os, "fdopen", spy_fdopen)
    result = read_antigravity_cli_permissions(settings_path=settings)
    assert bufferings == [0]
    captured = capsys.readouterr()
    assert marker not in (json.dumps(result) + captured.out + captured.err)
    assert str(tmp_path) not in (json.dumps(without_evidence(result)) + captured.out + captured.err)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\xff\xfe",
        b"{broken",
        b"[]",
        b'{"agentMode": 1}',
        b'{"toolPermission": true}',
        b'{"enableTerminalSandbox": "yes"}',
        b'{"allowNonWorkspaceAccess": 1}',
        b'{"allowNonWorkspaceAccess": "on"}',
        b'{"allowNonWorkspaceAccess": "off"}',
        b'{"allowNonWorkspaceAccess": "invented"}',
        b'{"trustedWorkspaces": "nope"}',
        b'{"trustedWorkspaces": [1]}',
        b'{"sandboxProxy": []}',
        b'{"sandboxProxy": {"password": 1}}',
        b'{"permissions": []}',
        b'{"permissions": {"allow": 1}}',
        b'{"permissions": {"allow": [1]}}',
        b'{"a": ' + b"[" * 80 + b"]" * 80 + b"}",
    ],
)
def test_read_antigravity_cli_permissions_bad_inputs_never_raise(tmp_path: Path, raw: bytes) -> None:
    bad = tmp_path / "bad.json"
    bad.write_bytes(raw)
    result = read_antigravity_cli_permissions(settings_path=bad)
    unr = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert result["permissions.agent.sandbox"] == unr
    assert result["permissions.agent.bypass_available"] == unr
    assert result["permissions.agent.trusted_projects"] == unr
    assert result["permissions.agent.rule_sets"] == unr
    assert result["permissions.agent.widest_configured"] == unr
    assert result["credentials.in_settings"] == unr


@pytest.mark.unhappy
def test_read_antigravity_cli_permissions_fifo_oversize_and_bad_args(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match=r"^settings_path must be a Path$"):
        read_antigravity_cli_permissions(settings_path="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^home must be a Path or None$"):
        read_antigravity_cli_permissions(settings_path=tmp_path / "s.json", home="x")  # type: ignore[arg-type]

    fifo = tmp_path / "s.fifo"
    os.mkfifo(fifo)
    assert read_antigravity_cli_permissions(settings_path=fifo)["permissions.agent.sandbox"] == {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
    }

    big = tmp_path / "big.json"
    big.write_text('{"enableTerminalSandbox": true}', encoding="utf-8")
    assert read_antigravity_cli_permissions(settings_path=big, max_bytes=5)["permissions.agent.sandbox"] == {
        "value": None,
        "strength": "unknown",
        "reason": "unreadable",
    }


@pytest.mark.happy
def test_read_antigravity_cli_permissions_wired_into_scan_product_answers(tmp_path: Path) -> None:
    from vigil.discovery import Roots
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    home = tmp_path / "home"
    _write_json(
        default_antigravity_cli_settings_path(home),
        {
            "agentMode": "accept-edits",
            "enableTerminalSandbox": True,
            "permissions": {"allow": ["command(python3 *)"]},
        },
    )
    agent = Agent(id="antigravity-cli", name="Antigravity CLI", known=True, installed=TriValue(Tri.YES))
    roots = Roots(home=home, applications=(), brew=tmp_path / "brew")
    readers: dict[str, dict[str, object]] = {}
    ans = product_answers(agent, {"now": 1_700_000_000}, roots, readers)
    assert ans["permissions.agent.rule_sets"]["value"][0]["default_mode"] == "accept-edits"
    assert ans["permissions.agent.sandbox"]["value"] == "on"
    assert ans["permissions.agent.widest_configured"]["value"] == "interpreter-or-shell"
    assert readers["agent-settings"] == {"state": "ran"}


@pytest.mark.unhappy
def test_read_antigravity_cli_permissions_scan_wiring_records_reader_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.discovery import Roots
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan import _readers

    def boom(**_kwargs: object) -> dict[str, object]:
        raise RuntimeError("boom")

    monkeypatch.setattr(_readers, "read_antigravity_cli_permissions", boom)
    agent = Agent(id="antigravity-cli", name="Antigravity CLI", known=True, installed=TriValue(Tri.YES))
    roots = Roots(home=tmp_path / "home", applications=(), brew=tmp_path / "brew")
    readers: dict[str, dict[str, object]] = {}
    ans = _readers.product_answers(agent, {"now": 0}, roots, readers)
    assert ans["permissions.agent.widest_configured"] == {"value": None, "strength": "unknown", "reason": "unreadable"}
    # The connections reader also counts credentials in settings: the failed part is an unreadable gap, never none.
    in_settings = ans["credentials.in_settings"]
    assert in_settings["coverage"] == "partial" and "unreadable" in in_settings["missing"]
    assert readers["agent-settings"] == {"state": "failed", "reason": "unreadable"}


@pytest.mark.unhappy
def test_read_antigravity_cli_permissions_counts_non_workspace_access_as_a_file_rule_group(tmp_path: Path) -> None:
    """Found by the bad-input harness; owner's ruling of 2026-12-15. With allowNonWorkspaceAccess true the reader
    lifted widest_configured to the file-rule group while no rule set counted that group, so the validator refused
    the whole line. The setting is counted in the user rule set's groups, and the roll-up follows from the count."""
    settings = tmp_path / "settings.json"
    settings.write_text(
        json.dumps({"allowNonWorkspaceAccess": True, "permissions": {"allow": ["command(git status)"]}}), "utf-8"
    )
    result = read_antigravity_cli_permissions(settings_path=settings)
    rule_set = result["permissions.agent.rule_sets"]["value"][0]
    # The validator holds the group counts to the allow count, so the setting is one allow entry as well.
    assert rule_set["allow"] == 2 == sum(rule_set["groups"].values())
    assert rule_set["groups"]["file-rule-on-home-or-credential-location"] == 1
    assert result["permissions.agent.widest_configured"]["value"] == "file-rule-on-home-or-credential-location"
    line = {"permissions": {"agent": {"rule_sets": result["permissions.agent.rule_sets"]}}}
    line["permissions"]["agent"]["widest_configured"] = result["permissions.agent.widest_configured"]
    from vigil.record.rollup import rollup_problems

    assert [p for p in rollup_problems(line) if "widest_configured" in p or "groups" in p] == []

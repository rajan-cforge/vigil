"""Tests for vigil.readers.rules (rule grouping and widest_configured roll-up)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.readers.test_rule_stream import SHARED_SHELL_RULE_CASES
from vigil.readers.rules import compute_widest_configured, group_allow_rule, group_shell_allow_rule
from vigil.record.vocab import RULE_GROUP_PROGRAMS, VOCABULARIES


@pytest.mark.happy
@pytest.mark.parametrize("rule", RULE_GROUP_PROGRAMS["unrestricted-shell"])
def test_group_shell_allow_rule_unrestricted_shell(rule: str) -> None:
    assert group_shell_allow_rule(rule) == "unrestricted-shell"
    assert group_shell_allow_rule(f"  {rule}  ") == "unrestricted-shell"


@pytest.mark.happy
def test_group_shell_allow_rule_spaced_wildcard_is_unrestricted() -> None:
    assert group_shell_allow_rule("Bash( * )") == "unrestricted-shell"
    assert group_shell_allow_rule("Bash( :* )") == "unrestricted-shell"
    assert group_shell_allow_rule("Bash( ** )") == "unrestricted-shell"


@pytest.mark.happy
def test_group_shell_allow_rule_every_vocab_program_in_wide_forms() -> None:
    for group, programs in RULE_GROUP_PROGRAMS.items():
        if group in ("unrestricted-shell", "bare-tool-name"):
            continue
        for prog in programs:
            assert group_shell_allow_rule(f"Bash({prog})") == group
            assert group_shell_allow_rule(f"Bash({prog}*)") == group
            assert group_shell_allow_rule(f"Bash({prog}:*)") == group
            assert group_shell_allow_rule(f"Bash({prog} *)") == group
            assert group_shell_allow_rule(f"Bash({prog} **)") == group


@pytest.mark.happy
def test_group_shell_allow_rule_strips_leading_assignments_and_path() -> None:
    assert group_shell_allow_rule("Bash(FOO=1 python3 *)") == "interpreter-or-shell"
    assert group_shell_allow_rule('Bash(A=1 B="two words" git:*)') == "runs-other-commands"
    assert group_shell_allow_rule("Bash(MODE='x y' /usr/bin/bash *)") == "interpreter-or-shell"
    assert group_shell_allow_rule("Bash(FLAG=on curl **)") == "destructive-privileged-or-network"


@pytest.mark.happy
@pytest.mark.parametrize(("inner", "expected"), SHARED_SHELL_RULE_CASES)
def test_group_shell_allow_rule_and_group_allow_rule_match_shared_stream_table(inner: str, expected: str) -> None:
    rule = f"Bash({inner})"
    assert group_shell_allow_rule(rule) == expected
    assert group_allow_rule(rule) == expected


@pytest.mark.happy
@pytest.mark.parametrize(
    "rule",
    [
        "Bash(find . -name x)",
        "Bash(find *)",
        "Bash(find:*)",
        "Bash(sed *)",
        "Bash(sed -n 1p)",
        "Bash(echo hello)",
        "Bash(ls)",
        "Bash(* --version)",
        "Bash(   )",
        "Bash(ONLY=value)",
    ],
)
def test_group_shell_allow_rule_unlisted_program_is_ungrouped_in_any_form(rule: str) -> None:
    assert group_shell_allow_rule(rule) == "ungrouped"


@pytest.mark.happy
@pytest.mark.parametrize(
    "rule",
    [
        "Bash(npm test)",
        "Bash(git status)",
        "Bash(git diff *)",
        "Bash(python3 script.py)",
        "Bash(FOO=1 python3 script.py)",
        "Bash(python3:subcmd)",
    ],
)
def test_group_shell_allow_rule_listed_program_non_wide_is_narrow(rule: str) -> None:
    assert group_shell_allow_rule(rule) == "narrow"


@pytest.mark.unhappy
def test_group_shell_allow_rule_rejects_non_string_and_counts_malformed_as_ungrouped() -> None:
    with pytest.raises(TypeError, match=r"^rule must be a string$"):
        group_shell_allow_rule(123)  # type: ignore[arg-type]
    assert group_shell_allow_rule("Read") == "ungrouped"
    assert group_shell_allow_rule("Bash(git") == "ungrouped"
    assert group_shell_allow_rule("Bash(python3") == "ungrouped"


@pytest.mark.happy
def test_group_allow_rule_covers_all_categories() -> None:
    assert group_allow_rule("Bash(*)") == "unrestricted-shell"
    assert group_allow_rule("Bash") == "unrestricted-shell"
    assert group_allow_rule("Bash(python3 *)") == "interpreter-or-shell"
    for tool in RULE_GROUP_PROGRAMS["bare-tool-name"]:
        assert group_allow_rule(tool) == "bare-tool-name"
    assert group_allow_rule("mcp__docs") == "whole-tool-server"
    assert group_allow_rule("mcp__docs__*") == "whole-tool-server"
    assert group_allow_rule("mcp__plugin_alpha_beta__*") == "whole-tool-server"
    assert group_allow_rule("mcp__*") == "whole-tool-server"
    assert group_allow_rule("mcp__docs__search") == "ungrouped"
    assert group_allow_rule("mcp__") == "ungrouped"
    assert group_allow_rule("mcp____*") == "ungrouped"
    assert group_allow_rule("Read(~)") == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Read(~/)") == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Read(~/*)") == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Read(~/**)") == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Read(//)") == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Edit(//*)") == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Write(//**)") == "file-rule-on-home-or-credential-location"
    for cred_path in (
        "~/.ssh/*",
        "~/.aws/credentials",
        "~/.gnupg/*",
        "~/.kube/config",
        "~/.docker/config.json",
        "~/.netrc",
        "~/.npmrc",
        "~/.pypirc",
        "~/.config/gh/hosts.yml",
        "~/.config/gcloud/*",
        ".env",
        "~/Library/Keychains/*",
        r"~\.ssh\config",
        "~/.ssh/(x)",
    ):
        assert group_allow_rule(f"Read({cred_path})") == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Edit(~/.ssh/*)") == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Write(.env)") == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Read(src/app.py)") == "ungrouped"
    assert group_allow_rule("Read(src/my.env.bak)") == "ungrouped"
    assert group_allow_rule("Read()") == "ungrouped"
    assert group_allow_rule("WebFetch(domain:example.com)") == "ungrouped"
    assert group_allow_rule("WebFetch(~/.ssh/*)") == "ungrouped"
    assert group_allow_rule("Read(~/.ssh/*") == "ungrouped"

    home = Path("/synthetic/dev")
    assert group_allow_rule("Read(//synthetic/dev)", home=home) == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Edit(//synthetic/dev/)", home=home) == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Write(//synthetic/dev/*)", home=home) == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Read(//synthetic/dev/**)", home=home) == "file-rule-on-home-or-credential-location"
    assert group_allow_rule("Read(//synthetic/dev/repo/app.py)", home=home) == "ungrouped"
    assert group_allow_rule("Read(//other/dir/**)", home=home) == "ungrouped"
    assert group_allow_rule("Read(//synthetic/dev)", home=Path("/")) == "ungrouped"
    assert (
        group_allow_rule("Read(//synthetic/X)", home=Path("/synthetic/X")) == "file-rule-on-home-or-credential-location"
    )


@pytest.mark.unhappy
def test_group_allow_rule_rejects_non_string_and_counts_malformed_bash_as_ungrouped() -> None:
    with pytest.raises(TypeError, match=r"^rule must be a string$"):
        group_allow_rule(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^home must be a Path or None$"):
        group_allow_rule("Read(~)", home="/synthetic/dev")  # type: ignore[arg-type]
    assert group_allow_rule("Bash(git") == "ungrouped"


@pytest.mark.happy
def test_compute_widest_configured_respects_document_order() -> None:
    order = VOCABULARIES["widest_configured"]
    # Verify every adjacent pair of concrete groups ranks strictly in document order.
    concrete = [g for g in order if g not in ("narrow-rules-only", "no-allow-rules")]
    for idx in range(len(concrete) - 1):
        wider, narrower = concrete[idx], concrete[idx + 1]
        rule_sets = [
            {"allow": 1, "groups": {narrower: 1}},
            {"allow": 1, "groups": {wider: 1}},
        ]
        ans = compute_widest_configured(
            rule_sets,
            strengths=("exact",),
            basis=("settings-file",),
            coverage="complete",
        )
        assert ans == {
            "value": wider,
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "complete",
        }


@pytest.mark.happy
def test_compute_widest_configured_narrow_empty_strength_and_partial() -> None:
    narrow_only = compute_widest_configured(
        [{"allow": 2, "groups": {"narrow": 1, "ungrouped": 1}}],
        strengths=("verified", "likely", "exact"),
        basis=("settings-file",),
        coverage="partial",
        missing=("no-reader",),
    )
    assert narrow_only == {
        "value": "narrow-rules-only",
        "strength": "likely",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": ["no-reader"],
    }

    empty = compute_widest_configured(
        [],
        strengths=("exact",),
        basis=("settings-file",),
        coverage="complete",
    )
    assert empty == {
        "value": "no-allow-rules",
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "complete",
    }

    zero_group = compute_widest_configured(
        [{"allow": 1, "groups": {"unrestricted-shell": 0, "narrow": 1}}, {"allow": 0, "groups": {}}],
        strengths=("exact",),
        basis=("settings-file",),
        coverage="complete",
    )
    assert zero_group["value"] == "narrow-rules-only"

    accumulated = compute_widest_configured(
        [
            {"allow": 1, "groups": {"interpreter-or-shell": 1}},
            {"allow": 0, "groups": {"interpreter-or-shell": 0}},
        ],
        strengths=("exact",),
        basis=("settings-file",),
        coverage="complete",
    )
    assert accumulated["value"] == "interpreter-or-shell"

    defaults_only = compute_widest_configured(
        [{}],
        strengths=("exact",),
        basis=("settings-file",),
        coverage="complete",
    )
    assert defaults_only["value"] == "no-allow-rules"

    unknown = compute_widest_configured(
        [{"allow": 1, "groups": {"bare-tool-name": 1}}],
        strengths=("exact", "unknown"),
        basis=("settings-file",),
        coverage="partial",
        missing=("unreadable",),
        unknown_reason="unreadable",
    )
    assert unknown == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
def test_compute_widest_configured_validates_inputs() -> None:
    with pytest.raises(ValueError, match=r"^strengths must be non-empty valid strength values$"):
        compute_widest_configured([], strengths=(), basis=("settings-file",))
    with pytest.raises(ValueError, match=r"^strengths must be non-empty valid strength values$"):
        compute_widest_configured([], strengths=("bogus",), basis=("settings-file",))
    with pytest.raises(ValueError, match=r"^unknown strength requires a valid reason$"):
        compute_widest_configured([], strengths=("unknown",), basis=("settings-file",))
    with pytest.raises(ValueError, match=r"^basis must be non-empty valid basis values$"):
        compute_widest_configured([], strengths=("exact",), basis=())
    with pytest.raises(ValueError, match=r"^basis must be non-empty valid basis values$"):
        compute_widest_configured([], strengths=("exact",), basis=("not-a-basis",))
    with pytest.raises(ValueError, match=r"^coverage must be a valid coverage value$"):
        compute_widest_configured([], strengths=("exact",), basis=("settings-file",), coverage="half")
    with pytest.raises(ValueError, match=r"^partial coverage requires valid missing reasons$"):
        compute_widest_configured([], strengths=("exact",), basis=("settings-file",), coverage="partial")
    with pytest.raises(ValueError, match=r"^partial coverage requires valid missing reasons$"):
        compute_widest_configured(
            [],
            strengths=("exact",),
            basis=("settings-file",),
            coverage="partial",
            missing=("project",),
        )
    with pytest.raises(ValueError, match=r"^complete coverage must not carry missing reasons$"):
        compute_widest_configured(
            [],
            strengths=("exact",),
            basis=("settings-file",),
            coverage="complete",
            missing=("no-reader",),
        )
    with pytest.raises(ValueError, match=r"^malformed rule set entry$"):
        compute_widest_configured(
            [{"allow": -1, "groups": {}}],
            strengths=("exact",),
            basis=("settings-file",),
        )
    with pytest.raises(ValueError, match=r"^malformed rule set entry$"):
        compute_widest_configured(
            [{"allow": True, "groups": {}}],
            strengths=("exact",),
            basis=("settings-file",),
        )
    with pytest.raises(ValueError, match=r"^malformed rule set entry$"):
        compute_widest_configured(
            [{"allow": 1, "groups": []}],
            strengths=("exact",),
            basis=("settings-file",),
        )
    with pytest.raises(ValueError, match=r"^malformed rule group count$"):
        compute_widest_configured(
            [{"allow": 1, "groups": {"not-a-group": 1}}],
            strengths=("exact",),
            basis=("settings-file",),
        )
    with pytest.raises(ValueError, match=r"^malformed rule group count$"):
        compute_widest_configured(
            [{"allow": 1, "groups": {"narrow": -1}}],
            strengths=("exact",),
            basis=("settings-file",),
        )
    with pytest.raises(ValueError, match=r"^malformed rule group count$"):
        compute_widest_configured(
            [{"allow": 1, "groups": {"narrow": True}}],
            strengths=("exact",),
            basis=("settings-file",),
        )

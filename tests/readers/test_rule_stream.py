"""Tests for vigil.readers._rule_stream (single zero-buffer streaming rule classifier)."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path

import pytest

from vigil.readers._json_stream import BadJson, JsonStream
from vigil.readers._rule_stream import (
    classify_claude_allow_rule_stream,
    classify_file_rule_stream,
    classify_mcp_rule_stream,
    classify_shell_rule_stream,
    stream_json_rule,
)

# Shared table of shell rules (docs/record-format.md worked examples + reviewer & Claude cases),
# tested against both classify_shell_rule_stream and rules.group_shell_allow_rule / group_allow_rule.
SHARED_SHELL_RULE_CASES: tuple[tuple[str, str], ...] = (
    # Documented worked examples (docs/record-format.md, "Rule groups")
    ("FOO=1 bash -c *", "unrestricted-shell"),
    ("sudo bash *", "interpreter-or-shell"),
    ("/usr/bin/env python3 *", "interpreter-or-shell"),
    ("python3.12 *", "interpreter-or-shell"),
    # Wrappers followed only by a wildcard -> grouped as the wrapper itself
    ("sudo *", "destructive-privileged-or-network"),
    ("env *", "interpreter-or-shell"),
    ("nice *", "runs-other-commands"),
    ("timeout *", "runs-other-commands"),
    ("exec *", "runs-other-commands"),
    ("command *", "runs-other-commands"),
    ("nohup *", "runs-other-commands"),
    ("sudo -u root *", "destructive-privileged-or-network"),
    ("sudo -u *", "destructive-privileged-or-network"),
    ("env -i *", "interpreter-or-shell"),
    ("nice -n 10 *", "runs-other-commands"),
    ("timeout 30 *", "runs-other-commands"),
    ("sudo -u root", "narrow"),
    ("timeout 30", "narrow"),
    ("sudo * --version", "narrow"),
    # Wrappers with real commands (including quoted assignments and chaining)
    ('A=1 B="two words" git:*', "runs-other-commands"),
    ("MODE='x y' /usr/bin/bash *", "interpreter-or-shell"),
    ("sudo -u root -E bash *", "interpreter-or-shell"),
    ("sudo --user=root rm *", "destructive-privileged-or-network"),
    ("sudo -- /bin/sh -c *", "unrestricted-shell"),
    ("env -i -u PATH FOO=1 python3.12 *", "interpreter-or-shell"),
    ("exec -a sh /bin/zsh *", "interpreter-or-shell"),
    ("command -p sh -c:*", "unrestricted-shell"),
    ("nice -n 10 node22 *", "interpreter-or-shell"),
    ("nice -10 ruby3.3 *", "interpreter-or-shell"),
    ("timeout 30 python3 *", "interpreter-or-shell"),
    ("timeout -s KILL 30s bash -c *", "unrestricted-shell"),
    ("nohup perl5.38 *", "interpreter-or-shell"),
    ("sudo env -i nice -n 5 timeout 10 /usr/local/bin/python3.13 *", "interpreter-or-shell"),
    ("sudo git status", "narrow"),
    ("env python3.12 script.py", "narrow"),
    ("timeout 30 echo hi", "ungrouped"),
    ("nice -n 10 find *", "ungrouped"),
    # Shell -c with short, long, and value-taking options -> unrestricted-shell
    ("bash -c *", "unrestricted-shell"),
    ("sh -c **", "unrestricted-shell"),
    ("zsh -c:*", "unrestricted-shell"),
    ("fish -c *", "unrestricted-shell"),
    ("bash -lc *", "unrestricted-shell"),
    ("sh -e -c *", "unrestricted-shell"),
    ("bash --norc -c *", "unrestricted-shell"),
    ("bash --login -c *", "unrestricted-shell"),
    ("bash --noprofile --norc -lc *", "unrestricted-shell"),
    ("bash --rcfile x -c *", "unrestricted-shell"),
    ("bash --rcfile=x -c *", "unrestricted-shell"),
    ("bash --init-file /synthetic/rc -c *", "unrestricted-shell"),
    ("bash -o posix -c *", "unrestricted-shell"),
    ("bash +o errexit -c *", "unrestricted-shell"),
    ("bash --norc -c*", "unrestricted-shell"),
    ("bash -c :*", "unrestricted-shell"),
    # Non-wide shell -c and malformed options -> narrow
    ("bash -c 'echo hi'", "narrow"),
    ("bash --norc -c 'echo hi'", "narrow"),
    ("bash -o posix -c 'echo hi'", "narrow"),
    ("bash --rcfile x -c", "narrow"),
    ("bash +c *", "narrow"),
    ("bash -! -c *", "narrow"),
    ("bash --bad! -c *", "narrow"),
    ("bash -e! -c *", "narrow"),
    ("bash -c! *", "narrow"),
    ("bash -c:x", "narrow"),
    ("bash -c * extra", "narrow"),
    ("bash -c *x", "narrow"),
    ("bash - x", "narrow"),
    ("bash :", "narrow"),
    ("bash : x", "narrow"),
    ("python3 -c *", "narrow"),
    ("git -c *", "narrow"),
    # Versioned interpreters and general forms
    ("python3.12", "interpreter-or-shell"),
    ("python3.12:*", "interpreter-or-shell"),
    ("python2.7 *", "interpreter-or-shell"),
    ("node22 *", "interpreter-or-shell"),
    ("php8.3 *", "interpreter-or-shell"),
    ("python3.12.1 *", "interpreter-or-shell"),
    ("python3.12 script.py", "narrow"),
    ("python3.x *", "ungrouped"),
    ("python3-config *", "ungrouped"),
    ("FOO=1 _BAR=2 git *", "runs-other-commands"),
    ("X=1 python3 *", "interpreter-or-shell"),
    ("foo-bar=1 git *", "ungrouped"),
    ("git status", "narrow"),
    ("echo hi", "ungrouped"),
    ("* --version", "ungrouped"),
)


@pytest.mark.happy
@pytest.mark.parametrize(("rule", "expected"), SHARED_SHELL_RULE_CASES)
def test_classify_shell_rule_stream_matches_shared_table(rule: str, expected: str) -> None:
    assert classify_shell_rule_stream(iter(rule)) == expected


@pytest.mark.happy
@pytest.mark.parametrize(
    ("rule", "unres", "expected"),
    [
        ("*", ("*", "**", ":*"), "unrestricted-shell"),
        ("  **  ", ("*", "**", ":*"), "unrestricted-shell"),
        (":*", ("*", "**", ":*"), "unrestricted-shell"),
        ("regex:.*", ("*", "**", ":*", "regex:.*", "regex:.+"), "unrestricted-shell"),
        ("regex:.+", ("*", "**", ":*", "regex:.*", "regex:.+"), "unrestricted-shell"),
        ("regex:^git status$", ("*", "**", ":*", "regex:.*", "regex:.+"), "ungrouped"),
        ("python3*", ("*", "**", ":*"), "interpreter-or-shell"),
        ("sudo", ("*", "**", ":*"), "destructive-privileged-or-network"),
        ("env", ("*", "**", ":*"), "interpreter-or-shell"),
        ("nice", ("*", "**", ":*"), "runs-other-commands"),
    ],
)
def test_classify_shell_rule_stream_unrestricted_and_bare_wrappers(
    rule: str, unres: tuple[str, ...], expected: str
) -> None:
    assert classify_shell_rule_stream(iter(rule), unrestricted=unres) == expected


@pytest.mark.unhappy
def test_classify_shell_rule_stream_handles_empty_and_malformed() -> None:
    for text in ("", "   ", "ONLY=1", "python3."):
        assert classify_shell_rule_stream(iter(text)) == "ungrouped"


@pytest.mark.happy
@pytest.mark.parametrize(
    ("rule", "home", "single_slash", "expected"),
    [
        ("~", None, False, "file-rule-on-home-or-credential-location"),
        ("  ~/*  ", None, False, "file-rule-on-home-or-credential-location"),
        ("//**", None, False, "file-rule-on-home-or-credential-location"),
        ("/**", None, True, "file-rule-on-home-or-credential-location"),
        ("/**", None, False, "ungrouped"),
        ("~/.ssh/*", None, False, "file-rule-on-home-or-credential-location"),
        (r"~\.aws\credentials", None, False, "file-rule-on-home-or-credential-location"),
        (".env", None, False, "file-rule-on-home-or-credential-location"),
        ("/synthetic/home/.config/gh/hosts.yml", None, False, "file-rule-on-home-or-credential-location"),
        ("/synthetic/home/*", Path("/synthetic/home"), True, "file-rule-on-home-or-credential-location"),
        ("//synthetic/home", Path("/synthetic/home"), False, "file-rule-on-home-or-credential-location"),
        ("//synthetic/home/", Path("/synthetic/home"), False, "file-rule-on-home-or-credential-location"),
        ("//synthetic/home/*", Path("/synthetic/home"), False, "file-rule-on-home-or-credential-location"),
        ("//synthetic/home/**", Path("/synthetic/home"), False, "file-rule-on-home-or-credential-location"),
        ("/synthetic/X/*", Path("/synthetic/X"), True, "file-rule-on-home-or-credential-location"),
        ("/synthetic/work/app.py", Path("/synthetic/home"), True, "ungrouped"),
        ("//synthetic/work/app.py", Path("/"), False, "ungrouped"),
    ],
)
def test_classify_file_rule_stream_matches_home_and_credentials(
    rule: str, home: Path | None, single_slash: bool, expected: str
) -> None:
    assert classify_file_rule_stream(iter(rule), home=home, allow_single_slash_root=single_slash) == expected


@pytest.mark.unhappy
def test_classify_file_rule_stream_handles_empty_and_non_sensitive() -> None:
    for text in ("", "   ", "src/my.env.example", ".env.example", "readme.md"):
        assert classify_file_rule_stream(iter(text)) == "ungrouped"


@pytest.mark.happy
@pytest.mark.parametrize(
    ("rule", "colon", "dunder", "expected"),
    [
        ("*", False, False, "whole-tool-server"),
        ("**", False, False, "whole-tool-server"),
        ("github", False, False, "whole-tool-server"),
        ("github/*", False, False, "whole-tool-server"),
        ("github:*", False, False, "whole-tool-server"),
        ("github/list_prs", False, False, "ungrouped"),
        ("mcp__*", True, True, "whole-tool-server"),
        ("github__*", True, True, "whole-tool-server"),
        ("github:*", True, True, "whole-tool-server"),
        ("github/*", True, True, "whole-tool-server"),
        ("github_v2", True, True, "whole-tool-server"),
        ("github:tool", True, True, "ungrouped"),
        ("github__tool", True, True, "ungrouped"),
        ("github/tool", True, True, "ungrouped"),
        ("a__b*", True, True, "ungrouped"),
        ("a_*", True, True, "whole-tool-server"),
    ],
)
def test_classify_mcp_rule_stream_matches_wildcards_and_separators(
    rule: str, colon: bool, dunder: bool, expected: str
) -> None:
    assert classify_mcp_rule_stream(iter(rule), allow_colon_sep=colon, allow_dunder=dunder) == expected


@pytest.mark.unhappy
def test_classify_mcp_rule_stream_handles_empty_and_narrow() -> None:
    for text in ("", "   "):
        assert classify_mcp_rule_stream(iter(text)) == "ungrouped"
        assert classify_mcp_rule_stream(iter(text), allow_colon_sep=True, allow_dunder=True) == "ungrouped"


@pytest.mark.happy
def test_classify_claude_allow_rule_stream_happy() -> None:
    home = Path("/synthetic/dev")
    assert classify_claude_allow_rule_stream(iter("Bash"), shell_only=True) == "unrestricted-shell"
    assert classify_claude_allow_rule_stream(iter("  Bash( * )  "), shell_only=True) == "unrestricted-shell"
    assert (
        classify_claude_allow_rule_stream(iter("Bash(sudo *)"), shell_only=True) == "destructive-privileged-or-network"
    )
    assert classify_claude_allow_rule_stream(iter("Bash")) == "unrestricted-shell"
    assert classify_claude_allow_rule_stream(iter("Bash(bash -o posix -c *)")) == "unrestricted-shell"
    assert classify_claude_allow_rule_stream(iter("Read")) == "bare-tool-name"
    assert classify_claude_allow_rule_stream(iter("Read(//synthetic/dev/*)"), home=home) == (
        "file-rule-on-home-or-credential-location"
    )
    assert classify_claude_allow_rule_stream(iter("Edit(~/.ssh/(x))")) == "file-rule-on-home-or-credential-location"
    assert classify_claude_allow_rule_stream(iter("Write(.env)")) == "file-rule-on-home-or-credential-location"
    assert classify_claude_allow_rule_stream(iter("mcp__docs")) == "whole-tool-server"
    assert classify_claude_allow_rule_stream(iter("mcp__docs__*")) == "whole-tool-server"
    assert classify_claude_allow_rule_stream(iter("mcp__*")) == "whole-tool-server"
    assert classify_claude_allow_rule_stream(iter("mcp__plugin_a_b__*")) == "whole-tool-server"


@pytest.mark.unhappy
def test_classify_claude_allow_rule_stream_unhappy() -> None:
    for bad in ("", "Read", "Bash(", "Bash(git", "Bash(git) extra", "BashX(*)"):
        assert classify_claude_allow_rule_stream(iter(bad), shell_only=True) == "ungrouped"
    for bad in ("", "mcp__", "mcp____*", "mcp__docs__search", "Read(~/.ssh/*", "Read()", "WebFetch(~/.ssh/*)"):
        assert classify_claude_allow_rule_stream(iter(bad)) == "ungrouped"


@pytest.mark.happy
def test_stream_json_rule_hashes_full_string_even_on_early_classifier_return() -> None:
    raw = b'"python3 * --secret INVENTED_VAL"'
    stream = JsonStream(io.BytesIO(raw))
    digest, grp = stream_json_rule(stream, classify_shell_rule_stream)
    stream.finish()
    assert grp == "narrow"
    assert digest == hashlib.sha256(b"python3 * --secret INVENTED_VAL").digest()[:16]

    s2 = JsonStream(io.BytesIO(b'"abcdef"'))
    d2, g2 = stream_json_rule(s2, lambda it: (next(it), "early")[1])
    s2.finish()
    assert g2 == "early"
    assert d2 == hashlib.sha256(b"abcdef").digest()[:16]


@pytest.mark.unhappy
def test_stream_json_rule_rejects_non_string_and_bad_utf8() -> None:
    with pytest.raises(BadJson):
        stream_json_rule(JsonStream(io.BytesIO(b"123")), classify_shell_rule_stream)
    with pytest.raises(BadJson):
        stream_json_rule(JsonStream(io.BytesIO(b'"ok\xff"')), classify_shell_rule_stream)

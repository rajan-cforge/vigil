"""Tests for vigil.readers._rule_stream (zero-buffer streaming rule classifiers)."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path

import pytest

from vigil.readers._json_stream import BadJson, JsonStream
from vigil.readers._rule_stream import (
    classify_file_rule_stream,
    classify_mcp_rule_stream,
    classify_shell_rule_stream,
    stream_json_rule,
)


@pytest.mark.happy
@pytest.mark.parametrize(
    ("rule", "unres", "reject_regex", "expected"),
    [
        ("*", ("*", "**", ":*"), False, "unrestricted-shell"),
        ("  **  ", ("*", "**", ":*"), False, "unrestricted-shell"),
        (":*", ("*", "**", ":*"), False, "unrestricted-shell"),
        ("regex:.*", ("*", "**", ":*", "regex:.*", "regex:.+"), True, "unrestricted-shell"),
        ("regex:.+", ("*", "**", ":*", "regex:.*", "regex:.+"), True, "unrestricted-shell"),
        ("regex:^git status$", ("*", "**", ":*", "regex:.*", "regex:.+"), True, "ungrouped"),
        ("python3 *", ("*", "**", ":*"), False, "interpreter-or-shell"),
        ("python3:*", ("*", "**", ":*"), False, "interpreter-or-shell"),
        ("python3*", ("*", "**", ":*"), False, "interpreter-or-shell"),
        ("python3", ("*", "**", ":*"), False, "interpreter-or-shell"),
        ("/usr/local/bin/python3.12 *", ("*", "**", ":*"), False, "interpreter-or-shell"),
        ("node22", ("*", "**", ":*"), False, "interpreter-or-shell"),
        ("python3.12.1 *", ("*", "**", ":*"), False, "interpreter-or-shell"),
        ("python3.12 script.py", ("*", "**", ":*"), False, "narrow"),
        ("python3.x *", ("*", "**", ":*"), False, "ungrouped"),
        ("python3-config *", ("*", "**", ":*"), False, "ungrouped"),
        ("FOO=1 _BAR=2 git *", ("*", "**", ":*"), False, "runs-other-commands"),
        ("foo-bar=1 git *", ("*", "**", ":*"), False, "ungrouped"),
        ("sudo -u root -E bash *", ("*", "**", ":*"), False, "interpreter-or-shell"),
        ("sudo -- /bin/sh -c *", ("*", "**", ":*"), False, "unrestricted-shell"),
        ("env -i -u PATH FOO=1 python3 *", ("*", "**", ":*"), False, "interpreter-or-shell"),
        ("exec -a sh zsh -lc *", ("*", "**", ":*"), False, "unrestricted-shell"),
        ("command -p sh -e -c:*", ("*", "**", ":*"), False, "unrestricted-shell"),
        ("nice -n 10 nohup timeout -s KILL 30 bash --norc -c *", ("*", "**", ":*"), False, "unrestricted-shell"),
        ("bash --login -c **", ("*", "**", ":*"), False, "unrestricted-shell"),
        ("bash --norc -c*", ("*", "**", ":*"), False, "unrestricted-shell"),
        ("bash -c 'echo hi'", ("*", "**", ":*"), False, "narrow"),
        ("bash -! -c *", ("*", "**", ":*"), False, "narrow"),
        ("bash --bad! -c *", ("*", "**", ":*"), False, "narrow"),
        ("bash -e! -c *", ("*", "**", ":*"), False, "narrow"),
        ("bash -c:x", ("*", "**", ":*"), False, "narrow"),
        ("bash -c * extra", ("*", "**", ":*"), False, "narrow"),
        ("bash -c *x", ("*", "**", ":*"), False, "narrow"),
        ("bash - x", ("*", "**", ":*"), False, "narrow"),
        ("bash :", ("*", "**", ":*"), False, "narrow"),
        ("bash : x", ("*", "**", ":*"), False, "narrow"),
        ("git status", ("*", "**", ":*"), False, "narrow"),
        ("sudo -u *", ("*", "**", ":*"), False, "ungrouped"),
        ("echo hi", ("*", "**", ":*"), False, "ungrouped"),
    ],
)
def test_classify_shell_rule_stream_groups_shell_rules(
    rule: str, unres: tuple[str, ...], reject_regex: bool, expected: str
) -> None:
    assert classify_shell_rule_stream(iter(rule), unrestricted=unres, reject_regex=reject_regex) == expected


@pytest.mark.unhappy
def test_classify_shell_rule_stream_handles_empty_and_malformed() -> None:
    for text in ("", "   ", "ONLY=1", "sudo", "timeout 10", "python3."):
        assert classify_shell_rule_stream(iter(text)) == "ungrouped"


@pytest.mark.happy
@pytest.mark.parametrize(
    ("rule", "home", "expected"),
    [
        ("~", None, "file-rule-on-home-or-credential-location"),
        ("  ~/*  ", None, "file-rule-on-home-or-credential-location"),
        ("/**", None, "file-rule-on-home-or-credential-location"),
        ("//**", None, "file-rule-on-home-or-credential-location"),
        ("~/.ssh/*", None, "file-rule-on-home-or-credential-location"),
        (r"~\.aws\credentials", None, "file-rule-on-home-or-credential-location"),
        (".env", None, "file-rule-on-home-or-credential-location"),
        ("/synthetic/home/.config/gh/hosts.yml", None, "file-rule-on-home-or-credential-location"),
        ("/synthetic/home/*", Path("/synthetic/home"), "file-rule-on-home-or-credential-location"),
        ("//synthetic/home/**", Path("/synthetic/home"), "file-rule-on-home-or-credential-location"),
        ("/synthetic/work/app.py", Path("/synthetic/home"), "ungrouped"),
        ("/synthetic/work/app.py", Path("/"), "ungrouped"),
    ],
)
def test_classify_file_rule_stream_matches_home_and_credentials(rule: str, home: Path | None, expected: str) -> None:
    assert classify_file_rule_stream(iter(rule), home=home) == expected


@pytest.mark.unhappy
def test_classify_file_rule_stream_handles_empty_and_non_sensitive() -> None:
    for text in ("", "   ", "src/my.env.example", "readme.md"):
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
        ("github_a_b", True, True, "whole-tool-server"),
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
def test_stream_json_rule_hashes_full_string_even_on_early_classifier_return() -> None:
    raw = b'"python3 * --secret INVENTED_VAL"'
    stream = JsonStream(io.BytesIO(raw))
    digest, grp = stream_json_rule(stream, classify_shell_rule_stream)
    stream.finish()
    assert grp == "narrow"
    assert digest == hashlib.sha256(b"python3 * --secret INVENTED_VAL").digest()[:16]

    # Early-returning classifier must still drain and hash the full string.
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

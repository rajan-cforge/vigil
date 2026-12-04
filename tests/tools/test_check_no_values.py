from __future__ import annotations

from pathlib import Path

import pytest

from tools.check_no_values import (
    check_no_values,
    load_denylist,
    main,
    parse_diff_added_lines,
    scan_lines,
)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.happy
def test_load_denylist_reads_terms_and_ignores_comments(tmp_path: Path) -> None:
    dl = _write(tmp_path / "deny.txt", "# comment\n\nAlphaCorp\n  beta-host  \n")
    assert load_denylist(dl) == ["AlphaCorp", "beta-host"]


@pytest.mark.unhappy
def test_load_denylist_raises_when_file_missing(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="denylist"):
        load_denylist(tmp_path / "missing.txt")


@pytest.mark.happy
def test_parse_diff_added_lines_extracts_paths_and_new_line_numbers() -> None:
    diff = (
        "diff --git a/src/a.py b/src/a.py\n"
        "--- a/src/a.py\n"
        "+++ b/src/a.py\n"
        "@@ -1,0 +10,2 @@\n"
        "+first line\n"
        "+second line\n"
        "@@ -5,1 +20,0 @@\n"
        "-removed line\n"
    )
    assert parse_diff_added_lines(diff) == [
        ("src/a.py", 10, "first line"),
        ("src/a.py", 11, "second line"),
    ]


@pytest.mark.unhappy
def test_parse_diff_added_lines_ignores_dev_null_and_does_not_misread_hunk_lines() -> None:
    diff = (
        "diff --git a/old.py b/old.py\n"
        "--- a/old.py\n"
        "+++ /dev/null\n"
        "@@ -1,1 +0,0 @@\n"
        "-gone\n"
        "diff --git a/src/b.py b/src/b.py\n"
        "--- a/src/b.py\n"
        "+++ b/src/b.py\n"
        "@@ -0,0 +1,2 @@\n"
        "+++ /dev/null\n"
        "+still scanned\n"
    )
    assert parse_diff_added_lines(diff) == [
        ("src/b.py", 1, "++ /dev/null"),
        ("src/b.py", 2, "still scanned"),
    ]


@pytest.mark.happy
def test_scan_lines_allows_safe_code_placeholders_and_tilde_paths() -> None:
    safe_lines = [
        (1, "hash = 'sha256:" + "a" * 64 + "'"),
        (2, "config_dir = '~/.claude/settings.json'"),
        (3, "API_" + "KEY = '$ENV_VAR'"),
        (4, "API_" + "KEY = 'example_placeholder_value'"),
        (5, "path = '/" + "Users/<user>/project'"),
        (6, "tokens = before_comment.split()"),
        (7, "token = parse_header_value(line)"),
    ]
    assert scan_lines("src/safe.py", safe_lines, denylist=["ForbiddenHost"]) == []


@pytest.mark.unhappy
def test_scan_lines_reports_only_file_line_and_kind_never_text() -> None:
    fake_token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2"
    fake_assign_val = "Zx98Yv76Wu54Ts32"
    fake_home = "/" + "Users" + "/" + "someone" + "/secret"
    deny_word = "PrivateMachineName"
    bad_lines = [
        (3, f"val = '{fake_token}'"),
        (7, "API_" + f"KEY={fake_assign_val}"),
        (11, f"p = '{fake_home}'"),
        (15, f"host = '{deny_word.lower()}'"),
    ]
    findings = scan_lines("src/bad.py", bad_lines, denylist=[deny_word])
    assert findings == [
        "src/bad.py:3: token-shaped-string",
        "src/bad.py:7: credential-assignment",
        "src/bad.py:11: absolute-home-path",
        "src/bad.py:15: denylist-term",
    ]
    joined = "\n".join(findings)
    for forbidden in (fake_token, fake_assign_val, fake_home, deny_word, deny_word.lower()):
        assert forbidden not in joined


@pytest.mark.unhappy
def test_scan_lines_detects_stripe_gitlab_google_oauth_and_slack_webhook_without_leaking() -> None:
    assert check_no_values.__doc__ is not None
    assert "tripwire" in check_no_values.__doc__.lower()
    assert "not a guarantee" in check_no_values.__doc__.lower()

    stripe_live = "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"
    gitlab_pat = "gl" + "pat-" + "a1B2c3D4e5F6g7H8i9J0"
    google_oauth = "ya" + "29." + "a1B2c3D4e5F6g7H8i9J0k1L2"
    slack_hook = "https://hooks." + "slack.com/services/T00000001/B00000002/XxYyZz1234567890"
    lines = [
        (1, stripe_live),
        (2, gitlab_pat),
        (3, google_oauth),
        (4, slack_hook),
    ]
    findings = scan_lines("src/providers.py", lines)
    assert findings == [
        "src/providers.py:1: token-shaped-string",
        "src/providers.py:2: token-shaped-string",
        "src/providers.py:3: token-shaped-string",
        "src/providers.py:4: token-shaped-string",
    ]
    joined = "\n".join(findings)
    for secret in (stripe_live, gitlab_pat, google_oauth, slack_hook):
        assert secret not in joined


@pytest.mark.happy
def test_check_no_values_passes_on_clean_files(tmp_path: Path) -> None:
    clean = _write(tmp_path / "ok.py", "from __future__ import annotations\nVALUE = 42\n")
    assert check_no_values([clean]) == []


@pytest.mark.unhappy
def test_check_no_values_flags_secret_in_directory_without_leaking_value(tmp_path: Path) -> None:
    secret = "sk-ant-" + "abcDEF1234567890xyz"
    _write(tmp_path / "leak.txt", f"line1\n{secret}\n")
    findings = check_no_values([tmp_path])
    assert len(findings) == 1
    assert ":2: token-shaped-string" in findings[0]
    assert secret not in findings[0]


@pytest.mark.happy
def test_main_returns_zero_on_clean_tree(tmp_path: Path) -> None:
    _write(tmp_path / "readme.md", "No secrets here.\n")
    assert main(["--paths", str(tmp_path)]) == 0


@pytest.mark.unhappy
def test_main_returns_one_and_never_prints_matched_text(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home_str = "/" + "home" + "/" + "devuser" + "/work"
    _write(tmp_path / "notes.md", f"path: {home_str}\n")
    rc = main(["--paths", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 1
    assert ":1: absolute-home-path" in captured.out
    assert home_str not in captured.out
    assert "devuser" not in captured.out


@pytest.mark.happy
def test_scan_lines_allows_bare_private_key_armor_line() -> None:
    header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    lines = [
        (1, f'_HEADER = "{header}"'),
        (2, "next_line = 'short_text'"),
        (3, f'_SHORT = "{header}\\n' + "A" * 39 + '"'),
    ]
    assert scan_lines("src/ssh.py", lines) == []


@pytest.mark.unhappy
def test_scan_lines_flags_armor_line_followed_by_base64_body_line() -> None:
    header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    body = "A1b2C3d4E5" * 4
    findings = scan_lines("src/key.pem", [(1, header), (2, body)])
    assert findings == ["src/key.pem:1: token-shaped-string"]
    assert body not in findings[0]


@pytest.mark.unhappy
def test_scan_lines_flags_armor_line_and_base64_body_inside_one_string() -> None:
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    body = "Q9w8E7r6T5" * 4
    findings = scan_lines("src/inline.py", [(5, f'k = "{header}\\n{body}"')])
    assert findings == ["src/inline.py:5: token-shaped-string"]
    assert body not in findings[0]


@pytest.mark.unhappy
def test_scan_lines_flags_legacy_encrypted_pem_with_headers_before_body() -> None:
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    body = "M9n8B7v6C5" * 4
    lines = [
        (1, header),
        (2, "Proc-Type: 4,ENCRYPTED"),
        (3, "DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF"),
        (4, ""),
        (5, body),
    ]
    findings = scan_lines("src/legacy.pem", lines)
    assert findings == ["src/legacy.pem:1: token-shaped-string"]
    assert body not in findings[0]

    # Body 6 added lines after armor (outside the 5-line lookahead window) is not flagged as armor+body.
    far_lines = [
        (1, header),
        (2, "a"),
        (3, "b"),
        (4, "c"),
        (5, "d"),
        (6, "e"),
        (7, body),
    ]
    assert scan_lines("src/far.txt", far_lines) == []

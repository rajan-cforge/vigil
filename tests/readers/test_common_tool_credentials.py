"""The credential tuple every transcript reader gives a tool use, from readers/_common.py."""

from __future__ import annotations

from vigil.readers._common import _tool_credentials


def test_shell_programs_give_a_likely_default_use_each() -> None:
    assert _tool_credentials("shell", ("gh", "aws"), None) == (
        ("github-cli-login", "default-use", "likely"),
        ("aws-long-lived-key", "default-use", "likely"),
    )


def test_file_tool_marker_gives_an_exact_named_in_command() -> None:
    for kind in ("file-read", "file-write", "file-edit"):
        assert _tool_credentials(kind, (), ".ssh") == (("ssh-private-key", "named-in-command", "exact"),)


def test_shell_ignores_a_path_marker_and_file_tools_ignore_programs() -> None:
    assert _tool_credentials("shell", (), ".ssh") == ()
    assert _tool_credentials("file-read", ("gh",), None) == ()


def test_other_tool_kinds_give_nothing() -> None:
    assert _tool_credentials("web-fetch", ("gh",), ".aws") == ()
    assert _tool_credentials("other", (), None) == ()

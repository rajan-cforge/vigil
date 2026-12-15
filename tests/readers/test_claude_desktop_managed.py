"""Claude Desktop's managed_settings (PLAN item 4, claims MD1): the two Managed Preferences files for the domain
com.anthropic.claudefordesktop, the machine one and the user's. A key outside the app-behaviour group makes the whole
configuration managed; a file holding only that group does not. A bootstrap server is not read, so no is partial.
Files are made here with invented keys and values; only key names decide, and no key or value reaches the answer."""

from __future__ import annotations

import json
import os
import plistlib
from pathlib import Path

import pytest

from vigil.readers import claude_desktop
from vigil.readers.claude_desktop import APP_BEHAVIOR_KEYS, read_claude_desktop_managed

_FIELD = "permissions.agent.managed_settings"
_MARKER_KEY = "zqInventedManagedKey"
_MARKER_VALUE = "INVENTED_MANAGED_VALUE_4"
_YES = {"value": "yes", "strength": "exact", "basis": ["preferences-file"]}
_NO = {"value": "no", "strength": "exact", "basis": ["preferences-file"], "coverage": "partial"}
_NO |= {"missing": ["not-looked-at"]}


def _plist(path: Path, document: object, fmt: plistlib.PlistFormat = plistlib.FMT_XML) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(document, fmt=fmt))
    return path


def _paths(tmp_path: Path) -> tuple[Path, Path]:
    folder = tmp_path / "Managed Preferences"
    return folder / "com.anthropic.claudefordesktop.plist", folder / "zq-user" / "com.anthropic.claudefordesktop.plist"


@pytest.mark.happy
def test_app_behavior_keys_are_the_groups_on_the_vendors_mdm_page() -> None:
    """MD1: the update keys and the row with "No other key" on the page's "Update keys and managed precedence"."""
    assert (
        frozenset(
            {
                "disableAutoUpdates",
                "releaseChannel",
                "autoUpdaterEnforcementHours",
                "autoUpdaterIdleRestartHours",
                "installedUpdateEnforcementHours",
                "installedUpdateEnforcementEnabled",
                "updateViaUpdatesHost",
                "relaunchEnforcementHours",
                "configRecheckIntervalMinutes",
                "egressProxyUrl",
                "egressProxyPacUrl",
                "disableWslSessions",
                "claudeCodeProcessWrapperEnabled",
                "builtinBrowserClientCertificateHosts",
                "remoteFileDownloads",
                "organizationAnnouncement",
                "deploymentLogo",
                "disableConfigDeprecationWarnings",
                "sshHostProgramsPreinstalled",
            }
        )
        == APP_BEHAVIOR_KEYS
    )


@pytest.mark.happy
@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("fmt", [plistlib.FMT_XML, plistlib.FMT_BINARY])
def test_read_claude_desktop_managed_says_managed_for_a_key_outside_the_app_behavior_group(
    tmp_path: Path, which: int, fmt: plistlib.PlistFormat
) -> None:
    """Either file, XML or binary, with one key outside the group: managed, exact, from a preferences file. The answer
    names no key and no value."""
    paths = _paths(tmp_path)
    _plist(paths[which], {_MARKER_KEY: _MARKER_VALUE, "disableAutoUpdates": True}, fmt)
    answers = read_claude_desktop_managed(paths)
    assert answers == {_FIELD: _YES}
    assert _MARKER_KEY not in json.dumps(answers) and _MARKER_VALUE not in json.dumps(answers)


@pytest.mark.unhappy
@pytest.mark.parametrize("document", [None, {}, {"disableAutoUpdates": True, "organizationAnnouncement": "x"}])
def test_read_claude_desktop_managed_says_not_managed_with_no_file_or_only_app_behavior_keys(
    tmp_path: Path, document: object
) -> None:
    """No file, an empty one, or one holding only the app-behaviour group: no, exact, partial, as a bootstrap server
    is not read."""
    paths = _paths(tmp_path)
    if document is not None:
        _plist(paths[0], document)
        _plist(paths[1], document)
    assert read_claude_desktop_managed(paths) == {_FIELD: _NO}


def _linked(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    target = _plist(path.parent / "elsewhere.plist", {_MARKER_KEY: 1})
    path.symlink_to(target)


def _folder(path: Path) -> None:
    path.mkdir(parents=True)


def _pipe(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(path)


def _garbage(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"bplist00\xff\xff not a plist")


def _array(path: Path) -> None:
    _plist(path, [_MARKER_KEY])


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (_linked, "not-looked-at"),
        (_folder, "unreadable"),
        (_pipe, "unreadable"),
        (_garbage, "unreadable"),
        (_array, "unreadable"),
    ],
)
def test_read_claude_desktop_managed_never_says_not_managed_over_a_file_it_could_not_read(
    tmp_path: Path, make: object, reason: str
) -> None:
    """A link (not followed), a folder, a named pipe, a file that is not a property list, or one whose top is not a
    dictionary: unknown with the reason, never no."""
    paths = _paths(tmp_path)
    make(paths[1])  # type: ignore[operator]
    assert read_claude_desktop_managed(paths) == {_FIELD: {"value": None, "strength": "unknown", "reason": reason}}


@pytest.mark.unhappy
def test_read_claude_desktop_managed_refuses_a_file_over_its_size_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _paths(tmp_path)
    _plist(paths[0], {_MARKER_KEY: _MARKER_VALUE * 50})
    monkeypatch.setattr(claude_desktop, "_MAX_PLIST_BYTES", 64)
    assert read_claude_desktop_managed(paths)[_FIELD]["reason"] == "unreadable"


@pytest.mark.unhappy
def test_read_claude_desktop_managed_keeps_yes_partial_beside_a_file_it_could_not_read(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    _plist(paths[0], {_MARKER_KEY: 1})
    _garbage(paths[1])
    assert read_claude_desktop_managed(paths) == {_FIELD: _YES | {"coverage": "partial", "missing": ["unreadable"]}}


@pytest.mark.unhappy
def test_read_claude_desktop_managed_leaves_paths_not_given_not_looked_at() -> None:
    assert read_claude_desktop_managed(None) == {
        _FIELD: {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    }


@pytest.mark.unhappy
@pytest.mark.parametrize("paths", [("relative.plist",), [Path("relative.plist")], "text"])
def test_read_claude_desktop_managed_refuses_paths_that_are_not_absolute_paths(paths: object) -> None:
    with pytest.raises(TypeError):
        read_claude_desktop_managed(paths)  # type: ignore[arg-type]


@pytest.mark.unhappy
@pytest.mark.parametrize("call", ["lstat", "open"])
def test_read_claude_desktop_managed_takes_a_failed_probe_or_open_as_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, call: str
) -> None:
    """A Managed Preferences file the scan may not probe or open is unreadable, never absent."""
    paths = _paths(tmp_path)
    _plist(paths[0], {_MARKER_KEY: 1})
    real = getattr(claude_desktop.os, call)

    def denied(path: object, *args: object, **kwargs: object) -> object:
        if Path(str(path)) == paths[0]:
            raise PermissionError("denied")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(claude_desktop.os, call, denied)
    assert read_claude_desktop_managed(paths)[_FIELD] == {"value": None, "strength": "unknown", "reason": "unreadable"}

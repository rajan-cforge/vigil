"""Claude in Chrome's last-active time from extension storage modified dates (PLAN item 3; OBS-D21, OBS-D22). Its
conversations are held in the claude.ai account; the extension's LevelDB storage may hold session tokens, so no file
is opened: only the modified time of each write-ahead .log file is read. Fixtures are invented."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from vigil.readers.claude_in_chrome import read_claude_in_chrome
from vigil.record import validate_line

EXTENSION = "fcoeoabgfenejglbffodgkkbkcdhcgfn"
NOW_S = 1796929200
HELD = {"value": None, "strength": "unknown", "reason": "held-in-vendor-account"}
LIKELY = {"strength": "likely", "basis": ["browser-profile", "file-metadata"]}


def _storage(browser: Path, profile: str, when: float | None, extension: str = EXTENSION) -> Path:
    folder = browser / profile / "Local Extension Settings" / extension
    folder.mkdir(parents=True, exist_ok=True)
    if when is not None:
        log = folder / "000003.log"
        log.write_bytes(b"INVENTED-TOKEN-LIKE-BYTES")
        os.utime(log, (when, when))
        (folder / "LOCK").write_bytes(b"")
    return folder


@pytest.mark.happy
def test_read_claude_in_chrome_takes_the_latest_storage_write_across_profiles(tmp_path: Path) -> None:
    chrome, edge = tmp_path / "Chrome", tmp_path / "Edge"
    _storage(chrome, "Default", NOW_S - 86_400)
    _storage(chrome, "Profile 1", NOW_S - 5.5)
    _storage(edge, "Default", NOW_S - 3_600)
    _storage(chrome, "Profile 2", NOW_S, extension="another-extension-id")
    answers = read_claude_in_chrome(browser_dirs=[chrome, edge, tmp_path / "Absent"], extension_ids=[EXTENSION])
    assert answers["run.last_active_at"] == {"value": "2026-12-10T18:59:54Z", **LIKELY}
    for field in ("activity.active_days", "activity.tool_uses", "credentials.used", "run.ever_used"):
        assert answers[field] == HELD, field
    assert "INVENTED" not in json.dumps(answers)


@pytest.mark.unhappy
def test_read_claude_in_chrome_without_a_storage_log_cannot_tell_when_it_was_used(tmp_path: Path) -> None:
    chrome = tmp_path / "Chrome"
    _storage(chrome, "Default", None)
    (chrome / "Local State").write_text("{}", encoding="utf-8")
    answers = read_claude_in_chrome(browser_dirs=[chrome], extension_ids=[EXTENSION])
    assert answers["run.last_active_at"]["reason"] == "cannot-be-known-from-disk"


@pytest.mark.unhappy
def test_read_claude_in_chrome_follows_no_link_and_records_the_gap(tmp_path: Path) -> None:
    """Profiles are the folders Chromium names Default and Profile <n>; a linked one is not followed."""
    chrome = tmp_path / "Chrome"
    _storage(chrome, "Default", NOW_S - 60)
    real = _storage(tmp_path / "elsewhere", "P", NOW_S)
    os.symlink(real.parent.parent, chrome / "Profile 9")
    (chrome / "Profile 8" / "Local Extension Settings").mkdir(parents=True)
    os.symlink(real, chrome / "Profile 8" / "Local Extension Settings" / EXTENSION)
    os.symlink(real / "000003.log", chrome / "Default" / "Local Extension Settings" / EXTENSION / "000009.log")
    os.symlink("invented-host-123", chrome / "SingletonLock")  # Chrome's own links are not profiles: no gap
    answers = read_claude_in_chrome(browser_dirs=[chrome], extension_ids=[EXTENSION])
    assert answers["run.last_active_at"] == {
        "value": "2026-12-10T18:59:00Z",
        **LIKELY,
        "coverage": "partial",
        "missing": ["not-looked-at"],
    }
    linked = read_claude_in_chrome(browser_dirs=[chrome / "Profile 9"], extension_ids=[EXTENSION])
    assert linked["run.last_active_at"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "location",
    ["Profile 1", "Profile 2/Local Extension Settings", f"Profile 3/Local Extension Settings/{EXTENSION}"],
)
def test_read_claude_in_chrome_records_a_file_where_a_folder_belongs_as_unreadable(
    tmp_path: Path, location: str
) -> None:
    """A regular file in place of a profile, its storage folder or the extension's storage is not absence."""
    chrome = tmp_path / "Chrome"
    _storage(chrome, "Default", NOW_S - 60)
    (chrome / location).parent.mkdir(parents=True, exist_ok=True)
    (chrome / location).write_bytes(b"INVENTED")
    answers = read_claude_in_chrome(browser_dirs=[chrome], extension_ids=[EXTENSION])
    assert answers["run.last_active_at"] == {
        "value": "2026-12-10T18:59:00Z",
        **LIKELY,
        "coverage": "partial",
        "missing": ["unreadable"],
    }


@pytest.mark.unhappy
def test_read_claude_in_chrome_records_a_folder_it_cannot_list_as_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chrome = tmp_path / "Chrome"
    _storage(chrome, "Default", NOW_S - 60)
    real_scandir = os.scandir

    def refuse(path: object) -> object:
        if Path(str(path)).name == EXTENSION:
            raise PermissionError("invented")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", refuse)
    answers = read_claude_in_chrome(browser_dirs=[chrome], extension_ids=[EXTENSION])
    assert answers["run.last_active_at"] == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.happy
def test_read_claude_in_chrome_answers_pass_the_record_validator(tmp_path: Path) -> None:
    from tests.record import spec

    _storage(tmp_path / "Chrome", "Default", NOW_S - 60)
    answers = read_claude_in_chrome(browser_dirs=[tmp_path / "Chrome"], extension_ids=[EXTENSION])
    line = spec.example(1)
    del line["run"]["instances"]
    line["run"].pop("last_active_on", None)
    for path, answer in answers.items():
        node = line
        *parents, last = path.split(".")
        for key in parents:
            node = node.setdefault(key, {})
        node[last] = answer
    assert validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
def test_read_claude_in_chrome_records_a_browser_folder_it_cannot_list_or_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A browser folder that cannot be listed, or a path that cannot be probed, is unreadable; a folder named like a
    .log file is not a storage write."""
    listed, probed = tmp_path / "Listed", tmp_path / "Probed"
    _storage(listed, "Default", NOW_S - 60)
    (_storage(probed, "Default", NOW_S - 60) / "000004.log").mkdir()
    real_listdir, real_lstat = os.listdir, os.lstat

    def refuse_listing(path: object) -> list[str]:
        if Path(str(path)) == listed:
            raise PermissionError("invented")
        return real_listdir(path)

    def refuse_probe(path: object) -> os.stat_result:
        if Path(str(path)).name == "Local Extension Settings":
            raise PermissionError("invented")
        return real_lstat(path)

    monkeypatch.setattr(os, "listdir", refuse_listing)
    answers = read_claude_in_chrome(browser_dirs=[listed, probed], extension_ids=[EXTENSION])
    assert answers["run.last_active_at"]["missing"] == ["unreadable"]
    assert answers["run.last_active_at"]["value"] == "2026-12-10T18:59:00Z"
    monkeypatch.setattr(os, "lstat", refuse_probe)
    answers = read_claude_in_chrome(browser_dirs=[probed], extension_ids=[EXTENSION])
    assert answers["run.last_active_at"] == {"value": None, "strength": "unknown", "reason": "unreadable"}

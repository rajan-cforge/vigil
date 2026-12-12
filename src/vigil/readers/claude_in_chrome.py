"""Claude in Chrome's last-active time from its extension storage's modified dates (OBS-D21, OBS-D22).

Conversations are held in the claude.ai account, so activity, tool uses, credentials used and use itself are
held-in-vendor-account. For each Chromium profile (folders named Default and Profile <n>) the extension's storage is a
LevelDB at `Local Extension Settings/<extension id>/`, whose write-ahead `.log` file is modified when the extension
writes. That storage may hold session tokens, so no file is opened: only the modified time of each `.log` file is read,
and the latest across profiles is the last-active time. Settings writes count too, so it is likely, an upper bound.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from vigil.readers._common import _unknown

_PROFILE = re.compile(r"Default|Profile [0-9]{1,4}")
_HELD = ("activity.active_days", "activity.tool_uses", "credentials.used", "run.ever_used")


def _mode(path: Path, gaps: set[str]) -> int | None:
    """A path's mode without following a link; None when it is absent, with a gap when it cannot be probed."""
    try:
        return os.lstat(path).st_mode
    except FileNotFoundError:
        return None
    except OSError:
        gaps.add("unreadable")
        return None


def _folder(path: Path, gaps: set[str]) -> bool:
    """Whether path is a folder to look in: a link is not followed (not looked at), anything else in a folder's place
    cannot be read (unreadable), and absence is no gap."""
    mode = _mode(path, gaps)
    if mode is None or stat.S_ISDIR(mode):
        return mode is not None
    gaps.add("not-looked-at" if stat.S_ISLNK(mode) else "unreadable")
    return False


def _log_times(storage: Path, gaps: set[str]) -> list[float]:
    try:
        with os.scandir(storage) as entries:
            found = [(entry.name, entry.stat(follow_symlinks=False)) for entry in entries]
    except OSError:
        gaps.add("unreadable")
        return []
    times = []
    for name, info in found:
        if not name.endswith(".log"):
            continue
        if stat.S_ISLNK(info.st_mode):
            gaps.add("not-looked-at")
        elif stat.S_ISREG(info.st_mode):
            times.append(info.st_mtime)
    return times


def read_claude_in_chrome(*, browser_dirs: Sequence[Path], extension_ids: Sequence[str]) -> dict[str, object]:
    """The latest storage write of the extension across every profile of the browsers given, and what is held in the
    vendor's account."""
    gaps: set[str] = set()
    times: list[float] = []
    for browser in browser_dirs:
        if not _folder(browser, gaps):
            continue
        try:
            profiles = sorted(name for name in os.listdir(browser) if _PROFILE.fullmatch(name))
        except OSError:
            gaps.add("unreadable")
            continue
        for profile in profiles:
            if not _folder(browser / profile, gaps):
                continue
            for identifier in extension_ids:
                storage = browser / profile / "Local Extension Settings" / identifier
                if _folder(storage.parent, gaps) and _folder(storage, gaps):
                    times += _log_times(storage, gaps)
    answers: dict[str, object] = {field: _unknown("held-in-vendor-account") for field in _HELD}
    if not times:
        reason = "unreadable" if "unreadable" in gaps else min(gaps, default="cannot-be-known-from-disk")
        answers["run.last_active_at"] = _unknown(reason)
        return answers
    last = datetime.fromtimestamp(int(max(times)), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    answer: dict[str, object] = {"value": last, "strength": "likely", "basis": ["browser-profile", "file-metadata"]}
    if gaps:
        answer.update(coverage="partial", missing=sorted(gaps))
    answers["run.last_active_at"] = answer
    return answers

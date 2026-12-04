"""Metadata-only credential inventory for locations supplied by the scan."""

from __future__ import annotations

import stat
from collections import Counter
from collections.abc import Iterator
from os import stat_result
from pathlib import Path

# Claims X14 and G16 name these complete login-file locations.
_LOGIN_FILES = ((".codex", "auth.json"), (".gemini", "mcp-oauth-tokens.json"))
_FIELD = "credentials.in_reach"
_Observation = tuple[stat_result | None, str | None]


def _metadata(path: Path, *, directory: bool) -> _Observation:
    if not path.is_absolute():
        return None, "unreadable"
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError):
        return None, "unreadable"

    if stat.S_ISLNK(metadata.st_mode):
        return None, "not-looked-at"
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected_type(metadata.st_mode):
        return None, "unreadable"
    return metadata, None


def _file_metadata(path: Path) -> _Observation:
    parent, reason = _metadata(path.parent, directory=True)
    return (None, reason) if parent is None else _metadata(path, directory=False)


def _login_evidence(home: Path | None) -> Iterator[_Observation]:
    if home is None:
        yield None, "not-looked-at"
        return
    directory, reason = _metadata(home, directory=True)
    if directory is None:
        yield None, reason
        return
    for folder, filename in _LOGIN_FILES:
        yield _file_metadata(home / folder / filename)


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def read_credentials_in_reach(home: Path | None) -> dict[str, dict[str, object]]:
    """Count documented agent login files under the scan's supplied home."""
    missing = {"no-reader"}  # Other record-format credential kinds have no inventory here.
    inspected = False
    counted: set[tuple[int, int]] = set()
    counts: Counter[str] = Counter()
    for metadata, reason in _login_evidence(home):
        if reason is not None:
            missing.add(reason)
            continue
        inspected = True
        if metadata is None:
            continue
        identity = (metadata.st_dev, metadata.st_ino)
        if identity in counted:
            continue
        counted.add(identity)
        protection = "plain-file" if metadata.st_mode & 0o077 else "owner-only-file"
        counts[protection] += 1

    if not inspected:
        reason = "unreadable" if "unreadable" in missing else "not-looked-at"
        return {_FIELD: _unknown(reason)}

    entries = [
        {"kind": "agent-login-file", "count": count, "protection": protection}
        for protection, count in sorted(counts.items())
    ]
    return {
        _FIELD: {
            "value": entries,
            "strength": "exact",
            "basis": ["file-metadata"],
            "coverage": "partial",
            "missing": sorted(missing),
        },
    }

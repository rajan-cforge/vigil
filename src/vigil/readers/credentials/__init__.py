"""Metadata-only credential inventory for locations supplied by the scan."""

from __future__ import annotations

import stat
from collections import Counter
from collections.abc import Iterator
from os import stat_result
from pathlib import Path

# Claims X14 and G16 name these complete login-file locations.
_AGENT_LOGIN_FILES = {
    "codex-cli": (".codex", "auth.json"),
    "gemini-cli": (".gemini", "mcp-oauth-tokens.json"),
}
_DEVELOPER_LOCATIONS = (
    (".aws/credentials", "aws-long-lived-key"),
    # General AWS configuration can use SSO, static credentials or neither.
    (".aws/config", "other"),
    (".config/gcloud", "gcloud-config"),
    (".config/gh/hosts.yml", "github-cli-login"),
    (".kube/config", "kube-context"),
    (".docker/config.json", "docker-login"),
    (".npmrc", "package-registry-token"),
    (".netrc", "netrc-entry"),
    (".pypirc", "package-registry-token"),
)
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


def _login_evidence(home: Path) -> Iterator[_Observation]:
    directory, reason = _metadata(home, directory=True)
    if directory is None:
        yield None, reason
        return
    for folder, filename in _AGENT_LOGIN_FILES.values():
        yield _file_metadata(home / folder / filename)


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def read_credentials_in_reach(home: Path | None) -> dict[str, dict[str, object]]:
    """Count documented agent login files under the scan's supplied home."""
    if home is None:
        return {_FIELD: _unknown("not-looked-at")}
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
        counts[_file_protection(metadata)] += 1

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


def _file_protection(metadata: stat_result) -> str:
    return "plain-file" if metadata.st_mode & 0o077 else "owner-only-file"


def _answer(entries: list[dict[str, object]], strength: str, missing: set[str]) -> dict[str, dict[str, object]]:
    answer: dict[str, object] = {
        "value": entries,
        "strength": strength,
        "basis": ["file-metadata"],
        "coverage": "partial" if missing else "complete",
    }
    if missing:
        answer["missing"] = sorted(missing)
    return {_FIELD: answer}


def _location(home: Path, relative: str, *, directory: bool) -> _Observation:
    parts = Path(relative).parts
    path = home
    for part in parts[:-1]:
        path /= part
        metadata, gap = _metadata(path, directory=True)
        if metadata is None:
            return None, gap
    return _metadata(path / parts[-1], directory=directory)


def read_developer_credentials_in_reach(home: Path | None) -> dict[str, dict[str, object]]:
    """Count developer credential locations from metadata, with no file contents read."""
    if home is None:
        return {_FIELD: _unknown("not-looked-at")}
    root, gap = _metadata(home, directory=True)
    if root is None:
        return {_FIELD: _unknown(gap)} if gap else _answer([], "exact", set())

    inspected = False
    missing: set[str] = set()
    counts: Counter[tuple[str, str | None]] = Counter()
    seen: set[tuple[str, int, int]] = set()
    for relative, kind in _DEVELOPER_LOCATIONS:
        directory = kind == "gcloud-config"
        metadata, gap = _location(home, relative, directory=directory)
        if gap:
            missing.add(gap)
            continue
        inspected = True
        if metadata is None:
            continue
        identity = (kind, metadata.st_dev, metadata.st_ino)
        if identity in seen:
            continue
        seen.add(identity)
        counts[kind, None if directory else _file_protection(metadata)] += 1

    if not inspected:
        return {_FIELD: _unknown("unreadable" if "unreadable" in missing else "not-looked-at")}
    if counts:
        # These are counts of locations, not profiles, logins or tokens inside them.
        missing.add("cannot-be-known-from-disk")
    entries = [
        {"kind": kind, "count": count, "protection": protection or _unknown("cannot-be-known-from-disk")}
        for (kind, protection), count in counts.items()
    ]
    return _answer(entries, "likely" if counts else "exact", missing)


def read_agent_login_in_reach(home: Path | None, agent_id: str) -> dict[str, dict[str, object]]:
    """Count only the login file documented for this agent's registry ID."""
    if home is None:
        return {_FIELD: _unknown("not-looked-at")}
    location = _AGENT_LOGIN_FILES.get(agent_id)
    if location is None:
        return {_FIELD: _unknown("no-reader")}
    root, gap = _metadata(home, directory=True)
    if root is None:
        return {_FIELD: _unknown(gap)} if gap else _answer([], "exact", set())
    folder, filename = location
    metadata, gap = _file_metadata(home / folder / filename)
    if gap:
        return {_FIELD: _unknown(gap)}
    entries = (
        [{"kind": "agent-login-file", "count": 1, "protection": _file_protection(metadata)}]
        if metadata is not None
        else []
    )
    return _answer(entries, "exact", set())

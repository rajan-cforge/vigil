"""Find Claude Code projects from recorded directory names alone."""

from __future__ import annotations

import os
import re
import stat
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

_MAX_RECORDS = 256
_MAX_SEARCH_ENTRIES = 8_192
_MAX_ENCODED_PATH = 200
_ENCODED = re.compile(r"-[a-zA-Z0-9-]*")
_NON_ALPHANUMERIC = re.compile(r"[^a-zA-Z0-9]")


@dataclass(frozen=True)
class ClaudeProjects:
    """The scan's internal project paths and safe reason codes for gaps."""

    project_dirs: tuple[Path, ...] = field(repr=False)
    missing: tuple[str, ...] = ()


class _SearchLimit(Exception):
    pass


def _encoded(path: str) -> str:
    # Anthropic's Claude Agent SDK applies this substitution to NFC canonical paths:
    # github.com/anthropics/claude-agent-sdk-python/blob/main/src/claude_agent_sdk/_internal/sessions.py
    return _NON_ALPHANUMERIC.sub("-", unicodedata.normalize("NFC", path))


def _readable(path: Path) -> None:
    with os.scandir(path) as entries:
        next(entries, None)


def _match(root: Path, encoded_root: str, name: str) -> tuple[Path | None, set[str]]:
    missing: set[str] = set()
    matches: list[Path] = []
    left = _MAX_SEARCH_ENTRIES
    pending = [(root, encoded_root)]
    try:
        if stat.S_ISLNK(root.lstat().st_mode):
            return None, {"not-looked-at"}
        while pending:
            path, prefix = pending.pop()
            try:
                if prefix == name:
                    _readable(path)
                    matches.append(path)
                    continue
                with os.scandir(path) as entries:
                    for entry in entries:
                        if left <= 0:
                            raise _SearchLimit
                        left -= 1
                        separator = "" if path == Path("/") else "-"
                        candidate = f"{prefix}{separator}{_encoded(entry.name)}"
                        if name != candidate and not name.startswith(candidate + "-"):
                            continue
                        if entry.is_symlink():
                            missing.add("not-looked-at")
                        elif entry.is_dir(follow_symlinks=False):
                            pending.append((path / entry.name, candidate))
            except OSError:
                missing.add("unreadable")
    except _SearchLimit:
        missing.add("not-looked-at")
    except OSError:
        missing.add("unreadable")
    if len(matches) > 1 or (not matches and not missing):
        missing.add("cannot-be-known-from-disk")
    return (None, missing) if missing else (matches[0], set())


def discover_claude_projects(store: Path, search_root: Path) -> ClaudeProjects:
    """Find existing project folders under search_root whose encoded names appear in store."""
    if not store.is_absolute() or not search_root.is_absolute():
        return ClaudeProjects((), ("unreadable",))
    try:
        mode = store.lstat().st_mode
    except FileNotFoundError:
        return ClaudeProjects(())
    except OSError:
        return ClaudeProjects((), ("unreadable",))
    if stat.S_ISLNK(mode):
        return ClaudeProjects((), ("not-looked-at",))
    if not stat.S_ISDIR(mode):
        return ClaudeProjects((), ("unreadable",))

    paths: list[Path] = []
    missing: set[str] = set()
    encoded_root = _encoded(str(search_root))
    descendant_prefix = "-" if search_root == Path("/") else encoded_root + "-"
    try:
        with os.scandir(store) as records:
            for index, entry in enumerate(records):
                if index >= _MAX_RECORDS:
                    return ClaudeProjects((), ("not-looked-at", *sorted(missing - {"not-looked-at"})))
                name = entry.name
                try:
                    if entry.is_symlink():
                        missing.add("not-looked-at")
                    elif entry.is_dir(follow_symlinks=False):
                        _readable(store / name)
                        if (
                            len(name) > _MAX_ENCODED_PATH
                            or _ENCODED.fullmatch(name) is None
                            or (name != encoded_root and not name.startswith(descendant_prefix))
                        ):
                            missing.add("cannot-be-known-from-disk")
                            continue
                        path, issues = _match(search_root, encoded_root, name)
                        missing.update(issues)
                        if path is not None:
                            paths.append(path)
                except OSError:
                    missing.add("unreadable")
    except OSError:
        missing.add("unreadable")
    return ClaudeProjects(tuple(sorted(paths)), tuple(sorted(missing)))

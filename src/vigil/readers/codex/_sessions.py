"""Select Codex session metadata without retaining transcript text."""

from __future__ import annotations

import os
import stat
from collections.abc import Sequence
from pathlib import Path

from vigil.readers._json_stream import BadJson, JsonStream

_LIMIT = 16 * 1024 * 1024
_MODES = {"read-only": "read-only", "workspace-write": "workspace-write", "danger-full-access": "full-access"}


def _object(stream: JsonStream, fields: dict) -> None:
    seen: set[str] = set()

    def entry(key: str | object, line: int) -> None:
        if not isinstance(key, str):
            stream.skip_value(0)
        elif key in seen:
            raise BadJson
        else:
            seen.add(key)
            fields[key]()

    stream.scan_object(fields.keys(), entry)


def _record(stream: JsonStream) -> dict[str, str]:
    result: dict[str, str] = {}

    def choose(key: str, options: tuple[str, ...]) -> None:
        stream.ws()
        value = stream.match_string(options)
        if isinstance(value, str):
            result[key] = value

    def sandbox() -> None:
        _object(stream, {"type": lambda: choose("mode", tuple(_MODES))})

    def payload() -> None:
        if stream.ws() != 123:
            stream.skip_value(0)
            return
        _object(
            stream,
            {
                "originator": lambda: choose("originator", ("codex-tui",)),
                "approval_policy": lambda: choose("approval_policy", ("on-request", "never", "on-failure")),
                "sandbox_policy": sandbox,
            },
        )

    _object(stream, {"type": lambda: choose("type", ("session_meta", "turn_context")), "payload": payload})
    return result


def _read(path: Path) -> tuple[bool, set[str], set[str]]:
    if not path.is_absolute():
        return False, set(), {"unreadable"}
    found_meta = False
    terminal = False
    turns: set[str] = set()
    unclear = False
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb", buffering=0) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > _LIMIT:
                raise BadJson
            stream = JsonStream(source, max_bytes=_LIMIT, chunk_size=1)
            while stream.ws() != -1:
                record = _record(stream)
                stream.end_line()
                if record.get("type") == "session_meta":
                    if found_meta:
                        raise BadJson
                    found_meta = True
                    terminal = record.get("originator") == "codex-tui"
                elif record.get("type") == "turn_context":
                    mode = record.get("mode")
                    if mode is None:
                        unclear = True
                    else:
                        turns.add(_MODES[mode])
    except FileNotFoundError:
        return False, set(), set()
    except (OSError, ValueError):
        return False, set(), {"unreadable"}
    if not terminal:
        return False, set(), {"shared-with-another-agent"}
    return True, turns, {"unreadable"} if unclear else set()


def _session_evidence(agent_id: str, paths: Sequence[Path] | None) -> tuple[bool, set[str], set[str]]:
    """Return terminal-session presence, observed sandbox modes, and coverage gaps."""
    if paths is None:
        return False, set(), {"not-looked-at"}
    if agent_id != "codex-cli":
        return False, set(), {"shared-with-another-agent"}
    used = False
    modes: set[str] = set()
    gaps: set[str] = set()
    for path in paths:
        terminal, observed, missed = _read(path)
        used |= terminal
        modes.update(observed)
        gaps.update(missed)
    return used, modes, gaps

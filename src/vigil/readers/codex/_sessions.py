"""Select Codex session metadata without retaining transcript text."""

from __future__ import annotations

import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from vigil.readers._json_stream import MAX_TRANSCRIPT_BYTES, BadJson, JsonStream, _LimitExceeded
from vigil.readers.codex._modes import _APPROVALS, _starting_mode, _vendor_inferred_bypass

_LIMIT = MAX_TRANSCRIPT_BYTES
_CLI = ("codex-tui", "codex_exec")
_DESKTOP = ("Codex Desktop", "codex_work_desktop")
_LEGACY = "codex_cli_rs"
_MODES = {"read-only": "read-only", "workspace-write": "workspace-write", "danger-full-access": "full-access"}


class _SessionStream(JsonStream):
    in_record = False

    def _peek(self) -> int:
        # The shared JSON scanner treats line breaks as whitespace. A broken
        # JSONL record must stop at its own line instead of consuming the next one.
        byte = super()._peek()
        return -1 if self.in_record and byte in (10, 13) else byte


@dataclass
class _Evidence:
    used: bool = False
    vendor_inferred_bypass: bool = False
    sandboxes: set[str] = field(default_factory=set)
    modes: set[str] = field(default_factory=set)
    gaps: set[str] = field(default_factory=set)
    mode_gaps: set[str] = field(default_factory=set)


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

    def approval() -> None:
        if stream.ws() == 123:
            stream.skip_value(0)
            result["approval_policy"] = "granular"
        else:
            choose("approval_policy", _APPROVALS)

    def origin_source() -> None:
        if stream.ws() == 34:
            choose("source", ("cli", "exec"))
        else:
            stream.skip_value(0)

    def sandbox() -> None:
        _object(stream, {"type": lambda: choose("mode", tuple(_MODES))})

    def payload() -> None:
        if stream.ws() != 123:
            stream.skip_value(0)
            return
        _object(
            stream,
            {
                "originator": lambda: choose("originator", (*_CLI, *_DESKTOP, _LEGACY)),
                "source": origin_source,
                "approval_policy": approval,
                "sandbox_policy": sandbox,
            },
        )

    _object(stream, {"type": lambda: choose("type", ("session_meta", "turn_context")), "payload": payload})
    return result


def _owner(meta: dict[str, str]) -> str | None:
    origin = meta.get("originator")
    if origin in _CLI or (origin == _LEGACY and "source" in meta):
        return "codex-cli"
    if origin in _DESKTOP:
        return "chatgpt-desktop"
    return None


def _read(path: Path, agent_id: str) -> _Evidence:
    if not path.is_absolute():
        return _Evidence(gaps={"unreadable"})
    evidence = _Evidence()
    found_meta = False
    owner = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb", buffering=0) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > _LIMIT:
                raise BadJson
            stream = _SessionStream(source, max_bytes=_LIMIT)
            while stream.ws() != -1:
                try:
                    stream.in_record = True
                    try:
                        record = _record(stream)
                    finally:
                        stream.in_record = False
                    stream.end_line()
                except _LimitExceeded:
                    raise
                except BadJson:
                    stream.skip_to_newline()
                    evidence.gaps.add("unreadable")
                    continue
                if record.get("type") == "session_meta":
                    if found_meta:
                        raise BadJson
                    found_meta = True
                    owner = _owner(record)
                elif record.get("type") == "turn_context" and owner == agent_id:
                    sandbox = _MODES.get(record.get("mode", ""))
                    if sandbox is None:
                        evidence.gaps.add("unreadable")
                    else:
                        evidence.sandboxes.add(sandbox)
                    policy = record.get("approval_policy")
                    mode = _starting_mode(policy, sandbox)
                    if mode is None:
                        reason = "not-looked-at" if policy == "granular" else "cannot-be-known-from-disk"
                        evidence.mode_gaps.add(reason)
                    else:
                        evidence.vendor_inferred_bypass |= _vendor_inferred_bypass(policy, sandbox)
                        evidence.modes.add(mode)
    except FileNotFoundError:
        return _Evidence()
    except (OSError, ValueError):
        return _Evidence(gaps={"unreadable"})
    if owner is None:
        if not evidence.gaps:
            evidence.gaps.add("shared-with-another-agent")
    elif owner != agent_id:
        return _Evidence()
    evidence.used = owner == agent_id
    return evidence


def _session_evidence(agent_id: str, paths: Sequence[Path] | None) -> _Evidence:
    """Reduce corroborating sessions and keep gaps without retaining any machine text."""
    combined = _Evidence()
    if paths is None:
        combined.gaps.add("not-looked-at")
        return combined
    for path in paths:
        observed = _read(path, agent_id)
        combined.used |= observed.used
        combined.vendor_inferred_bypass |= observed.vendor_inferred_bypass
        combined.sandboxes.update(observed.sandboxes)
        combined.modes.update(observed.modes)
        combined.gaps.update(observed.gaps)
        combined.mode_gaps.update(observed.mode_gaps)
    return combined

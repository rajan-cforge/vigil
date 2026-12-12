"""OpenClaw's session transcripts through the shared transcript core (`activity`, `run.*`, `credentials.used`).

Layout and format: OBS-D19 and OBS-D22 (the owner's Mac, names only), and OpenClaw 2026.4.1's installed docs,
reference/session-management-compaction.md: `~/.openclaw/agents/<agentId>/sessions/<sessionId>.jsonl`, a `session`
header line and then entries; a `message` entry's message.role is user, assistant or toolResult. Every agent folder is
read; `*.jsonl.reset.<time>` archives are superseded and not read. A tool call is an assistant content item with a
`name`; its `arguments.command` is reduced to program names and its path arguments to credential markers, as for
Antigravity CLI. A tool's result is not a second use. Tool names: the groups in docs/tools/index.md.
"""

from __future__ import annotations

import stat
from datetime import datetime
from pathlib import Path

from vigil.readers._common import (
    _FILE_TOOL_KINDS,
    _PATH_CRED_KINDS,
    _SHELL_CRED_KINDS,
    _read_transcript_activity,
    _ToolHit,
)
from vigil.readers._json_stream import MAX_TRANSCRIPT_BYTES, JsonStream
from vigil.readers.antigravity_cli_transcripts import _scan_args
from vigil.readers.claude_code_transcripts import _collect_jsonl_in_dir, _safe_dir_entries

AGENTS_RELPATH = Path(".openclaw/agents")
_TOOL_KINDS = {
    "exec": "shell",
    "bash": "shell",
    "process": "shell",
    "read": "file-read",
    "write": "file-write",
    "edit": "file-edit",
    "apply_patch": "file-edit",
    "web_search": "web-search",
    "web_fetch": "web-fetch",
    "sessions_spawn": "subagent",
}
_ROLES = ("user", "assistant")


def default_openclaw_agents_dir(home: Path) -> Path:
    """OpenClaw's agents folder for home, each agent's sessions beneath it."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return home / AGENTS_RELPATH


def _scan_call(stream: JsonStream) -> _ToolHit | None:
    if stream.ws() != 123:
        stream.skip_value(3)
        return None
    tool_id: bytes | None = None
    kind: str | None = None
    progs: tuple[str, ...] = ()
    marker: str | None = None

    def on_field(key: str | object, _line: int) -> None:
        nonlocal tool_id, kind, progs, marker
        if key == "id":
            stream.ws()
            tool_id = stream.hash_string()
        elif key == "name":
            stream.ws()
            matched = stream.match_string(tuple(_TOOL_KINDS))
            kind = _TOOL_KINDS[matched] if isinstance(matched, str) else "other"
        elif key == "arguments":
            progs, marker = _scan_args(stream)
        else:
            stream.skip_value(4)

    stream.scan_object(("id", "name", "arguments"), on_field)
    if kind is None:
        return None
    creds: tuple[tuple[str, str, str], ...] = ()
    if kind == "shell" and progs:
        creds = tuple((_SHELL_CRED_KINDS[program], "default-use", "likely") for program in progs)
    elif kind in _FILE_TOOL_KINDS and marker is not None:
        creds = ((_PATH_CRED_KINDS[marker], "named-in-command", "exact"),)
    return (tool_id, kind, creds)


def _scan_message(stream: JsonStream, uses: list[_ToolHit]) -> str | None:
    role: str | None = None

    def on_field(key: str | object, _line: int) -> None:
        nonlocal role
        if key == "role" and stream.ws() == 34:
            matched = stream.match_string(_ROLES)
            role = matched if isinstance(matched, str) else None
        elif key == "content" and stream.ws() == 91:

            def on_item() -> None:
                hit = _scan_call(stream)
                if hit is not None:
                    uses.append(hit)

            stream.scan_array(on_item)
        else:
            stream.skip_value(2)

    stream.scan_object(("role", "content"), on_field)
    return role


def _scan_record(stream: JsonStream) -> tuple[str | None, str | None, list[_ToolHit]]:
    is_message = False
    role: str | None = None
    when: str | None = None
    uses: list[_ToolHit] = []

    def on_root(key: str | object, _line: int) -> None:
        nonlocal is_message, role, when
        if key == "type" and stream.ws() == 34:
            is_message = stream.match_string(("message",)) == "message"
        elif key == "timestamp":
            stream.ws()
            when = stream.read_iso_timestamp()
        elif key == "message" and stream.ws() == 123:
            role = _scan_message(stream, uses)
        else:
            stream.skip_value(1)

    stream.scan_object(("type", "timestamp", "message"), on_root)
    return (role if is_message else None, when, uses)


def _collect_sessions(agents_dir: Path) -> tuple[list[Path], set[str], bool]:
    missing: set[str] = set()
    agents, absent = _safe_dir_entries(agents_dir, missing)
    if agents is None:
        return ([], missing, absent)
    files: list[Path] = []
    for agent, info in agents:
        if stat.S_ISLNK(info.st_mode):
            missing.add("not-looked-at")
        elif stat.S_ISDIR(info.st_mode):
            sessions, _absent = _safe_dir_entries(agent / "sessions", missing)
            _collect_jsonl_in_dir(sessions or [], files, missing)
    return (files, missing, False)


def read_openclaw_transcripts(
    *, agents_dir: Path, observed_at: datetime, max_file_bytes: int = MAX_TRANSCRIPT_BYTES
) -> dict[str, object]:
    """Stream every OpenClaw agent's sessions to count activity, tool uses and credentials used."""
    return _read_transcript_activity(
        transcripts_dir=agents_dir,
        observed_at=observed_at,
        max_file_bytes=max_file_bytes,
        collect=_collect_sessions,
        parse=_scan_record,
        user_type="user",
        tool_type="assistant",
        absence_basis=("transcript",),
    )

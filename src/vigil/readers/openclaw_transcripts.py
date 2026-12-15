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
    _collect_jsonl_in_dir,
    _read_transcript_activity,
    _safe_dir_entries,
    _scan_args,
    _tool_credentials,
    _ToolHit,
)
from vigil.readers._json_stream import MAX_TRANSCRIPT_BYTES, BadJson, JsonStream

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
    return (tool_id, kind, _tool_credentials(kind, progs, marker))


def _scan_message(stream: JsonStream, uses: list[_ToolHit]) -> tuple[str | None, bool]:
    """A message's role, if user or assistant, and whether its shape is malformed: a role that is absent or not a
    string, or a user or assistant content that is neither a list nor a string. Another role's content is not read."""
    role: str | None = None
    role_ok = False
    content_ok = True

    def on_field(key: str | object, _line: int) -> None:
        nonlocal role, role_ok, content_ok
        byte = stream.ws()
        if key == "role" and byte == 34:
            matched = stream.match_string(_ROLES)
            role, role_ok = (matched if isinstance(matched, str) else None), True
        elif key == "content" and byte == 91:

            def on_item() -> None:
                hit = _scan_call(stream)
                if hit is not None:
                    uses.append(hit)

            stream.scan_array(on_item)
        else:
            content_ok = content_ok and (key != "content" or byte == 34)
            stream.skip_value(2)

    stream.scan_object(("role", "content"), on_field)
    return role, not role_ok or (role is not None and not content_ok)


def _scan_record(stream: JsonStream) -> tuple[str | None, str | None, list[_ToolHit]]:
    """A `message` entry's role, time and tool calls; one whose message has the wrong shape is a bad line (BadJson),
    which the transcript core skips and records as unreadable."""
    is_message = False
    malformed = True
    role: str | None = None
    when: str | None = None
    uses: list[_ToolHit] = []

    def on_root(key: str | object, _line: int) -> None:
        nonlocal is_message, malformed, role, when
        if key == "type":
            if stream.ws() != 34:
                raise BadJson  # An entry whose type is not text: whether it is a message cannot be told.
            is_message = stream.match_string(("message",)) == "message"
        elif key == "timestamp":
            stream.ws()
            when = stream.read_iso_timestamp()
        elif key == "message" and stream.ws() == 123:
            role, malformed = _scan_message(stream, uses)
        else:
            stream.skip_value(1)

    stream.scan_object(("type", "timestamp", "message"), on_root)
    if not is_message:
        return (None, when, uses)
    if malformed:
        raise BadJson
    return (role, when, uses)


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

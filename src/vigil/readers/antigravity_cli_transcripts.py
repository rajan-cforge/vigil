"""Zero-buffer Antigravity CLI transcript reader (`activity`, `run.*`, `credentials.used`, AG9).

Documented layout (docs/claims.md AG9, docs/record-format.md):
- Transcripts live at `~/.gemini/antigravity-cli/brain/<conversation-id>/.system_generated/logs/transcript.jsonl`.
- Counts activity dates, tool uses, and `credentials.used` in the 7-day UTC window ending on the
  UTC date of `observed_at` (inclusive), using only INV-A allowed matching: declared shell
  program basenames (`aws`, `gh`, `ssh`, `security`, `gcloud`, `az`, `op`, `kubectl`) at the
  start of every command segment past leading assignments and wrappers, and file-tool target
  paths matched against the credential locations in `rules.py`. Activity answers carry no evidence.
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
from vigil.readers._common import WINDOW_DAYS as WINDOW_DAYS
from vigil.readers._json_stream import MAX_TRANSCRIPT_BYTES, JsonStream

TRANSCRIPTS_DIR_RELPATH = Path(".gemini/antigravity-cli/brain")
_TRANSCRIPT_SUBPATH = Path(".system_generated/logs/transcript.jsonl")

_TOOL_KINDS = {
    "run_command": "shell",
    "read_file": "file-read",
    "view_file": "file-read",
    "view_file_outline": "file-read",
    "view_code_item": "file-read",
    "find_by_name": "file-read",
    "grep_search": "file-read",
    "list_dir": "file-read",
    "write_file": "file-write",
    "write_to_file": "file-write",
    "edit_file": "file-edit",
    "replace_file_content": "file-edit",
    "multi_replace_file_content": "file-edit",
    "read_url_content": "web-fetch",
    "search_web": "web-search",
    "invoke_subagent": "subagent",
    "mcp_": "tool-server-call",
    "mcp__": "tool-server-call",
}
_EXACT_TOOLS = tuple(k for k in _TOOL_KINDS if not k.startswith("mcp_"))
_TOOL_PREFIXES = ("mcp__", "mcp_")
_CMD_KEYS = ("CommandLine", "command")
_PATH_KEYS = ("Path", "TargetFile", "AbsolutePath", "SearchPath", "path", "file_path")
_ARG_KEYS = (*_CMD_KEYS, *_PATH_KEYS)


def default_antigravity_cli_transcripts_dir(home: Path) -> Path:
    """Return the documented Antigravity CLI transcripts brain directory for `home`."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return home / TRANSCRIPTS_DIR_RELPATH


def _scan_args(stream: JsonStream) -> tuple[tuple[str, ...], str | None]:
    if stream.ws() != 123:
        stream.skip_value(3)
        return ((), None)
    cmd_progs: tuple[str, ...] = ()
    path_marker: str | None = None

    def on_arg(k: str | object, _ln: int) -> None:
        nonlocal cmd_progs, path_marker
        if k in _CMD_KEYS and stream.ws() == 34:
            cmd_progs = stream.match_command_programs(_SHELL_CRED_KINDS)
        elif k in _PATH_KEYS and stream.ws() == 34:
            hit = stream.match_path_markers(_PATH_CRED_KINDS)
            if hit is not None:
                path_marker = hit
        else:
            stream.skip_value(4)

    stream.scan_object(_ARG_KEYS, on_arg)
    return (cmd_progs, path_marker)


def _scan_tool_call(stream: JsonStream) -> _ToolHit | None:
    if stream.ws() != 123:
        stream.skip_value(2)
        return None
    tool_id: bytes | None = None
    kind = "other"
    cmd_progs: tuple[str, ...] = ()
    path_marker: str | None = None

    def on_tc(k: str | object, _ln: int) -> None:
        nonlocal tool_id, kind, cmd_progs, path_marker
        if k == "id":
            stream.ws()
            tool_id = stream.hash_string()
        elif k == "name":
            stream.ws()
            matched = stream.match_string(_EXACT_TOOLS, prefixes=_TOOL_PREFIXES)
            kind = _TOOL_KINDS[matched] if isinstance(matched, str) else "other"
        elif k == "args":
            cmd_progs, path_marker = _scan_args(stream)
        else:
            stream.skip_value(3)

    stream.scan_object(("id", "name", "args"), on_tc)
    creds: tuple[tuple[str, str, str], ...] = ()
    if kind == "shell" and cmd_progs:
        creds = tuple((_SHELL_CRED_KINDS[p], "default-use", "likely") for p in cmd_progs)
    elif kind in _FILE_TOOL_KINDS and path_marker is not None:
        creds = ((_PATH_CRED_KINDS[path_marker], "named-in-command", "exact"),)
    return (tool_id, kind, creds)


def _scan_record(stream: JsonStream) -> tuple[str | None, str | None, list[_ToolHit]]:
    rec_type: str | None = None
    rec_ts: str | None = None
    uses: list[_ToolHit] = []

    def on_root(k: str | object, _ln: int) -> None:
        nonlocal rec_type, rec_ts
        if k == "type":
            stream.ws()
            raw = stream.match_string(("USER_INPUT", "PLANNER_RESPONSE"))
            rec_type = raw if isinstance(raw, str) else None
        elif k in ("created_at", "timestamp"):
            stream.ws()
            rec_ts = stream.read_iso_timestamp()
        elif k == "tool_calls":

            def on_item() -> None:
                hit = _scan_tool_call(stream)
                if hit is not None:
                    uses.append(hit)

            stream.scan_array(on_item)
        else:
            stream.skip_value(1)

    stream.scan_object(("type", "created_at", "timestamp", "tool_calls"), on_root)
    return (rec_type, rec_ts, uses)


def _collect_transcripts(brain_dir: Path) -> tuple[list[Path], set[str], bool]:
    missing: set[str] = set()
    try:
        st = brain_dir.lstat()
    except FileNotFoundError:
        return ([], missing, True)
    except OSError:
        missing.add("unreadable")
        return ([], missing, False)
    if stat.S_ISLNK(st.st_mode):
        missing.add("not-looked-at")
        return ([], missing, False)
    if not stat.S_ISDIR(st.st_mode):
        missing.add("unreadable")
        return ([], missing, False)
    try:
        children = sorted(brain_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        missing.add("unreadable")
        return ([], missing, False)

    files: list[Path] = []
    for child in children:
        try:
            cst = child.lstat()
        except OSError:
            missing.add("unreadable")
            continue
        if stat.S_ISLNK(cst.st_mode):
            missing.add("not-looked-at")
            continue
        if not stat.S_ISDIR(cst.st_mode):
            continue
        tpath = child / _TRANSCRIPT_SUBPATH
        try:
            tst = tpath.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            missing.add("unreadable")
            continue
        if stat.S_ISLNK(tst.st_mode):
            missing.add("not-looked-at")
            continue
        files.append(tpath)
    return (files, missing, False)


def read_antigravity_cli_transcripts(
    *,
    transcripts_dir: Path,
    observed_at: datetime,
    max_file_bytes: int = MAX_TRANSCRIPT_BYTES,
) -> dict[str, object]:
    """Stream Antigravity CLI transcripts to count activity, tool uses, and credentials used."""
    return _read_transcript_activity(
        transcripts_dir=transcripts_dir,
        observed_at=observed_at,
        max_file_bytes=max_file_bytes,
        collect=_collect_transcripts,
        parse=_scan_record,
        user_type="USER_INPUT",
        tool_type="PLANNER_RESPONSE",
        absence_basis=("transcript",),
    )

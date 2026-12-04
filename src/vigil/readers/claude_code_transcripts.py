"""Zero-buffer Claude Code transcript reader (`activity`, `run.ever_used`, `run.last_active_on`, `credentials.used`).

Documented layout (docs/claims.md K25 & point 11, docs/record-format.md):
- Transcripts live as JSONL under `~/.claude/projects/<project>/<session-id>.jsonl` and
  `~/.claude/projects/<project>/<session-id>/subagents/*.jsonl`.
- Counts activity dates and `tool_use` kinds in the 7-day UTC window ending on the UTC date of
  `observed_at` (inclusive), deduplicating `tool_use` blocks once per `id` via a streaming
  SHA-256 digest without retaining any transcript text, prompts, command lines, paths, or
  MCP server/tool names (INV-A).
- Because command text is never inspected, `credentials.used` is `[]` (`complete`) only when
  zero tool uses occurred with complete coverage, and `unknown` (`not-looked-at`) otherwise.
"""

from __future__ import annotations

import os
import stat
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from vigil.readers._json_stream import MAX_TRANSCRIPT_BYTES, BadJson, JsonStream, read_jsonl_file_recovering

TRANSCRIPTS_DIR_RELPATH = Path(".claude/projects")
WINDOW_DAYS = 7

_TOOL_KINDS = {
    "Bash": "shell",
    "PowerShell": "shell",
    "Read": "file-read",
    "Glob": "file-read",
    "Grep": "file-read",
    "LS": "file-read",
    "NotebookRead": "file-read",
    "Write": "file-write",
    "Edit": "file-edit",
    "MultiEdit": "file-edit",
    "NotebookEdit": "file-edit",
    "WebFetch": "web-fetch",
    "WebSearch": "web-search",
    "Task": "subagent",
    "Agent": "subagent",
    "mcp__": "tool-server-call",
}
_EXACT_TOOLS = tuple(k for k in _TOOL_KINDS if k != "mcp__")
_TOOL_PREFIXES = ("mcp__",)


def default_claude_code_transcripts_dir(home: Path) -> Path:
    """Return the documented Claude Code transcripts directory for `home`."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return home / TRANSCRIPTS_DIR_RELPATH


def _scan_block(stream: JsonStream) -> tuple[bytes | None, str] | None:
    if stream.ws() != 123:
        stream.skip_value(3)
        return None
    is_tool = False
    tool_id: bytes | None = None
    kind = "other"

    def on_field(k: str | object, _ln: int) -> None:
        nonlocal is_tool, tool_id, kind
        if k == "type":
            stream.ws()
            is_tool = stream.match_string(("tool_use",)) == "tool_use"
        elif k == "id":
            stream.ws()
            tool_id = stream.hash_string()
        elif k == "name":
            stream.ws()
            matched = stream.match_string(_EXACT_TOOLS, prefixes=_TOOL_PREFIXES)
            kind = _TOOL_KINDS[matched] if isinstance(matched, str) else "other"
        else:
            stream.skip_value(4)

    stream.scan_object(("type", "id", "name"), on_field)
    return (tool_id, kind) if is_tool else None


def _scan_message(stream: JsonStream) -> list[tuple[bytes | None, str]]:
    uses: list[tuple[bytes | None, str]] = []

    def on_msg(k: str | object, _ln: int) -> None:
        if k == "content":
            byte = stream.ws()
            if byte == 91:

                def on_item() -> None:
                    item = _scan_block(stream)
                    if item is not None:
                        uses.append(item)

                stream.scan_array(on_item)
            elif byte == 34:
                stream.match_string(())
            else:
                raise BadJson
        else:
            stream.skip_value(2)

    stream.scan_object(("content",), on_msg)
    return uses


def _scan_record(stream: JsonStream) -> tuple[str | None, str | None, list[tuple[bytes | None, str]]]:
    rec_type: str | None = None
    rec_date: str | None = None
    uses: list[tuple[bytes | None, str]] = []

    def on_root(k: str | object, _ln: int) -> None:
        nonlocal rec_type, rec_date
        if k == "type":
            stream.ws()
            raw = stream.match_string(("user", "assistant"))
            rec_type = raw if isinstance(raw, str) else None
        elif k == "timestamp":
            stream.ws()
            rec_date = stream.read_iso_date()
        elif k == "message":
            uses.extend(_scan_message(stream))
        else:
            stream.skip_value(1)

    stream.scan_object(("type", "timestamp", "message"), on_root)
    return (rec_type, rec_date, uses)


def _safe_dir_entries(folder: Path, missing: set[str]) -> tuple[list[tuple[Path, os.stat_result]] | None, bool]:
    try:
        st = folder.lstat()
    except FileNotFoundError:
        return (None, True)
    except OSError:
        missing.add("unreadable")
        return (None, False)
    if stat.S_ISLNK(st.st_mode):
        missing.add("not-looked-at")
        return (None, False)
    if not stat.S_ISDIR(st.st_mode):
        missing.add("unreadable")
        return (None, False)
    try:
        children = sorted(folder.iterdir(), key=lambda p: p.name)
    except OSError:
        missing.add("unreadable")
        return (None, False)
    out: list[tuple[Path, os.stat_result]] = []
    for child in children:
        try:
            cst = child.lstat()
        except OSError:
            missing.add("unreadable")
            continue
        out.append((child, cst))
    return (out, False)


def _collect_jsonl_in_dir(entries: list[tuple[Path, os.stat_result]], out: list[Path], missing: set[str]) -> None:
    for entry, st in entries:
        if stat.S_ISLNK(st.st_mode):
            missing.add("not-looked-at")
        elif not stat.S_ISDIR(st.st_mode) and entry.name.endswith(".jsonl"):
            out.append(entry)


def _collect_transcript_files(transcripts_dir: Path) -> tuple[list[Path], set[str], bool]:
    missing: set[str] = set()
    root_entries, absent = _safe_dir_entries(transcripts_dir, missing)
    if absent or root_entries is None:
        return ([], missing, absent)
    files: list[Path] = []
    for proj, pst in root_entries:
        if stat.S_ISLNK(pst.st_mode):
            missing.add("not-looked-at")
            continue
        if not stat.S_ISDIR(pst.st_mode):
            continue
        proj_entries, _ = _safe_dir_entries(proj, missing)
        if proj_entries is None:
            continue
        _collect_jsonl_in_dir(proj_entries, files, missing)
        for item, ist in proj_entries:
            if not stat.S_ISLNK(ist.st_mode) and stat.S_ISDIR(ist.st_mode):
                sub_entries, _ = _safe_dir_entries(item / "subagents", missing)
                if sub_entries is not None:
                    _collect_jsonl_in_dir(sub_entries, files, missing)
    return (files, missing, False)


def _primary_reason(missing: set[str]) -> str:
    return "unreadable" if "unreadable" in missing else "not-looked-at"


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def read_claude_code_transcripts(
    *,
    transcripts_dir: Path,
    observed_at: datetime,
    max_file_bytes: int = MAX_TRANSCRIPT_BYTES,
) -> dict[str, object]:
    """Stream Claude Code transcripts to count activity and tool uses without retaining text."""
    if not isinstance(transcripts_dir, Path):
        raise TypeError("transcripts_dir must be a Path")
    if not isinstance(observed_at, datetime):
        raise TypeError("observed_at must be a datetime")
    if observed_at.tzinfo is None:
        raise ValueError("observed_at must be timezone-aware")
    if isinstance(max_file_bytes, bool) or not isinstance(max_file_bytes, int) or max_file_bytes <= 0:
        raise ValueError("max_file_bytes must be a positive int")

    end_date = observed_at.astimezone(UTC).date()
    start_iso = (end_date - timedelta(days=WINDOW_DAYS - 1)).isoformat()
    end_iso = end_date.isoformat()

    files, missing, absent = _collect_transcript_files(transcripts_dir)
    active_dates: set[str] = set()
    tool_uses: Counter[str] = Counter()
    seen_tool_ids: set[bytes] = set()
    ever_used = False
    last_active: str | None = None
    read_ok = absent or (not files and not missing)

    def on_record(stream: JsonStream) -> None:
        nonlocal ever_used, last_active
        rec_type, rec_date, uses = _scan_record(stream)
        if rec_type not in ("user", "assistant"):
            return
        ever_used = True
        if rec_date is None:
            missing.add("unreadable")
            return
        if last_active is None or rec_date > last_active:
            last_active = rec_date
        if start_iso <= rec_date <= end_iso:
            active_dates.add(rec_date)
            if rec_type == "assistant":
                for tid, kind in uses:
                    if tid is not None:
                        if tid in seen_tool_ids:
                            continue
                        seen_tool_ids.add(tid)
                    tool_uses[kind] += 1

    for path in files:
        status, skipped = read_jsonl_file_recovering(path, on_record, max_bytes=max_file_bytes)
        if status == "ok":
            read_ok = True
            if skipped > 0:
                missing.add("unreadable")
        else:
            missing.add("unreadable")

    if not read_ok:
        reason = _primary_reason(missing)
        return {
            "activity.window_days": WINDOW_DAYS,
            "activity.active_days": _unknown(reason),
            "activity.tool_uses": _unknown(reason),
            "run.ever_used": _unknown(reason),
            "run.last_active_on": _unknown(reason),
            "credentials.used": _unknown(reason),
        }

    active_ans: dict[str, object] = {"value": len(active_dates), "strength": "exact", "basis": ["transcript"]}
    tools_ans: dict[str, object] = {
        "value": dict(sorted(tool_uses.items())),
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "partial" if missing else "complete",
    }
    if missing:
        sorted_missing = sorted(missing)
        active_ans["coverage"] = "partial"
        active_ans["missing"] = sorted_missing
        tools_ans["missing"] = sorted_missing

    out: dict[str, object] = {
        "activity.window_days": WINDOW_DAYS,
        "activity.active_days": active_ans,
        "activity.tool_uses": tools_ans,
    }
    if ever_used:
        out["run.ever_used"] = {"value": "yes", "strength": "exact", "basis": ["transcript"]}
        if last_active is not None:
            last_ans: dict[str, object] = {"value": last_active, "strength": "exact", "basis": ["transcript"]}
            if missing:
                last_ans["coverage"] = "partial"
                last_ans["missing"] = sorted(missing)
            out["run.last_active_on"] = last_ans
        else:
            out["run.last_active_on"] = _unknown(_primary_reason(missing))
    elif missing:
        reason = _primary_reason(missing)
        out["run.ever_used"] = _unknown(reason)
        out["run.last_active_on"] = _unknown(reason)
    else:
        out["run.ever_used"] = {"value": "no", "strength": "exact", "basis": ["transcript"]}

    if not tool_uses and not missing:
        out["credentials.used"] = {
            "value": [],
            "strength": "exact",
            "basis": ["transcript"],
            "coverage": "complete",
            "window_days": WINDOW_DAYS,
        }
    else:
        out["credentials.used"] = _unknown("not-looked-at")
    return out

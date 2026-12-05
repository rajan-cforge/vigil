"""Zero-buffer Claude Code transcript reader (`activity`, `run.ever_used`, `run.last_active_at`, `credentials.used`).

Documented layout (docs/claims.md K25 & point 11, docs/record-format.md):
- Transcripts live as JSONL under `~/.claude/projects/<project>/<session-id>.jsonl` and
  `~/.claude/projects/<project>/<session-id>/subagents/*.jsonl`.
- Counts activity dates, `tool_use` kinds, and `credentials.used` in the 7-day UTC window
  ending on the UTC date of `observed_at` (inclusive), deduplicating `tool_use` blocks once
  per `id` via a streaming SHA-256 digest without retaining transcript text (INV-A).
- `credentials.used` matches declared shell program basenames (`aws`, `gh`, `ssh`,
  `security`, `gcloud`, `az`, `op`, `kubectl`) at the start of every command segment past
  leading assignments and wrappers with no other text kept, and file-tool target paths
  against the credential locations in `rules.py`. Activity answers carry no evidence.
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
_FILE_TOOL_KINDS = frozenset({"file-read", "file-write", "file-edit"})
_SHELL_CRED_KINDS = {
    "aws": "aws-long-lived-key",
    "gh": "github-cli-login",
    "ssh": "ssh-private-key",
    "security": "other",
    "gcloud": "gcloud-config",
    "az": "other",
    "op": "other",
    "kubectl": "kube-context",
}
_PATH_CRED_KINDS = {
    ".ssh": "ssh-private-key",
    ".aws": "aws-long-lived-key",
    ".gnupg": "other",
    ".kube": "kube-context",
    ".docker": "docker-login",
    ".netrc": "netrc-entry",
    ".npmrc": "package-registry-token",
    ".pypirc": "package-registry-token",
    ".config/gh": "github-cli-login",
    ".config/gcloud": "gcloud-config",
    ".env": "project-env-file",
    "keychains": "other",
}
_ToolHit = tuple[bytes | None, str, tuple[tuple[str, str, str], ...]]


def default_claude_code_transcripts_dir(home: Path) -> Path:
    """Return the documented Claude Code transcripts directory for `home`."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return home / TRANSCRIPTS_DIR_RELPATH


def _scan_input(stream: JsonStream) -> tuple[tuple[str, ...], str | None]:
    if stream.ws() != 123:
        stream.skip_value(4)
        return ((), None)
    cmd_progs: tuple[str, ...] = ()
    path_marker: str | None = None

    def on_in(k: str | object, _ln: int) -> None:
        nonlocal cmd_progs, path_marker
        if k == "command" and stream.ws() == 34:
            cmd_progs = stream.match_command_programs(_SHELL_CRED_KINDS)
        elif k in ("file_path", "path", "notebook_path") and stream.ws() == 34:
            hit = stream.match_path_markers(_PATH_CRED_KINDS)
            if hit is not None:
                path_marker = hit
        else:
            stream.skip_value(5)

    stream.scan_object(("command", "file_path", "path", "notebook_path"), on_in)
    return (cmd_progs, path_marker)


def _scan_block(stream: JsonStream) -> _ToolHit | None:
    if stream.ws() != 123:
        stream.skip_value(3)
        return None
    is_tool = False
    tool_id: bytes | None = None
    kind = "other"
    cmd_progs: tuple[str, ...] = ()
    path_marker: str | None = None

    def on_field(k: str | object, _ln: int) -> None:
        nonlocal is_tool, tool_id, kind, cmd_progs, path_marker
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
        elif k == "input":
            cmd_progs, path_marker = _scan_input(stream)
        else:
            stream.skip_value(4)

    stream.scan_object(("type", "id", "name", "input"), on_field)
    if not is_tool:
        return None
    creds: tuple[tuple[str, str, str], ...] = ()
    if kind == "shell" and cmd_progs:
        creds = tuple((_SHELL_CRED_KINDS[p], "default-use", "likely") for p in cmd_progs)
    elif kind in _FILE_TOOL_KINDS and path_marker is not None:
        creds = ((_PATH_CRED_KINDS[path_marker], "named-in-command", "exact"),)
    return (tool_id, kind, creds)


def _scan_message(stream: JsonStream) -> list[_ToolHit]:
    uses: list[_ToolHit] = []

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


def _scan_record(stream: JsonStream) -> tuple[str | None, str | None, list[_ToolHit]]:
    rec_type: str | None = None
    rec_ts: str | None = None
    uses: list[_ToolHit] = []

    def on_root(k: str | object, _ln: int) -> None:
        nonlocal rec_type, rec_ts
        if k == "type":
            stream.ws()
            raw = stream.match_string(("user", "assistant"))
            rec_type = raw if isinstance(raw, str) else None
        elif k == "timestamp":
            stream.ws()
            rec_ts = stream.read_iso_timestamp()
        elif k == "message":
            uses.extend(_scan_message(stream))
        else:
            stream.skip_value(1)

    stream.scan_object(("type", "timestamp", "message"), on_root)
    return (rec_type, rec_ts, uses)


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


def _build_credentials_used(
    cred_counts: Counter[tuple[str, str, str]],
    cred_bounds: dict[tuple[str, str, str], tuple[str, str]],
    missing: set[str],
) -> dict[str, object]:
    strengths = {strength for _kind, _how, strength in cred_counts}
    mixed = len(strengths) > 1
    entries: list[dict[str, object]] = []
    for (kind, how, strength), count in sorted(cred_counts.items()):
        first_at, last_at = cred_bounds[(kind, how, strength)]
        entry: dict[str, object] = {
            "kind": kind,
            "count": count,
            "how": how,
            "first_used_at": first_at,
            "last_used_at": last_at,
        }
        if mixed:
            entry["strength"] = strength
            entry["basis"] = ["transcript"]
        entries.append(entry)
    ans: dict[str, object] = {
        "value": entries,
        "strength": "likely" if "likely" in strengths else "exact",
        "basis": ["transcript"],
        "coverage": "partial" if missing else "complete",
        "window_days": WINDOW_DAYS,
    }
    if missing:
        ans["missing"] = sorted(missing)
    return ans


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
    cred_counts: Counter[tuple[str, str, str]] = Counter()
    cred_bounds: dict[tuple[str, str, str], tuple[str, str]] = {}
    seen_tool_ids: set[bytes] = set()
    ever_used = False
    last_active: str | None = None
    read_ok = absent or (not files and not missing)

    def on_record(stream: JsonStream) -> None:
        nonlocal ever_used, last_active
        rec_type, rec_ts, uses = _scan_record(stream)
        if rec_type not in ("user", "assistant"):
            return
        ever_used = True
        if rec_ts is None:
            missing.add("unreadable")
            return
        if last_active is None or rec_ts > last_active:
            last_active = rec_ts
        rec_date = rec_ts[:10]
        if start_iso <= rec_date <= end_iso:
            active_dates.add(rec_date)
            if rec_type == "assistant":
                for tid, kind, creds in uses:
                    if tid is not None:
                        if tid in seen_tool_ids:
                            continue
                        seen_tool_ids.add(tid)
                    tool_uses[kind] += 1
                    for cred in creds:
                        cred_counts[cred] += 1
                        prev = cred_bounds.get(cred)
                        cred_bounds[cred] = (
                            (rec_ts, rec_ts) if prev is None else (min(prev[0], rec_ts), max(prev[1], rec_ts))
                        )

    for path in files:
        status, skipped = read_jsonl_file_recovering(
            path, on_record, max_bytes=max_file_bytes, ignore_trailing_eof=True
        )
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
            "run.last_active_at": _unknown(reason),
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
            out["run.last_active_at"] = last_ans
        else:
            out["run.last_active_at"] = _unknown(_primary_reason(missing))
    elif missing:
        reason = _primary_reason(missing)
        out["run.ever_used"] = _unknown(reason)
        out["run.last_active_at"] = _unknown(reason)
    else:
        # K25: transcripts are kept 30 days by default, so absence proves only no recent record.
        out["run.ever_used"] = {
            "value": "no",
            "strength": "likely",
            "basis": ["transcript", "vendor-documentation"],
        }

    out["credentials.used"] = _build_credentials_used(cred_counts, cred_bounds, missing)
    return out

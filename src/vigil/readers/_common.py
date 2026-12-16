"""Shared helpers for reader answers, permission evidence and transcript activity."""

from __future__ import annotations

import json
import os
import re
import stat
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from itertools import chain, islice
from pathlib import Path

from vigil.readers._json_stream import MAX_FILE_BYTES, MAX_JSON_DEPTH, JsonStream, read_jsonl_file_recovering
from vigil.readers._rule_stream import stream_json_rule
from vigil.record.vocab import RULE_GROUP_PROGRAMS

_Shape = dict[str, str]
_Mark = tuple[int, _Shape | None]
_Location = tuple[Path, int, _Shape | None]
# Existing limits by input format. The smaller bounds are deliberate.
_MAX_BYTES = MAX_FILE_BYTES
_MAX_CREDENTIAL_BYTES = 1024 * 1024
_MAX_TOML_BYTES = 512 * 1024
_MAX_RULE_BYTES = 128 * 1024
WINDOW_DAYS = 7
_MAX_EVIDENCE = 128
_PRIVATE_HOME = re.compile(r"^/(?:Users/(?!Shared(?:/|$))[^/]+|home/[^/]+|(?:private/)?var/root)(?:/|$)")
_TOOLS = {
    "Bash": "shell",
    "command": "shell",
    "unsandboxed": "shell",
    "Read": "file",
    "Edit": "file",
    "Write": "file",
    "Glob": "file",
    "Grep": "file",
    "read_file": "file",
    "write_file": "file",
    "WebFetch": "web",
    "WebSearch": "web",
    "Agent": "subagent",
    "Task": "subagent",
}
_SHELL_PROGRAMS = frozenset(program for group in RULE_GROUP_PROGRAMS.values() for program in group) | {
    "cat",
    "echo",
    "ls",
    "pwd",
}
_PROGRAM = re.compile(r"(?:[A-Za-z_][A-Za-z_0-9]*=[^\s'\"]+\s+)*([A-Za-z0-9._+-]{1,40})(?=[\s:*()]|$)")


def _unknown(reason: str | set[str]) -> dict[str, object]:
    if isinstance(reason, set):
        reason = _primary_reason(reason)
    return {"value": None, "strength": "unknown", "reason": reason}


def _primary_reason(missing: set[str]) -> str:
    return "unreadable" if "unreadable" in missing else "not-looked-at"


def _dedup_projects(project_dirs: Sequence[Path] | None) -> tuple[Path, ...] | None:
    if project_dirs is None:
        return None
    if isinstance(project_dirs, (str, bytes)) or not isinstance(project_dirs, Sequence):
        raise TypeError("project_dirs must be a sequence of Path")
    seen: list[Path] = []
    for item in project_dirs:
        if not isinstance(item, Path):
            raise TypeError("project_dirs entries must be Path")
        if item not in seen:
            seen.append(item)
    return tuple(seen)


def _settings_home(path: Path, suffix: Path) -> Path | None:
    """Infer a home only from a documented user-settings suffix."""
    return path.parents[len(suffix.parts) - 1] if path.parts[-len(suffix.parts) :] == suffix.parts else None


def _evidence_file(path: Path, home: Path | None) -> str | None:
    if (
        not path.is_absolute()
        or ".." in path.parts
        or any(part.startswith(("-Users-", "-home-")) for part in path.parts)
    ):
        return None
    if home is not None and path != home and path.is_relative_to(home):
        file = "~/" + path.relative_to(home).as_posix()
    else:
        file = path.as_posix()
        if _PRIVATE_HOME.match(file):
            return None
    return file if len(file.encode("utf-8", errors="replace")) <= 512 and file.isprintable() else None


def _add_evidence(answer: dict[str, object], facts: Iterable[_Location], home: Path | None) -> None:
    if answer["strength"] == "unknown":
        return
    existing = answer.get("evidence")
    entries = list(existing) if isinstance(existing, list) else []
    limited = False
    for path, line, shape in facts:
        if len(entries) >= _MAX_EVIDENCE:
            limited = True
            break
        file = _evidence_file(path, home)
        if file is None:
            limited = True
            continue
        entry: dict[str, object] = {"file": file, "line": line}
        if shape is not None:
            entry["shape"] = shape
        entries.append(entry)
    if entries:
        answer["evidence"] = sorted(entries, key=lambda entry: (entry["file"], entry["line"]))
    if limited:
        missing = answer.get("missing")
        answer.update(coverage="partial", missing=sorted({"not-looked-at", *(missing or [])}))


def _remember_mark(marks: list[_Mark], mark: _Mark) -> None:
    if len(marks) <= _MAX_EVIDENCE:
        marks.append(mark)


def _rule_mark(
    stream: JsonStream, classify: Callable[[Iterator[str]], str], tool: str | None = "wrapped"
) -> tuple[bytes, str, _Mark]:
    """Take the source line and an allowlisted rule shape from the existing rule stream."""
    stream.ws()
    line = stream.line
    shape: _Shape | None = None

    def inspect(chars: Iterator[str]) -> str:
        nonlocal shape
        if tool is None or tool == "other":
            if tool == "other":
                shape = {"tool": tool}
            return classify(chars)
        prefix = list(islice(chars, 81))
        head = "".join(prefix).lstrip()
        if tool == "wrapped":
            name, separator, rest = head.partition("(")
            reduced = None if name.startswith("mcp__") or name == "mcp" else _TOOLS.get(name.strip(), "other")
            command = rest if separator else ""
        else:
            reduced, command = tool, head
        if reduced is not None:
            shape = {"tool": reduced}
            if reduced == "shell":
                match = _PROGRAM.match(command.lstrip())
                program = match[1] if match else "[other]"
                shape["program"] = program if program in _SHELL_PROGRAMS else "[other]"
        return classify(chain(prefix, chars))

    digest, group = stream_json_rule(stream, inspect)
    return digest, group, (line, shape)


def _at_file(path: Path, marks: Iterable[_Mark]) -> Iterator[_Location]:
    return ((path, line, shape) for line, shape in marks)


def _release(version: object) -> tuple[int, int, int] | None:
    """The first three numbers of a version string, or None when it does not start with them."""
    parts = re.match(r"(\d{1,9})\.(\d{1,9})\.(\d{1,9})", version) if isinstance(version, str) else None
    return (int(parts[1]), int(parts[2]), int(parts[3])) if parts else None


def _bound_document(document: dict) -> None:
    stack = [(document, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise ValueError
        if isinstance(node, dict):
            stack.extend((value, depth + 1) for value in node.values())
        elif isinstance(node, list):
            stack.extend((value, depth + 1) for value in node)


def _load_json_object(home: Path, relative: Path) -> tuple[dict | None, str | None]:
    # The credential reader uses the shared answer and JSON helpers above.
    from vigil.readers.credentials.identifiers import _read_text

    source, _, gap = _read_text(home, relative)
    if source is None:
        return None, gap
    try:
        document = _parse_json_object(source)
    except (ValueError, RecursionError):
        return None, "unreadable"
    return document, None


def _parse_json_object(source: str) -> dict:
    from vigil.readers.credentials._identifiers import _unique_map

    document = json.loads(source, object_pairs_hook=_unique_map)
    if not isinstance(document, dict):
        raise ValueError
    _bound_document(document)
    return document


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
_UNREAD_ARGS = "\x00unread:"
"""Starts the path marker of a tool call whose arguments are not a map, or hold a command or path that is not text;
the marker that was read, if any, follows it. No key of _PATH_CRED_KINDS starts so."""
_UNREAD_CREDENTIAL = ("", "", "")
"""Stands among a tool use's credentials for a part of its arguments that could not be read: the transcript core
turns it into an unreadable gap and counts no credential for it."""


def _tool_credentials(kind: str, programs: tuple[str, ...], marker: str | None) -> tuple[tuple[str, str, str], ...]:
    """The (credential kind, how, strength) a tool use gives: one per declared shell program, or the file tool's
    credential location; and, for a shell or file tool with an argument that could not be read, the unread mark
    beside whatever was read. Every transcript reader shares it."""
    if marker is not None and marker.startswith(_UNREAD_ARGS):
        read = _tool_credentials(kind, programs, marker.removeprefix(_UNREAD_ARGS) or None)
        return (*read, _UNREAD_CREDENTIAL) if kind == "shell" or kind in _FILE_TOOL_KINDS else read
    if kind == "shell":
        return tuple((_SHELL_CRED_KINDS[program], "default-use", "likely") for program in programs)
    if kind in _FILE_TOOL_KINDS and marker is not None:
        return ((_PATH_CRED_KINDS[marker], "named-in-command", "exact"),)
    return ()


_ARG_CMD_KEYS = ("CommandLine", "command")
_ARG_PATH_KEYS = ("Path", "TargetFile", "AbsolutePath", "SearchPath", "path", "file_path")
_ARG_KEYS = (*_ARG_CMD_KEYS, *_ARG_PATH_KEYS)


def _scan_args(stream: JsonStream) -> tuple[tuple[str, ...], str | None]:
    """A tool call's arguments object reduced to the declared programs its command runs and the credential location
    its path names; the command text itself is never kept. Shared by the Antigravity CLI and OpenClaw readers."""
    if stream.ws() != 123:
        stream.skip_value(3)
        return ((), _UNREAD_ARGS)
    cmd_progs: tuple[str, ...] = ()
    path_marker: str | None = None
    unread = False

    def on_arg(k: str | object, _ln: int) -> None:
        nonlocal cmd_progs, path_marker, unread
        if k in _ARG_CMD_KEYS and stream.ws() == 34:
            cmd_progs = stream.match_command_programs(_SHELL_CRED_KINDS)
        elif k in _ARG_PATH_KEYS and stream.ws() == 34:
            hit = stream.match_path_markers(_PATH_CRED_KINDS)
            if hit is not None:
                path_marker = hit
        else:
            unread = unread or isinstance(k, str)  # A command or path that is not text.
            stream.skip_value(4)

    stream.scan_object(_ARG_KEYS, on_arg)
    return (cmd_progs, f"{_UNREAD_ARGS}{path_marker or ''}" if unread else path_marker)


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
        elif entry.name.endswith(".jsonl"):
            if stat.S_ISDIR(st.st_mode):
                missing.add("unreadable")  # A folder where a transcript belongs: its session cannot be read.
            else:
                out.append(entry)


_EARLIEST_MS = 978_307_200_000
"""2001-01-01T00:00:00Z: an earlier time is not a millisecond timestamp these products write (a seconds value lands
in 1970), so it is refused rather than read as a date."""


def iso_from_epoch_ms(value: int) -> str | None:
    """A time in milliseconds since the epoch as UTC YYYY-MM-DDTHH:MM:SSZ, or None before 2001 or past year 9999."""
    if value < _EARLIEST_MS:
        return None
    try:
        moment = datetime.fromtimestamp(value // 1000, UTC)
    except (OverflowError, OSError, ValueError):
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def window_activity(times: Iterable[str], observed_at: datetime) -> tuple[int, str | None]:
    """The number of window dates that hold any of these UTC timestamps, and the latest timestamp."""
    end = observed_at.astimezone(UTC).date()
    start = (end - timedelta(days=WINDOW_DAYS - 1)).isoformat()
    stamps = list(times)
    days = {stamp[:10] for stamp in stamps if start <= stamp[:10] <= end.isoformat()}
    return len(days), max(stamps, default=None)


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


def _read_transcript_activity(
    *,
    transcripts_dir: Path,
    observed_at: datetime,
    max_file_bytes: int,
    collect: Callable[[Path], tuple[list[Path], set[str], bool]],
    parse: Callable[[JsonStream], tuple[str | None, str | None, list[_ToolHit]]],
    user_type: str,
    tool_type: str,
    absence_basis: tuple[str, ...],
) -> dict[str, object]:
    """Aggregate only reduced records from a product-specific streaming parser."""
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

    files, missing, absent = collect(transcripts_dir)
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
        rec_type, rec_ts, uses = parse(stream)
        if rec_type not in (user_type, tool_type):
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
            if rec_type == tool_type:
                for tid, kind, creds in uses:
                    if tid is not None:
                        if tid in seen_tool_ids:
                            continue
                        seen_tool_ids.add(tid)
                    tool_uses[kind] += 1
                    for cred in creds:
                        if cred == _UNREAD_CREDENTIAL:
                            missing.add("unreadable")
                            continue
                        cred_counts[cred] += 1
                        prev = cred_bounds.get(cred)
                        cred_bounds[cred] = (
                            (rec_ts, rec_ts) if prev is None else (min(prev[0], rec_ts), max(prev[1], rec_ts))
                        )

    for path in files:
        status, skipped = read_jsonl_file_recovering(
            path, on_record, max_bytes=max_file_bytes, ignore_trailing_eof=True
        )
        read_ok |= status == "ok"
        if status != "ok" or skipped > 0:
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

    def fact(value: object) -> dict[str, object]:
        return {"value": value, "strength": "exact", "basis": ["transcript"]}

    gaps = {"coverage": "partial", "missing": sorted(missing)} if missing else {}
    tool_coverage = gaps or {"coverage": "complete"}
    out: dict[str, object] = {
        "activity.window_days": WINDOW_DAYS,
        "activity.active_days": fact(len(active_dates)) | gaps,
        "activity.tool_uses": fact(dict(sorted(tool_uses.items()))) | tool_coverage,
    }
    if ever_used:
        out["run.ever_used"] = fact("yes")
        if last_active is not None:
            last_gaps = {"coverage": "partial", "missing": sorted(missing)} if missing else {}
            out["run.last_active_at"] = fact(last_active) | last_gaps
        else:
            out["run.last_active_at"] = _unknown(missing)
    elif missing:
        reason = _primary_reason(missing)
        out["run.ever_used"] = _unknown(reason)
        out["run.last_active_at"] = _unknown(reason)
    else:
        # Retention and deletion can hide older activity.
        out["run.ever_used"] = {
            "value": "no",
            "strength": "likely",
            "basis": list(absence_basis),
        }

    out["credentials.used"] = _build_credentials_used(cred_counts, cred_bounds, missing)
    return out

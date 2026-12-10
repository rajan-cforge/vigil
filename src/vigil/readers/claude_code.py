"""Reader for Claude Code's managed, user, project, and local permission rule sets.

Documented file locations (Anthropic Claude Code documentation, docs/claims.md K1 and K2):
- User settings (https://code.claude.com/docs/en/settings):
  "| User | `~/.claude/settings.json` |"
- Shared project and local project settings (same page):
  "| Shared project | `.claude/settings.json` |"
  "| Project local | `.claude/settings.local.json` |"
- Managed settings on macOS (https://code.claude.com/docs/en/managed-settings):
  "**macOS**: `/Library/Application Support/ClaudeCode/managed-settings.json`",
  merged with non-hidden `*.json` drop-ins in `managed-settings.d/` in alphabetical order.

Project folders are supplied by the caller rather than discovered from the home folder,
and are labelled `p1`, `p2`, ... in the order supplied by the caller. Settings paths
appear only in evidence. Rule text and file values are never returned or logged (INV-A).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from vigil.readers._common import _MAX_BYTES as _MAX_SETTINGS_BYTES
from vigil.readers._common import _add_evidence, _at_file, _Location, _Mark, _remember_mark, _rule_mark, _settings_home
from vigil.readers._json_stream import JsonStream, read_json_file
from vigil.readers._rule_stream import classify_claude_allow_rule_stream
from vigil.readers.rules import compute_widest_configured

MANAGED_SETTINGS_PATH = Path("/Library/Application Support/ClaudeCode/managed-settings.json")
USER_SETTINGS_RELPATH = Path(".claude") / "settings.json"
PROJECT_SETTINGS_RELPATH = Path(".claude") / "settings.json"
LOCAL_SETTINGS_RELPATH = Path(".claude") / "settings.local.json"

_MANAGED_DROPIN_DIRNAME = "managed-settings.d"
_UNLOOKED_REASON = "not-looked-at"
_ROOT_KEYS = ("permissions",)
_PERMISSION_KEYS = ("allow", "ask", "deny", "defaultMode")
_DEFAULT_MODE_MAP: Mapping[str, str] = {
    "default": "manual",
    "manual": "manual",
    "acceptEdits": "accept-edits",
    "plan": "plan",
    "auto": "auto",
    "dontAsk": "dont-ask",
    "bypassPermissions": "bypass",
}
_SettingsPayload = tuple[dict[bytes, str], set[bytes], set[bytes], str | None, list[_Mark]]


def default_claude_code_paths(home: Path) -> tuple[Path, Path]:
    """Return the documented managed and user settings paths for Claude Code."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return (MANAGED_SETTINGS_PATH, home / USER_SETTINGS_RELPATH)


def _scan_permissions(stream: JsonStream, home: Path | None) -> _SettingsPayload:
    allow: dict[bytes, str] = {}
    ask: set[bytes] = set()
    deny: set[bytes] = set()
    mode: str | None = None
    marks: list[_Mark] = []

    def _on_allow() -> None:
        digest, group, mark = _rule_mark(stream, lambda chars: classify_claude_allow_rule_stream(chars, home=home))
        _remember_mark(marks, mark)
        allow[digest] = group

    def _on_hash(target: set[bytes]) -> None:
        digest, _, mark = _rule_mark(stream, lambda _: "")
        target.add(digest)
        _remember_mark(marks, mark)

    def _on_key(key: str | object, line: int) -> None:
        nonlocal allow, ask, deny, mode
        if key == "allow":
            allow = {}
            stream.scan_array(_on_allow)
        elif key == "ask":
            ask = set()
            stream.scan_array(lambda: _on_hash(ask))
        elif key == "deny":
            deny = set()
            stream.scan_array(lambda: _on_hash(deny))
        elif key == "defaultMode":
            stream.ws()
            raw_mode = stream.match_string(_DEFAULT_MODE_MAP)
            mode = _DEFAULT_MODE_MAP[raw_mode] if isinstance(raw_mode, str) else "other"
            marks.append((line, None))
        else:
            stream.skip_value(2)

    stream.scan_object(_PERMISSION_KEYS, _on_key)
    return (allow, ask, deny, mode, marks)


def _scan_settings(stream: JsonStream, home: Path | None) -> _SettingsPayload:
    payload: _SettingsPayload = ({}, set(), set(), None, [])

    def _on_root_key(key: str | object, _line: int) -> None:
        nonlocal payload
        if key == "permissions":
            payload = _scan_permissions(stream, home)
        else:
            stream.skip_value(1)

    stream.scan_object(_ROOT_KEYS, _on_root_key)
    return payload


def _read_settings_payload(path: Path, home: Path | None) -> tuple[bool, _SettingsPayload | None]:
    status, payload = read_json_file(path, lambda stream: _scan_settings(stream, home), max_bytes=_MAX_SETTINGS_BYTES)
    if status == "missing":
        return (False, None)
    if status != "ok":
        return (True, None)
    return (False, payload)


def _list_managed_dropins(dropin_dir: Path) -> tuple[bool, list[Path]]:
    try:
        entries = list(dropin_dir.iterdir())
    except FileNotFoundError:
        return (False, [])
    except OSError:
        return (True, [])
    return (
        False,
        sorted(entry for entry in entries if entry.name.endswith(".json") and not entry.name.startswith(".")),
    )


def _build_rule_set(
    scope: str,
    paths: Sequence[Path],
    *,
    home: Path | None,
    project: str | None = None,
    evidence: list[_Location],
) -> tuple[bool, dict[str, object] | None]:
    allow: dict[bytes, str] = {}
    ask: set[bytes] = set()
    deny: set[bytes] = set()
    default_mode = "not-set"
    read_any = False
    unreadable = False

    for path in paths:
        failed, payload = _read_settings_payload(path, home)
        if payload is None:
            if failed:
                unreadable = True
            continue
        read_any = True
        file_allow, file_ask, file_deny, file_mode, marks = payload
        evidence.extend(_at_file(path, marks))
        allow.update(file_allow)
        ask.update(file_ask)
        deny.update(file_deny)
        if file_mode is not None:
            default_mode = file_mode

    if not read_any:
        return (unreadable, None)

    groups: dict[str, int] = {}
    for group in allow.values():
        groups[group] = groups.get(group, 0) + 1

    entry: dict[str, object] = {
        "scope": scope,
        "allow": len(allow),
        "ask": len(ask),
        "deny": len(deny),
        "groups": groups,
        "default_mode": default_mode,
    }
    if project is not None:
        entry["project"] = project
    return (unreadable, entry)


def _read_project_rule_sets(
    project_dirs: Sequence[Path],
    *,
    home: Path | None,
    evidence: list[_Location],
) -> tuple[bool, int, int, list[dict[str, object]]]:
    ordered = list(dict.fromkeys(project_dirs))
    rule_sets: list[dict[str, object]] = []
    read_count = 0
    any_failed = False

    for index, project_dir in enumerate(ordered, start=1):
        label = f"p{index}"
        proj_failed, proj_entry = _build_rule_set(
            "project",
            [project_dir / PROJECT_SETTINGS_RELPATH],
            home=home,
            project=label,
            evidence=evidence,
        )
        local_failed, local_entry = _build_rule_set(
            "local",
            [project_dir / LOCAL_SETTINGS_RELPATH],
            home=home,
            project=label,
            evidence=evidence,
        )
        if proj_entry is not None:
            rule_sets.append(proj_entry)
        if local_entry is not None:
            rule_sets.append(local_entry)
        if proj_failed or local_failed:
            any_failed = True
        else:
            read_count += 1

    return (any_failed, len(ordered), read_count, rule_sets)


def read_claude_code_rules(
    *,
    managed_path: Path | None = None,
    user_path: Path,
    home: Path | None = None,
    project_dirs: Sequence[Path] | None = None,
) -> dict[str, dict[str, object]]:
    """Read Claude Code's managed, user, project, and local settings into rule-set answers."""
    if managed_path is not None and not isinstance(managed_path, Path):
        raise TypeError("managed_path must be a Path or None")
    if not isinstance(user_path, Path):
        raise TypeError("user_path must be a Path")
    if home is not None and not isinstance(home, Path):
        raise TypeError("home must be a Path or None")
    if project_dirs is not None and (
        isinstance(project_dirs, (str, bytes))
        or not isinstance(project_dirs, Sequence)
        or any(not isinstance(item, Path) for item in project_dirs)
    ):
        raise TypeError("project_dirs must be a sequence of Path instances or None")

    evidence: list[_Location] = []
    if managed_path is None:
        dropin_failed, managed_failed, managed_entry = False, False, None
    else:
        dropin_failed, dropins = _list_managed_dropins(managed_path.parent / _MANAGED_DROPIN_DIRNAME)
        managed_failed, managed_entry = _build_rule_set(
            "managed", [managed_path, *dropins], home=home, evidence=evidence
        )
    user_failed, user_entry = _build_rule_set("user", [user_path], home=home, evidence=evidence)

    if project_dirs is None:
        projects_answer: dict[str, object] = {"value": None, "strength": "unknown", "reason": _UNLOOKED_REASON}
        projects_failed = False
        project_rule_sets: list[dict[str, object]] = []
    else:
        projects_failed, known, read_count, project_rule_sets = _read_project_rule_sets(
            project_dirs, home=home, evidence=evidence
        )
        projects_answer = {
            "value": {"known": known, "read": read_count},
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial" if projects_failed else "complete",
        }
        if projects_failed:
            projects_answer["missing"] = ["unreadable"]

    rule_sets = [entry for entry in (managed_entry, user_entry) if entry is not None] + project_rule_sets
    unreadable = dropin_failed or managed_failed or user_failed or projects_failed

    if unreadable and not rule_sets:
        unknown: dict[str, object] = {"value": None, "strength": "unknown", "reason": "unreadable"}
        return {
            "permissions.agent.projects": projects_answer,
            "permissions.agent.rule_sets": dict(unknown),
            "permissions.agent.widest_configured": dict(unknown),
        }

    missing: list[str] = []
    if managed_path is None or project_dirs is None:
        missing.append(_UNLOOKED_REASON)
    if unreadable:
        missing.append("unreadable")
    coverage = "partial" if missing else "complete"

    rule_sets_answer: dict[str, object] = {
        "value": rule_sets,
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": coverage,
    }
    if missing:
        rule_sets_answer["missing"] = list(missing)
    widest_answer = compute_widest_configured(
        rule_sets,
        strengths=("exact",),
        basis=("settings-file",),
        coverage=coverage,
        missing=missing,
    )
    known_home = home or _settings_home(user_path, USER_SETTINGS_RELPATH)
    _add_evidence(rule_sets_answer, evidence, known_home)
    _add_evidence(widest_answer, (fact for fact in evidence if fact[2] is not None), known_home)
    return {
        "permissions.agent.projects": projects_answer,
        "permissions.agent.rule_sets": rule_sets_answer,
        "permissions.agent.widest_configured": widest_answer,
    }

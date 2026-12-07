"""Reader for Claude Code's managed_settings, sandbox, bypass_available, and bypass_previously_accepted.

Documented locations and keys (Anthropic docs, docs/claims.md K1-K4, K16, K24):
- Settings (https://code.claude.com/docs/en/settings, K1): `~/.claude/settings.json`,
  `.claude/settings.json`, `.claude/settings.local.json`.
- Managed settings on macOS (https://code.claude.com/docs/en/managed-settings, K2-K4):
  `/Library/Application Support/ClaudeCode/managed-settings.json`, non-hidden `*.json` in
  `managed-settings.d/` (alphabetical), server cache `~/.claude/remote-settings.json`, and
  macOS managed preferences domain `com.anthropic.claudecode` (K3 notes the on-disk path is
  not stated in Anthropic docs, so MDM preferences are not read here and are recorded as
  `not-looked-at` whenever they could change an answer). "Claude Code uses the highest-ranked
  source that delivers at least one policy key and ignores the rest rather than merging them" (K4).
- Bypass (https://code.claude.com/docs/en/permissions, K16):
  `permissions.disableBypassPermissionsMode` (`"disable"`) and
  `skipDangerousModePermissionPrompt` ("Claude Code writes `true` here in your user
  settings when you accept that dialog once.").
- Sandbox (https://code.claude.com/docs/en/sandboxing, K24): `sandbox.enabled` (off by default).

INV-A: settings files may hold API keys or account details, so this module never loads a
whole file into memory. It scans JSON unbuffered byte-by-byte, buffering only target keys
and discarding all other value bytes immediately.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from vigil.readers._common import _add_evidence, _Location, _settings_home

MANAGED_SETTINGS_PATH = Path("/Library/Application Support/ClaudeCode/managed-settings.json")
USER_SETTINGS_RELPATH = Path(".claude") / "settings.json"
REMOTE_SETTINGS_RELPATH = Path(".claude") / "remote-settings.json"
_PROJECT_RELPATH = Path(".claude") / "settings.json"
_LOCAL_RELPATH = Path(".claude") / "settings.local.json"
_DROPIN_DIRNAME = "managed-settings.d"

_MAX_SETTINGS_BYTES = 16 * 1024 * 1024
_MAX_JSON_DEPTH = 64
_MAX_KEY_BYTES = 64
_MAX_MODE_STR_BYTES = 16
_MAX_NUMBER_BYTES = 64
_HEX_BYTES = frozenset(b"0123456789abcdefABCDEF")
_ESCAPE_BYTES = frozenset(b'"\\/bfnrtu')
_NUMBER_BYTES = frozenset(b"-+0123456789.eE")
_WS_BYTES = frozenset(b" \t\r\n")


class _BadJson(ValueError):
    """Raised internally when a JSON settings file is malformed or exceeds bounds."""


@dataclass(frozen=True)
class _ModeFields:
    has_any_key: bool = False
    skip_prompt: bool | None = None
    disable_bypass: bool | None = None
    sandbox_enabled: bool | None = None
    locations: dict[str, _Location] = field(default_factory=dict)


def default_claude_code_mode_paths(home: Path) -> tuple[Path, Path, Path]:
    """Return the documented managed, user, and remote-cache settings paths for Claude Code."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return (MANAGED_SETTINGS_PATH, home / USER_SETTINGS_RELPATH, home / REMOTE_SETTINGS_RELPATH)


class _JsonModeScanner:
    def __init__(self, source: BinaryIO) -> None:
        self._source = source
        self._peeked: int | None = None
        self._line = 1

    def _peek(self) -> int:
        if self._peeked is None:
            chunk = self._source.read(1)
            self._peeked = chunk[0] if chunk else -1
        return self._peeked

    def _next(self) -> int:
        byte = self._peek()
        self._peeked = None
        self._line += byte == 10
        return byte

    def _ws(self) -> int:
        while (byte := self._peek()) in _WS_BYTES:
            self._next()
        return byte

    def _expect(self, literal: bytes) -> None:
        if any(self._next() != expected for expected in literal):
            raise _BadJson

    def _scan_string(self, limit: int) -> str | None:
        if self._next() != 34:
            raise _BadJson
        buf: bytearray | None = bytearray() if limit > 0 else None
        while True:
            byte = self._next()
            if byte < 0x20:
                raise _BadJson
            if byte == 34:
                if buf is None:
                    return None
                try:
                    return str(json.loads(b'"' + bytes(buf) + b'"'))
                except (ValueError, UnicodeDecodeError) as exc:
                    raise _BadJson from exc
            if byte == 92:
                esc = self._next()
                if esc not in _ESCAPE_BYTES:
                    raise _BadJson
                chunk = bytearray([92, esc])
                if esc == 117:
                    for _ in range(4):
                        hx = self._next()
                        if hx not in _HEX_BYTES:
                            raise _BadJson
                        chunk.append(hx)
            else:
                chunk = bytearray([byte])
            if buf is not None:
                if len(buf) + len(chunk) <= limit:
                    buf.extend(chunk)
                else:
                    buf = None

    def _read_bool(self) -> bool:
        byte = self._ws()
        if byte in (116, 102):
            self._expect(b"true" if byte == 116 else b"false")
            return byte == 116
        raise _BadJson

    def _scan_object(self, key_limit: int, on_entry: Callable[[str | None], None]) -> None:
        if self._ws() != 123:
            raise _BadJson
        self._next()
        if self._ws() == 125:
            self._next()
            return
        while True:
            key = self._scan_string(key_limit)
            if self._ws() != 58:
                raise _BadJson
            self._next()
            on_entry(key)
            sep = self._ws()
            if sep == 44:
                self._next()
                self._ws()
                continue
            if sep == 125:
                self._next()
                return
            raise _BadJson

    def _skip_value(self, depth: int) -> None:
        if depth > _MAX_JSON_DEPTH:
            raise _BadJson
        byte = self._ws()
        if byte == 34:
            self._scan_string(0)
        elif byte == 123:
            self._scan_object(0, lambda _k: self._skip_value(depth + 1))
        elif byte == 91:
            self._next()
            if self._ws() == 93:
                self._next()
                return
            while True:
                self._skip_value(depth + 1)
                sep = self._ws()
                if sep == 44:
                    self._next()
                    continue
                if sep == 93:
                    self._next()
                    return
                raise _BadJson
        elif byte in (116, 102, 110):
            self._expect(b"true" if byte == 116 else (b"false" if byte == 102 else b"null"))
        elif byte == 45 or 48 <= byte <= 57:
            buf = bytearray()
            while self._peek() in _NUMBER_BYTES:
                if len(buf) >= _MAX_NUMBER_BYTES:
                    raise _BadJson
                buf.append(self._next())
            try:
                json.loads(bytes(buf))
            except ValueError as exc:
                raise _BadJson from exc
        else:
            raise _BadJson

    def read_root(self, path: Path) -> _ModeFields:
        has_any_key = False
        skip_prompt = disable_bypass = sandbox_enabled = None
        locations: dict[str, _Location] = {}

        def read_sub(target: str, expect_bool: bool) -> bool | None:
            found: bool | None = None

            def on_sub(k: str | None) -> None:
                nonlocal found
                if k != target:
                    self._skip_value(2)
                else:
                    self._ws()
                    locations[target] = (path, self._line, None)
                    found = self._read_bool() if expect_bool else self._scan_string(_MAX_MODE_STR_BYTES) == "disable"

            self._scan_object(_MAX_KEY_BYTES, on_sub)
            return found

        def on_root(key: str | None) -> None:
            nonlocal has_any_key, skip_prompt, disable_bypass, sandbox_enabled
            has_any_key = True
            if key == "skipDangerousModePermissionPrompt":
                self._ws()
                locations["accepted"] = (path, self._line, None)
                skip_prompt = self._read_bool()
            elif key == "permissions":
                disable_bypass = read_sub("disableBypassPermissionsMode", False)
            elif key == "sandbox":
                sandbox_enabled = read_sub("enabled", True)
            else:
                self._skip_value(1)

        self._scan_object(_MAX_KEY_BYTES, on_root)
        if self._ws() != -1:
            raise _BadJson
        return _ModeFields(has_any_key, skip_prompt, disable_bypass, sandbox_enabled, locations)


def _read_mode_file(path: Path) -> tuple[str, _ModeFields | None]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except FileNotFoundError:
        return ("missing", None)
    except OSError:
        return ("unreadable", None)
    try:
        with os.fdopen(fd, "rb", buffering=0) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_SETTINGS_BYTES:
                return ("unreadable", None)
            return ("ok", _JsonModeScanner(source).read_root(path))
    except (OSError, _BadJson):
        return ("unreadable", None)


def _merge_managed_files(managed_path: Path) -> tuple[bool, _ModeFields]:
    dropin_failed = False
    try:
        dropins = sorted(
            e
            for e in (managed_path.parent / _DROPIN_DIRNAME).iterdir()
            if e.name.endswith(".json") and not e.name.startswith(".")
        )
    except FileNotFoundError:
        dropins = []
    except OSError:
        dropin_failed, dropins = True, []
    unreadable, has_any_key = dropin_failed, False
    disable_bypass = sandbox_enabled = None
    locations: dict[str, _Location] = {}
    for path in (managed_path, *dropins):
        status, fields = _read_mode_file(path)
        if fields is None:
            unreadable = unreadable or status == "unreadable"
            continue
        has_any_key = has_any_key or fields.has_any_key
        locations.update(fields.locations)
        disable_bypass = fields.disable_bypass if fields.disable_bypass is not None else disable_bypass
        sandbox_enabled = fields.sandbox_enabled if fields.sandbox_enabled is not None else sandbox_enabled
    return (unreadable, _ModeFields(has_any_key, None, disable_bypass, sandbox_enabled, locations))


def _answer(value: str, missing: list[str] | None = None) -> dict[str, object]:
    out: dict[str, object] = {"value": value, "strength": "exact", "basis": ["settings-file"]}
    if missing:
        out["coverage"], out["missing"] = "partial", missing
    return out


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def read_claude_code_modes(
    *,
    managed_path: Path | None = None,
    user_path: Path,
    project_dirs: Sequence[Path] | None = None,
    remote_managed_path: Path | None = None,
    home: Path | None = None,
) -> dict[str, dict[str, object]]:
    """Read Claude Code's managed_settings, sandbox, bypass_available, and bypass_previously_accepted."""
    if managed_path is not None and not isinstance(managed_path, Path):
        raise TypeError("managed_path must be a Path or None")
    if not isinstance(user_path, Path):
        raise TypeError("user_path must be a Path")
    if remote_managed_path is not None and not isinstance(remote_managed_path, Path):
        raise TypeError("remote_managed_path must be a Path or None")
    if project_dirs is not None and (
        isinstance(project_dirs, (str, bytes))
        or not isinstance(project_dirs, Sequence)
        or any(not isinstance(p, Path) for p in project_dirs)
    ):
        raise TypeError("project_dirs must be a sequence of Path instances or None")

    file_failed, file_managed = (
        _merge_managed_files(managed_path) if managed_path is not None else (False, _ModeFields())
    )
    r_status, r_data = _read_mode_file(remote_managed_path) if remote_managed_path is not None else ("missing", None)
    remote_fields = r_data or _ModeFields()
    u_status, u_data = _read_mode_file(user_path)
    user_unreadable, user_fields = u_status == "unreadable", u_data or _ModeFields()

    any_managed_present = remote_fields.has_any_key or file_managed.has_any_key
    any_managed_unreadable = (r_status == "unreadable") or file_failed
    # K3: macOS MDM managed preferences (com.anthropic.claudecode) have no documented file path
    # and are not read here; remote-settings.json outranks MDM (K4) when it has policy keys.
    mdm_could_override = not remote_fields.has_any_key

    if any_managed_present:
        managed_answer = _answer("yes")
    elif any_managed_unreadable:
        managed_answer = _unknown("unreadable")
    elif managed_path is None:
        managed_answer = _unknown("not-looked-at")
    else:
        managed_answer = _answer("no", ["held-in-vendor-account", "not-looked-at"])

    active_managed = remote_fields if remote_fields.has_any_key else file_managed
    accepted_answer = (
        _unknown("unreadable") if user_unreadable else _answer("yes" if user_fields.skip_prompt is True else "no")
    )
    if remote_fields.disable_bypass is True or user_fields.disable_bypass is True:
        bypass_answer = _answer("no")
    elif any_managed_unreadable or user_unreadable:
        bypass_answer = _unknown("unreadable")
    elif file_managed.disable_bypass is True and not remote_fields.has_any_key:
        bypass_answer = _answer("no", ["not-looked-at"])
    else:
        bypass_answer = _answer("yes", ["not-looked-at"] if mdm_could_override else None)

    known_home = home or _settings_home(user_path, USER_SETTINGS_RELPATH)
    bypass_sources = (
        (remote_fields, user_fields)
        if remote_fields.disable_bypass or user_fields.disable_bypass
        else (active_managed, user_fields)
    )
    _add_evidence(
        bypass_answer,
        (
            fields.locations["disableBypassPermissionsMode"]
            for fields in bypass_sources
            if "disableBypassPermissionsMode" in fields.locations
        ),
        known_home,
    )
    _add_evidence(
        accepted_answer, (loc for name, loc in user_fields.locations.items() if name == "accepted"), known_home
    )
    sandbox_sources = [active_managed if active_managed.sandbox_enabled is not None else user_fields]
    if any_managed_unreadable or user_unreadable:
        sandbox_answer = _unknown("unreadable")
    elif active_managed.sandbox_enabled is not None:
        sandbox_answer = _answer(
            "on" if active_managed.sandbox_enabled else "off", ["not-looked-at"] if mdm_could_override else None
        )
    elif project_dirs is None:
        sandbox_answer = _answer("on" if user_fields.sandbox_enabled is True else "off", ["not-looked-at"])
    else:
        base_on = user_fields.sandbox_enabled is True
        project_unreadable = saw_diff = False
        for project_dir in dict.fromkeys(project_dirs):
            p_st, p_data = _read_mode_file(project_dir / _PROJECT_RELPATH)
            l_st, l_data = _read_mode_file(project_dir / _LOCAL_RELPATH)
            if p_st == "unreadable" or l_st == "unreadable":
                project_unreadable = True
                continue
            p_val = p_data.sandbox_enabled if p_data and p_data.sandbox_enabled is not None else base_on
            eff = l_data.sandbox_enabled if l_data and l_data.sandbox_enabled is not None else p_val
            for fields in (l_data, p_data):
                if fields is not None and fields.sandbox_enabled is not None:
                    sandbox_sources.append(fields)
                    break
            saw_diff = saw_diff or (eff != base_on)
        if saw_diff:
            missing = (["unreadable"] if project_unreadable else []) + (["not-looked-at"] if mdm_could_override else [])
            sandbox_answer = _answer("some-sessions", missing or None)
        elif project_unreadable:
            sandbox_answer = _unknown("unreadable")
        else:
            sandbox_answer = _answer("on" if base_on else "off", ["not-looked-at"] if mdm_could_override else None)

    _add_evidence(
        sandbox_answer,
        (fields.locations["enabled"] for fields in sandbox_sources if "enabled" in fields.locations),
        known_home,
    )
    return {
        "permissions.agent.managed_settings": managed_answer,
        "permissions.agent.sandbox": sandbox_answer,
        "permissions.agent.bypass_available": bypass_answer,
        "permissions.agent.bypass_previously_accepted": accepted_answer,
    }

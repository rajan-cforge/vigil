"""Zero-buffer reader for Grok Build (formerly Cursor) permissions and sandbox config (C1-C3, C6-C7, R11).

Documented locations and keys (docs/claims.md C1-C3, C6-C7, R11):
- `~/.cursor/permissions.json` and `<workspace>/.cursor/permissions.json` (`terminalAllowlist`,
  `mcpAllowlist`, `autoRun` `{allow_instructions, block_instructions}`); allowlist rules are
  classified directly from streaming parser state without materializing rule text (INV-A).
- Each absent local allowlist key (`terminalAllowlist` or `mcpAllowlist`) falls back independently
  to undocumented in-app IDE settings (`undocumented-by-vendor` gap recorded when either is absent).
- `~/.cursor/sandbox.json` and `<workspace>/.cursor/sandbox.json` configure optional sandbox reach
  boundaries; unless an explicit on/off setting (`enabled` or `type: "insecure_none"`) is present,
  sandbox on/off state cannot be established from disk (`unknown`/`undocumented-by-vendor`).
- Team dashboard outranks local files (`managed_settings` is `unknown`/`held-in-vendor-account`).
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path

from vigil.readers._common import _add_evidence, _at_file, _Location, _Mark, _remember_mark, _rule_mark, _settings_home
from vigil.readers._json_stream import MAX_FILE_BYTES, BadJson, JsonStream, read_json_file
from vigil.readers._rule_stream import classify_mcp_rule_stream, classify_shell_rule_stream
from vigil.readers.rules import compute_widest_configured

USER_PERMISSIONS_RELPATH = Path(".cursor/permissions.json")
PROJECT_PERMISSIONS_RELPATH = Path(".cursor/permissions.json")
USER_SANDBOX_RELPATH = Path(".cursor/sandbox.json")
PROJECT_SANDBOX_RELPATH = Path(".cursor/sandbox.json")
_UNRESTRICTED_TERMINAL = ("*", "**", ":*")
_SB_PATH_ARRAYS = (
    "additionalReadPaths",
    "additionalReadwritePaths",
    "additional_readonly_paths",
    "additional_readwrite_paths",
)
_SB_OBJ_KEYS = ("read", "write", "filesystem")
_SB_BOOL_KEYS = ("disableTmpWrite", "privateTmp")
_SB_ALL_KEYS = ("enabled", "type", "network", "network_policy", *_SB_PATH_ARRAYS, *_SB_OBJ_KEYS, *_SB_BOOL_KEYS)


def default_grok_build_permission_paths(home: Path) -> tuple[Path, Path]:
    """Return the documented user permissions.json and sandbox.json paths for Grok Build."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return (home / USER_PERMISSIONS_RELPATH, home / USER_SANDBOX_RELPATH)


def group_grok_build_terminal_rule(rule: str) -> str:
    """Classify a Grok Build `terminalAllowlist` entry into a record rule group."""
    if not isinstance(rule, str):
        raise TypeError("rule must be a string")
    return classify_shell_rule_stream(iter(rule), unrestricted=_UNRESTRICTED_TERMINAL)


def group_grok_build_mcp_rule(rule: str) -> str:
    """Classify a Grok Build `mcpAllowlist` entry into a record rule group."""
    if not isinstance(rule, str):
        raise TypeError("rule must be a string")
    return classify_mcp_rule_stream(iter(rule), allow_colon_sep=True, allow_dunder=True)


def _scan_instruction_field(stream: JsonStream, bucket: set[bytes], marks: list[_Mark]) -> None:
    empty_digest = hashlib.sha256(b"").digest()[:16]

    def add_one() -> None:
        d, _, mark = _rule_mark(stream, lambda _: "", "other")
        if d != empty_digest:
            bucket.add(d)
            _remember_mark(marks, mark)

    byte = stream.ws()
    if byte == 34:
        add_one()
    elif byte == 91:
        stream.scan_array(add_one)
    else:
        raise BadJson


def _scan_permissions(stream: JsonStream, marks: list[_Mark]) -> tuple[int, int, dict[str, int], bool, bool]:
    allow_seen: set[bytes] = set()
    deny_seen: set[bytes] = set()
    auto_allow: set[bytes] = set()
    groups: dict[str, int] = {}
    has_term = has_mcp = False

    def on_term() -> None:
        digest, grp, mark = _rule_mark(
            stream, lambda it: classify_shell_rule_stream(it, unrestricted=_UNRESTRICTED_TERMINAL), "shell"
        )
        _remember_mark(marks, mark)
        if digest not in allow_seen:
            allow_seen.add(digest)
            groups[grp] = groups.get(grp, 0) + 1

    def on_mcp() -> None:
        digest, grp, mark = _rule_mark(
            stream, lambda it: classify_mcp_rule_stream(it, allow_colon_sep=True, allow_dunder=True), None
        )
        _remember_mark(marks, mark)
        if digest not in allow_seen:
            allow_seen.add(digest)
            groups[grp] = groups.get(grp, 0) + 1

    def on_auto_run(k: str | object, _ln: int) -> None:
        if k == "allow_instructions":
            _scan_instruction_field(stream, auto_allow, marks)
        elif k == "block_instructions":
            _scan_instruction_field(stream, deny_seen, marks)
        else:
            stream.skip_value(2)

    def on_root(k: str | object, _ln: int) -> None:
        nonlocal has_term, has_mcp
        if k == "terminalAllowlist":
            has_term = True
            stream.scan_array(on_term)
        elif k == "mcpAllowlist":
            has_mcp = True
            stream.scan_array(on_mcp)
        elif k == "autoRun":
            stream.scan_object(("allow_instructions", "block_instructions"), on_auto_run)
        else:
            stream.skip_value(1)

    stream.scan_object(("terminalAllowlist", "mcpAllowlist", "autoRun"), on_root)
    if auto_allow:
        groups["ungrouped"] = groups.get("ungrouped", 0) + len(auto_allow)
    return (len(allow_seen) + len(auto_allow), len(deny_seen), groups, has_term, has_mcp)


def _scan_str_item(stream: JsonStream) -> None:
    stream.ws()
    stream.match_string(())


def _scan_sandbox(stream: JsonStream, marks: list[_Mark]) -> bool | None:
    enabled: bool | None = None

    def on_root(k: str | object, line: int) -> None:
        nonlocal enabled
        if k == "enabled":
            enabled = stream.read_bool()
            marks[:] = [(line, None)]
        elif k == "type":
            stream.ws()
            if stream.match_string(("insecure_none",)) == "insecure_none":
                enabled = False
                marks[:] = [(line, None)]
        elif k == "network_policy":
            _scan_str_item(stream)
        elif k in _SB_BOOL_KEYS:
            stream.read_bool()
        elif k in _SB_PATH_ARRAYS:
            stream.scan_array(lambda: _scan_str_item(stream))
        elif k in _SB_OBJ_KEYS:
            stream.scan_object((), lambda _ok, _oln: stream.skip_value(2))
        elif k == "network":
            byte = stream.ws()
            if byte in (116, 102):
                stream.read_bool()
            elif byte == 34:
                stream.match_string(())
            elif byte == 123:
                stream.scan_object((), lambda _nk, _nln: stream.skip_value(2))
            else:
                raise BadJson
        else:
            stream.skip_value(1)

    stream.scan_object(_SB_ALL_KEYS, on_root)
    return enabled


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


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def read_grok_build_permissions(
    *,
    user_permissions_path: Path,
    user_sandbox_path: Path,
    project_dirs: Sequence[Path] | None = None,
    home: Path | None = None,
    max_bytes: int = MAX_FILE_BYTES,
) -> dict[str, dict[str, object]]:
    """Read Grok Build permissions.json and sandbox.json across user and project scopes."""
    if not isinstance(user_permissions_path, Path) or not isinstance(user_sandbox_path, Path):
        raise TypeError("user_permissions_path and user_sandbox_path must be Path")
    projects = _dedup_projects(project_dirs)

    rule_evidence: list[_Location] = []
    sandbox_evidence: list[_Location] = []
    marks: list[_Mark] = []
    rule_sets: list[dict[str, object]] = []
    any_term = any_mcp = False
    u_st, u_perm = read_json_file(
        user_permissions_path, lambda stream: _scan_permissions(stream, marks), max_bytes=max_bytes
    )
    perm_unreadable = u_st == "unreadable"
    if u_perm is not None:
        rule_evidence.extend(_at_file(user_permissions_path, marks))
        any_term, any_mcp = u_perm[3], u_perm[4]
        rule_sets.append(
            {
                "scope": "user",
                "allow": u_perm[0],
                "ask": 0,
                "deny": u_perm[1],
                "groups": u_perm[2],
                "default_mode": "not-set",
            }
        )

    marks = []
    us_st, us_on = read_json_file(
        user_sandbox_path, lambda stream, marks=marks: _scan_sandbox(stream, marks), max_bytes=max_bytes
    )
    if us_on is not None:
        sandbox_evidence.extend(_at_file(user_sandbox_path, marks))
    user_sb_unreadable = us_st == "unreadable"
    sb_vals: set[bool] = {us_on} if us_on is not None else set()

    proj_perm_unreadable = proj_sb_unreadable = False
    if projects is None:
        projects_ans = _unknown("not-looked-at")
    else:
        read_ok = 0
        for idx, proj in enumerate(projects, start=1):
            permission_path = proj / PROJECT_PERMISSIONS_RELPATH
            marks = []
            p_st, p_perm = read_json_file(
                permission_path, lambda stream, marks=marks: _scan_permissions(stream, marks), max_bytes=max_bytes
            )
            if p_st == "unreadable":
                proj_perm_unreadable = True
            else:
                read_ok += 1
                if p_perm is not None:
                    rule_evidence.extend(_at_file(permission_path, marks))
                    any_term = any_term or p_perm[3]
                    any_mcp = any_mcp or p_perm[4]
                    rule_sets.append(
                        {
                            "scope": "project",
                            "project": f"p{idx}",
                            "allow": p_perm[0],
                            "ask": 0,
                            "deny": p_perm[1],
                            "groups": p_perm[2],
                            "default_mode": "not-set",
                        }
                    )
            sandbox_path = proj / PROJECT_SANDBOX_RELPATH
            marks = []
            ps_st, ps_on = read_json_file(
                sandbox_path, lambda stream, marks=marks: _scan_sandbox(stream, marks), max_bytes=max_bytes
            )
            if ps_st == "unreadable":
                proj_sb_unreadable = True
            elif ps_on is not None:
                sb_vals.add(ps_on)
                sandbox_evidence.extend(_at_file(sandbox_path, marks))
        projects_ans = {
            "value": {"known": len(projects), "read": read_ok},
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial" if proj_perm_unreadable else "complete",
        }
        if proj_perm_unreadable:
            projects_ans["missing"] = ["unreadable"]

    any_perm_unreadable = perm_unreadable or proj_perm_unreadable
    if any_perm_unreadable and not rule_sets:
        rule_sets_ans: dict[str, object] = _unknown("unreadable")
        widest_ans: dict[str, object] = _unknown("unreadable")
    else:
        r_miss_set = {"held-in-vendor-account"}
        if projects is None:
            r_miss_set.add("not-looked-at")
        if not (any_term and any_mcp):
            r_miss_set.add("undocumented-by-vendor")
        if any_perm_unreadable:
            r_miss_set.add("unreadable")
        r_miss = sorted(r_miss_set)
        rule_sets_ans = {
            "value": rule_sets,
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": r_miss,
        }
        widest_ans = compute_widest_configured(
            rule_sets, strengths=("exact",), basis=("settings-file",), coverage="partial", missing=r_miss
        )

    sb_diff = len(sb_vals) > 1
    if sb_diff or (us_on is not None and not user_sb_unreadable and not proj_sb_unreadable):
        sb_miss_set = {"held-in-vendor-account"}
        if projects is None:
            sb_miss_set.add("not-looked-at")
        if proj_sb_unreadable:
            sb_miss_set.add("unreadable")
        sandbox_ans: dict[str, object] = {
            "value": "some-sessions" if sb_diff else ("on" if us_on else "off"),
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": sorted(sb_miss_set),
        }
    elif user_sb_unreadable or proj_sb_unreadable:
        sandbox_ans = _unknown("unreadable")
    else:
        sandbox_ans = _unknown("undocumented-by-vendor")

    known_home = home or _settings_home(user_permissions_path, USER_PERMISSIONS_RELPATH)
    _add_evidence(rule_sets_ans, rule_evidence, known_home)
    _add_evidence(widest_ans, rule_evidence, known_home)
    _add_evidence(sandbox_ans, sandbox_evidence, known_home)
    return {
        "permissions.agent.managed_settings": _unknown("held-in-vendor-account"),
        "permissions.agent.starting_mode": _unknown("undocumented-by-vendor"),
        "permissions.agent.bypass_available": {
            "value": "yes",
            "strength": "exact",
            "basis": ["vendor-documentation"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account"],
        },
        "permissions.agent.sandbox": sandbox_ans,
        "permissions.agent.projects": projects_ans,
        "permissions.agent.rule_sets": rule_sets_ans,
        "permissions.agent.widest_configured": widest_ans,
    }

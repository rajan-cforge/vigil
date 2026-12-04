"""Reader for Grok Build (formerly Cursor) permissions and sandbox config (C1-C3, C6-C7, R11).

Documented locations and keys (docs/claims.md C1-C3, C6-C7, R11):
- `~/.cursor/permissions.json` and `<workspace>/.cursor/permissions.json` (`terminalAllowlist`,
  `mcpAllowlist`, `autoRun` `{allow_instructions, block_instructions}`);
- `~/.cursor/sandbox.json` and `<workspace>/.cursor/sandbox.json` (macOS Seatbelt sandbox);
- In-app run mode (`Auto-review`, `Allowlist`, `Run Everything`) has no documented store on
  disk (C2, R11 -> `starting_mode` is `unknown`/`undocumented-by-vendor`);
- Team dashboard outranks local files (C1, C7 -> `managed_settings` is `unknown`/
  `held-in-vendor-account`, and local answers record `held-in-vendor-account`).
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path

from vigil.readers._json_stream import MAX_FILE_BYTES, BadJson, JsonStream, read_json_file
from vigil.readers.rules import compute_widest_configured, group_shell_allow_rule

USER_PERMISSIONS_RELPATH = Path(".cursor/permissions.json")
PROJECT_PERMISSIONS_RELPATH = Path(".cursor/permissions.json")
USER_SANDBOX_RELPATH = Path(".cursor/sandbox.json")
PROJECT_SANDBOX_RELPATH = Path(".cursor/sandbox.json")
_UNRESTRICTED_TERMINAL = frozenset({"*", "**", ":*"})
_MAX_RULE_CHARS = 8192


def default_grok_build_permission_paths(home: Path) -> tuple[Path, Path]:
    """Return the documented user permissions.json and sandbox.json paths for Grok Build."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return (home / USER_PERMISSIONS_RELPATH, home / USER_SANDBOX_RELPATH)


def group_grok_build_terminal_rule(rule: str) -> str:
    """Classify a Grok Build `terminalAllowlist` entry into a record rule group."""
    if not isinstance(rule, str):
        raise TypeError("rule must be a string")
    text = rule.strip()
    if not text:
        return "ungrouped"
    if text in _UNRESTRICTED_TERMINAL:
        return "unrestricted-shell"
    return group_shell_allow_rule(f"Bash({text})")


def group_grok_build_mcp_rule(rule: str) -> str:
    """Classify a Grok Build `mcpAllowlist` entry into a record rule group."""
    if not isinstance(rule, str):
        raise TypeError("rule must be a string")
    text = rule.strip()
    if not text:
        return "ungrouped"
    if text in ("*", "**", "mcp__*") or text.endswith(("/*", ":*", "__*")):
        return "whole-tool-server"
    if "/" not in text and ":" not in text and "__" not in text:
        return "whole-tool-server"
    return "ungrouped"


def _read_rule_for_classification(stream: JsonStream) -> tuple[bytes, str]:
    if stream.ws() != 34:
        raise BadJson
    stream._next()  # noqa: SLF001 - consume opening quote for single allow-rule classification
    digest = hashlib.sha256()
    chars: list[str] = []
    while (ch := stream._next_string_char()) is not None:  # noqa: SLF001
        digest.update(ch.encode("utf-8"))
        if len(chars) < _MAX_RULE_CHARS:
            chars.append(ch)
    return (digest.digest()[:16], "".join(chars))


def _scan_instruction_field(stream: JsonStream, bucket: set[bytes]) -> None:
    empty_digest = hashlib.sha256(b"").digest()[:16]

    def add_one() -> None:
        stream.ws()
        d = stream.hash_string()
        if d != empty_digest:
            bucket.add(d)

    byte = stream.ws()
    if byte == 34:
        add_one()
    elif byte == 91:
        stream.scan_array(add_one)
    else:
        raise BadJson


def _scan_permissions(stream: JsonStream) -> tuple[int, int, dict[str, int]]:
    allow_seen: set[bytes] = set()
    deny_seen: set[bytes] = set()
    auto_allow: set[bytes] = set()
    groups: dict[str, int] = {}

    def on_term() -> None:
        digest, text = _read_rule_for_classification(stream)
        if digest not in allow_seen:
            allow_seen.add(digest)
            grp = group_grok_build_terminal_rule(text)
            groups[grp] = groups.get(grp, 0) + 1

    def on_mcp() -> None:
        digest, text = _read_rule_for_classification(stream)
        if digest not in allow_seen:
            allow_seen.add(digest)
            grp = group_grok_build_mcp_rule(text)
            groups[grp] = groups.get(grp, 0) + 1

    def on_auto_run(k: str | object, _ln: int) -> None:
        if k == "allow_instructions":
            _scan_instruction_field(stream, auto_allow)
        elif k == "block_instructions":
            _scan_instruction_field(stream, deny_seen)
        else:
            stream.skip_value(2)

    def on_root(k: str | object, _ln: int) -> None:
        if k == "terminalAllowlist":
            stream.scan_array(on_term)
        elif k == "mcpAllowlist":
            stream.scan_array(on_mcp)
        elif k == "autoRun":
            stream.scan_object(("allow_instructions", "block_instructions"), on_auto_run)
        else:
            stream.skip_value(1)

    stream.scan_object(("terminalAllowlist", "mcpAllowlist", "autoRun"), on_root)
    if auto_allow:
        groups["ungrouped"] = groups.get("ungrouped", 0) + len(auto_allow)
    return (len(allow_seen) + len(auto_allow), len(deny_seen), groups)


def _scan_sandbox(stream: JsonStream) -> bool:
    enabled: bool | None = None

    def on_root(k: str | object, _ln: int) -> None:
        nonlocal enabled
        if k == "enabled":
            enabled = stream.read_bool()
        else:
            stream.skip_value(1)

    stream.scan_object(("enabled",), on_root)
    return True if enabled is None else enabled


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
    max_bytes: int = MAX_FILE_BYTES,
) -> dict[str, dict[str, object]]:
    """Read Grok Build permissions.json and sandbox.json across user and project scopes."""
    if not isinstance(user_permissions_path, Path) or not isinstance(user_sandbox_path, Path):
        raise TypeError("user_permissions_path and user_sandbox_path must be Path")
    projects = _dedup_projects(project_dirs)

    rule_sets: list[dict[str, object]] = []
    u_st, u_perm = read_json_file(user_permissions_path, _scan_permissions, max_bytes=max_bytes)
    perm_unreadable = u_st == "unreadable"
    if u_perm is not None:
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

    us_st, us_on = read_json_file(user_sandbox_path, _scan_sandbox, max_bytes=max_bytes)
    user_sb_unreadable = us_st == "unreadable"
    base_sb = bool(us_on)

    proj_perm_unreadable = proj_sb_unreadable = sb_diff = False
    if projects is None:
        projects_ans = _unknown("not-looked-at")
    else:
        read_ok = 0
        for idx, proj in enumerate(projects, start=1):
            p_st, p_perm = read_json_file(proj / PROJECT_PERMISSIONS_RELPATH, _scan_permissions, max_bytes=max_bytes)
            if p_st == "unreadable":
                proj_perm_unreadable = True
            else:
                read_ok += 1
                if p_perm is not None:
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
            ps_st, ps_on = read_json_file(proj / PROJECT_SANDBOX_RELPATH, _scan_sandbox, max_bytes=max_bytes)
            if ps_st == "unreadable":
                proj_sb_unreadable = True
            elif ps_on is not None and ps_on != base_sb:
                sb_diff = True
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
        r_miss = ["held-in-vendor-account"]
        if projects is None:
            r_miss.append("not-looked-at")
        if any_perm_unreadable:
            r_miss.append("unreadable")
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

    if user_sb_unreadable or (proj_sb_unreadable and not sb_diff):
        sandbox_ans: dict[str, object] = _unknown("unreadable")
    else:
        sb_miss = ["held-in-vendor-account"]
        if projects is None:
            sb_miss.append("not-looked-at")
        if proj_sb_unreadable:
            sb_miss.append("unreadable")
        sandbox_ans = {
            "value": "some-sessions" if sb_diff else ("on" if base_sb else "off"),
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": sb_miss,
        }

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

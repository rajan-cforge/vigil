"""Zero-buffer reader for Antigravity CLI permissions, sandbox, modes, and proxy credentials (AG2-AG6, AG10).

Documented locations and keys (docs/claims.md AG2-AG6, AG10, settings schema):
- `~/.gemini/antigravity-cli/settings.json` (sparse persistence: absent keys mean defaults);
- `agentMode` (`auto`, `default`, `""` explicit manual, `accept-edits`, `plan`), `toolPermission`
  (`request-review`, `proceed-in-sandbox`, `strict`, `always-proceed` overriding `agentMode`),
  `enableTerminalSandbox` (bool; when absent, Auto enables the sandbox where available so sandbox
  state stays `unknown` unless an explicit boolean or non-Auto mode determines it),
  `allowNonWorkspaceAccess` (bool; default `false`), `trustedWorkspaces`, `sandboxProxy`
  (`username`/`password` counted only), and `permissions` (`allow`, `ask`, `deny` of `action(target)`
  resources classified from streaming parser state without materializing rule text, INV-A).
- Project/shared rule files are undocumented (AG5) and enterprise controls live in the cloud (AG10).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from vigil.readers._common import _add_evidence, _at_file, _Mark, _remember_mark, _rule_mark, _settings_home, _unknown
from vigil.readers._json_stream import MAX_FILE_BYTES, UNKNOWN_KEY, JsonStream, read_json_file
from vigil.readers._rule_stream import (
    classify_file_rule_stream,
    classify_mcp_rule_stream,
    classify_shell_rule_stream,
)
from vigil.readers.rules import compute_widest_configured

SETTINGS_RELPATH = Path(".gemini/antigravity-cli/settings.json")
_AGENT_MODES = {"": "manual", "auto": "auto", "default": "manual", "accept-edits": "accept-edits", "plan": "plan"}
_TOOL_PERMS = ("request-review", "proceed-in-sandbox", "strict", "always-proceed")
_ACTIONS = ("command", "unsandboxed", "read_file", "write_file", "mcp")
_NON_WORKSPACE_GROUP = "file-rule-on-home-or-credential-location"
_UNRESTRICTED_TARGETS = ("*", "**", ":*", "regex:.*", "regex:.+")


class _NoCloseParen(Exception):
    """Raised internally when an action(target) stream has no closing parenthesis."""


def default_antigravity_cli_settings_path(home: Path) -> Path:
    """Return the documented Antigravity CLI settings.json path for `home`."""
    if not isinstance(home, Path):
        raise TypeError("home must be a Path")
    return home / SETTINGS_RELPATH


def _inner_chars(chars: Iterator[str]) -> Iterator[str]:
    pending_rparen = 0
    for ch in chars:
        if ch in " \t\r\n":
            yield ch
            continue
        if ch == ")":
            pending_rparen += 1
            continue
        if pending_rparen:
            for _ in range(pending_rparen):
                yield ")"
            pending_rparen = 0
        yield ch
    if pending_rparen == 0:
        raise _NoCloseParen
    for _ in range(pending_rparen - 1):
        yield ")"


def _classify_ag_rule_chars(chars: Iterator[str], home: Path | None) -> str:
    act_cands = _ACTIONS
    act_pos = 0
    act_ws = False
    action: str | None = None
    for ch in chars:
        if ch == "(":
            action = next((a for a in act_cands if len(a) == act_pos), None)
            break
        if ch in " \t\r\n":
            if act_pos > 0:
                act_ws = True
        elif act_ws:
            act_cands = ()
        else:
            if act_cands:
                act_cands = tuple(a for a in act_cands if act_pos < len(a) and a[act_pos] == ch)
            act_pos += 1
    if action is None:
        return "ungrouped"
    try:
        inner = _inner_chars(chars)
        if action in ("command", "unsandboxed"):
            return classify_shell_rule_stream(inner, unrestricted=_UNRESTRICTED_TARGETS)
        if action in ("read_file", "write_file"):
            return classify_file_rule_stream(inner, home=home, allow_single_slash_root=True)
        return classify_mcp_rule_stream(inner, allow_colon_sep=True)
    except _NoCloseParen:
        return "ungrouped"


def group_antigravity_allow_rule(rule: str, *, home: Path | None = None) -> str:
    """Classify an Antigravity CLI `action(target)` allow rule into a record rule group."""
    if not isinstance(rule, str):
        raise TypeError("rule must be a string")
    if home is not None and not isinstance(home, Path):
        raise TypeError("home must be a Path or None")
    return _classify_ag_rule_chars(iter(rule), home)


def _scan_permissions(
    stream: JsonStream, home: Path | None, marks: list[_Mark]
) -> tuple[int, int, int, dict[str, int]]:
    allow_seen: set[bytes] = set()
    ask_seen: set[bytes] = set()
    deny_seen: set[bytes] = set()
    groups: dict[str, int] = {}

    def on_allow() -> None:
        digest, grp, mark = _rule_mark(stream, lambda it: _classify_ag_rule_chars(it, home))
        _remember_mark(marks, mark)
        if digest not in allow_seen:
            allow_seen.add(digest)
            groups[grp] = groups.get(grp, 0) + 1

    def on_hash(bucket: set[bytes]) -> None:
        digest, _, mark = _rule_mark(stream, lambda _: "")
        bucket.add(digest)
        _remember_mark(marks, mark)

    def on_perm(k: str | object, _ln: int) -> None:
        if k == "allow":
            stream.scan_array(on_allow)
        elif k == "ask":
            stream.scan_array(lambda: on_hash(ask_seen))
        elif k == "deny":
            stream.scan_array(lambda: on_hash(deny_seen))
        else:
            stream.skip_value(2)

    stream.scan_object(("allow", "ask", "deny"), on_perm)
    return (len(allow_seen), len(ask_seen), len(deny_seen), groups)


def _scan_settings(
    stream: JsonStream, home: Path | None, marks: list[_Mark], lines: dict[str, int]
) -> tuple[str | None, str | None, bool | None, bool, int, bool, tuple[int, int, int, dict[str, int]]]:
    agent_mode: str | None = None
    tool_perm: str | None = None
    sandbox_explicit: bool | None = None
    non_ws = False
    trusted_seen: set[bytes] = set()
    proxy_cred = False
    perms = (0, 0, 0, {})

    def on_proxy(k: str | object, _ln: int) -> None:
        nonlocal proxy_cred
        if k in ("username", "password"):
            stream.ws()
            if stream.match_string(("",)) is UNKNOWN_KEY:
                proxy_cred = True
        else:
            stream.skip_value(2)

    def on_trusted() -> None:
        stream.ws()
        trusted_seen.add(stream.hash_string())

    def on_root(k: str | object, line: int) -> None:
        nonlocal agent_mode, tool_perm, sandbox_explicit, non_ws, perms
        if k in ("agentMode", "toolPermission", "enableTerminalSandbox", "allowNonWorkspaceAccess"):
            lines[k] = line
        if k == "agentMode":
            stream.ws()
            raw = stream.match_string(_AGENT_MODES)
            agent_mode = _AGENT_MODES[raw] if isinstance(raw, str) else "other"
        elif k == "toolPermission":
            stream.ws()
            raw = stream.match_string(_TOOL_PERMS)
            tool_perm = raw if isinstance(raw, str) else "other"
        elif k == "enableTerminalSandbox":
            sandbox_explicit = stream.read_bool()
        elif k == "allowNonWorkspaceAccess":
            non_ws = stream.read_bool()
        elif k == "trustedWorkspaces":
            stream.scan_array(on_trusted)
        elif k == "sandboxProxy":
            stream.scan_object(("username", "password"), on_proxy)
        elif k == "permissions":
            perms = _scan_permissions(stream, home, marks)
        else:
            stream.skip_value(1)

    keys = (
        "agentMode",
        "toolPermission",
        "enableTerminalSandbox",
        "allowNonWorkspaceAccess",
        "trustedWorkspaces",
        "sandboxProxy",
        "permissions",
    )
    stream.scan_object(keys, on_root)
    return (agent_mode, tool_perm, sandbox_explicit, non_ws, len(trusted_seen), proxy_cred, perms)


def read_antigravity_cli_permissions(
    *,
    settings_path: Path,
    home: Path | None = None,
    max_bytes: int = MAX_FILE_BYTES,
) -> dict[str, dict[str, object]]:
    """Read Antigravity CLI permissions, sandbox, modes, and proxy credential counts."""
    if not isinstance(settings_path, Path):
        raise TypeError("settings_path must be a Path")
    if home is not None and not isinstance(home, Path):
        raise TypeError("home must be a Path or None")

    managed = _unknown("held-in-vendor-account")
    marks: list[_Mark] = []
    lines: dict[str, int] = {}
    status, parsed = read_json_file(settings_path, lambda s: _scan_settings(s, home, marks, lines), max_bytes=max_bytes)
    if status == "unreadable":
        unr = _unknown("unreadable")
        return {
            "permissions.agent.managed_settings": managed,
            "permissions.agent.sandbox": dict(unr),
            "permissions.agent.bypass_available": dict(unr),
            "permissions.agent.trusted_projects": dict(unr),
            "permissions.agent.rule_sets": dict(unr),
            "permissions.agent.widest_configured": dict(unr),
            "credentials.in_settings": dict(unr),
        }

    if parsed is None:
        agent_mode = tool_perm = sandbox_explicit = None
        rule_sets: list[dict[str, object]] = []
        non_ws = proxy_cred = False
        trusted_count = 0
    else:
        agent_mode, tool_perm, sandbox_explicit, non_ws, trusted_count, proxy_cred, perms = parsed
        allow_n, ask_n, deny_n, groups = perms
        if non_ws:
            # Owner, 2026-12-15: the setting opens files outside the workspace, so it is counted as one entry of
            # the file-rule group. The validator holds the group counts to the allow count, so it is one allow
            # entry as well; widest_configured then follows from the counts.
            allow_n += 1
            groups = {**groups, _NON_WORKSPACE_GROUP: groups.get(_NON_WORKSPACE_GROUP, 0) + 1}
        if tool_perm == "always-proceed":
            default_mode = "bypass"
        elif tool_perm == "strict":
            default_mode = "manual"
        elif agent_mode is not None:
            default_mode = agent_mode
        else:
            default_mode = "not-set"
        rule_sets = [
            {
                "scope": "user",
                "allow": allow_n,
                "ask": ask_n,
                "deny": deny_n,
                "groups": groups,
                "default_mode": default_mode,
            }
        ]

    if sandbox_explicit is not None:
        sandbox_ans: dict[str, object] = {
            "value": "on" if sandbox_explicit else "off",
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account"],
        }
    elif tool_perm in ("always-proceed", "strict") or agent_mode in ("manual", "accept-edits", "plan"):
        sandbox_ans = {
            "value": "off",
            "strength": "likely",
            "basis": ["settings-file", "vendor-documentation"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account"],
        }
    else:
        sandbox_ans = _unknown("not-looked-at")

    widest = compute_widest_configured(
        rule_sets,
        strengths=("exact",),
        basis=("settings-file",),
        coverage="partial",
        missing=("undocumented-by-vendor",),
    )

    in_settings = [{"kind": "password-like-in-settings", "count": 1, "scope": "user"}] if proxy_cred else []
    answers = {
        "permissions.agent.managed_settings": managed,
        "permissions.agent.sandbox": sandbox_ans,
        "permissions.agent.bypass_available": {
            "value": "yes",
            "strength": "exact",
            "basis": ["settings-file", "vendor-documentation"],
            "coverage": "partial",
            "missing": ["held-in-vendor-account"],
        },
        "permissions.agent.trusted_projects": {"value": trusted_count, "strength": "exact", "basis": ["settings-file"]},
        "permissions.agent.rule_sets": {
            "value": rule_sets,
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "partial",
            "missing": ["undocumented-by-vendor"],
        },
        "permissions.agent.widest_configured": widest,
        "credentials.in_settings": {
            "value": in_settings,
            "strength": "exact",
            "basis": ["settings-file"],
            "coverage": "complete",
        },
    }

    known_home = home or _settings_home(settings_path, SETTINGS_RELPATH)
    mode_key = "toolPermission" if tool_perm in ("always-proceed", "strict") else "agentMode"
    mode_marks = [(lines[mode_key], None)] if mode_key in lines else []
    sandbox_key = "enableTerminalSandbox" if sandbox_explicit is not None else mode_key
    sandbox_marks = [(lines[sandbox_key], None)] if sandbox_key in lines else []
    _add_evidence(sandbox_ans, _at_file(settings_path, sandbox_marks), known_home)
    _add_evidence(answers["permissions.agent.rule_sets"], _at_file(settings_path, [*marks, *mode_marks]), known_home)
    if non_ws:
        marks.append((lines["allowNonWorkspaceAccess"], None))
    _add_evidence(widest, _at_file(settings_path, marks), known_home)
    return answers

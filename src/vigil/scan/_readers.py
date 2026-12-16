"""Which readers the scan runs for each registry product, and the paths it hands each one.

Every reader on main is called here. A reader takes caller-selected paths: home paths come from the discovery roots
(claims K1, K25, X1, X14, X15, AG9, G16), and system paths (Codex's /etc/codex files, claims X1 and X2) come only
through the machine mapping, so a scan given none looks at none. A reader that raises is recorded as failed and the
fields it feeds are unknown, unreadable. File lists (Codex sessions, SSH keys) are made without following links and
are capped.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from vigil.discovery import CHROMIUM_STORES, Roots
from vigil.readers._common import _unknown
from vigil.readers.antigravity_cli_connections import (
    default_antigravity_cli_connection_paths,
    read_antigravity_cli_connections,
)
from vigil.readers.antigravity_cli_permissions import (
    default_antigravity_cli_settings_path,
    read_antigravity_cli_permissions,
)
from vigil.readers.antigravity_cli_transcripts import (
    default_antigravity_cli_transcripts_dir,
    read_antigravity_cli_transcripts,
)
from vigil.readers.claude_code import USER_SETTINGS_RELPATH, read_claude_code_rules
from vigil.readers.claude_code_connections import default_claude_code_connection_paths, read_claude_code_connections
from vigil.readers.claude_code_modes import default_claude_code_mode_paths, read_claude_code_modes
from vigil.readers.claude_code_transcripts import default_claude_code_transcripts_dir, read_claude_code_transcripts
from vigil.readers.claude_desktop import default_claude_desktop_dir, read_claude_desktop, read_claude_desktop_managed
from vigil.readers.claude_in_chrome import read_claude_in_chrome
from vigil.readers.codex import read_codex
from vigil.readers.credentials import (
    _file_metadata,
    _file_protection,
    read_agent_login_in_reach,
    read_developer_credentials_in_reach,
)
from vigil.readers.credentials.identifiers import read_identified_credentials_in_reach
from vigil.readers.cursor_cli import read_cursor_cli
from vigil.readers.gemini_cli import _LIMIT as _GEMINI_READ_LIMIT
from vigil.readers.gemini_cli import read_gemini_cli
from vigil.readers.grok_build_desktop import default_grok_build_desktop_state_path, read_grok_build_desktop_activity
from vigil.readers.grok_build_permissions import default_grok_build_permission_paths, read_grok_build_permissions
from vigil.readers.openclaw import read_openclaw
from vigil.readers.openclaw_transcripts import default_openclaw_agents_dir, read_openclaw_transcripts
from vigil.readers.rules import compute_widest_configured
from vigil.readers.sculptor import default_sculptor_tasks_dir, read_sculptor_permissions, read_sculptor_tasks
from vigil.record import install_widest_in_force
from vigil.record.identifiers import identifier_problems
from vigil.registry import KNOWN_AGENTS, Agent

FILE_LIST_LIMIT = 10_000
_RAN = {"state": "ran"}
_FAILED = {"state": "failed", "reason": "unreadable"}
_MODES = ("managed_settings", "sandbox", "bypass_available", "bypass_previously_accepted")
_MODE_FIELDS = tuple(f"permissions.agent.{name}" for name in _MODES)
_ACTIVITY = (
    "activity.active_days",
    "activity.tool_uses",
    "run.ever_used",
    "run.last_active_at",
    "run.last_active_on",
    "credentials.used",
)
_CC_CONN_FIELDS = ("connections.tool_servers", "connections.hooks", "connections.plugins")
_CODEX_FIELDS = (*_MODE_FIELDS, "permissions.agent.shared_settings_with", "permissions.agent.trusted_projects")
_CODEX_FIELDS += ("permissions.agent.projects", "connections.tool_servers", "credentials.in_settings", "run.ever_used")
_CODEX_FIELDS += (
    "permissions.agent.rule_sets",
    "permissions.agent.widest_configured",
    "permissions.agent.starting_mode",
)
_CODEX_FIELDS += ("activity.active_days", "activity.tool_uses", "run.last_active_at", "credentials.used")
_CODEX_FIELDS += ("permissions.agent.sandbox_network",)
_GROK_PERM_FIELDS = (
    "permissions.agent.managed_settings",
    "permissions.agent.starting_mode",
    "permissions.agent.bypass_available",
    "permissions.agent.bypass_previously_accepted",
    "permissions.agent.sandbox",
    "permissions.agent.projects",
    "permissions.agent.rule_sets",
    "permissions.agent.widest_configured",
)
_CURSOR_CLI_FIELDS = (
    "permissions.agent.starting_mode",
    "permissions.agent.sandbox",
    "permissions.agent.sandbox_network",
)
_CURSOR_CLI_FIELDS += ("permissions.agent.rule_sets", "permissions.agent.widest_configured")
_RULE_SETS = "permissions.agent.rule_sets"
_AG_PERM_FIELDS = (
    "permissions.agent.managed_settings",
    "permissions.agent.sandbox",
    "permissions.agent.bypass_available",
    "permissions.agent.trusted_projects",
    "permissions.agent.rule_sets",
    "permissions.agent.widest_configured",
    "credentials.in_settings",
)
_IN_REACH = "credentials.in_reach"
_MANAGED = "permissions.agent.managed_settings"
_BYPASS = "permissions.agent.bypass_available"
_ACCEPTED = "permissions.agent.bypass_previously_accepted"
_STARTING = "permissions.agent.starting_mode"
_IN_SETTINGS = "credentials.in_settings"
_OPENCLAW_FIELDS = ("permissions.agent.sandbox", "permissions.agent.rule_sets", "permissions.agent.widest_configured")
_OPENCLAW_FIELDS += ("connections.remote_control", "credentials.in_settings", "permissions.agent.starting_mode")
_OPENCLAW_FIELDS += ("exposure.configured", "exposure.gateway_auth", _ACCEPTED)
_GEMINI_FIELDS = ("activity.active_days", "activity.tool_uses", "connections.hooks", "connections.plugins")
_GEMINI_FIELDS += ("connections.tool_servers", "credentials.in_settings", "permissions.agent.bypass_available")
_GEMINI_FIELDS += ("permissions.agent.rule_sets", "permissions.agent.sandbox", "permissions.agent.starting_mode")
_GEMINI_FIELDS += ("permissions.agent.widest_configured", "run.ever_used", "run.last_active_at")
_GEMINI_FIELDS += ("permissions.agent.managed_settings",)
_OAUTH_FILE = Path(".gemini/oauth_creds.json")
_SCULPTOR_FIELDS = (_BYPASS, _STARTING, "permissions.agent.sandbox", "permissions.agent.widest_in_force")
_DESKTOP_FIELDS = ("connections.tool_servers", "credentials.in_settings", "permissions.agent.bypass_available")
_DESKTOP_FIELDS += ("connections.remote_control", "connections.account_connectors", "permissions.agent.starting_mode")
_DESKTOP_FIELDS += ("permissions.agent.browser_mode", "permissions.agent.network_domains", "connections.browser_tools")
_DESKTOP_FIELDS += ("connections.scheduled_tasks", "connections.remote_folders")
_TIMED = ("activity.active_days", "run.ever_used", "run.last_active_at")
_HELD_ELSEWHERE = (*_TIMED, "activity.tool_uses", "credentials.used")
_DESKTOP_FIELDS += _HELD_ELSEWHERE
_AG_CONN_FIELDS = ("connections.tool_servers", "connections.hooks", "connections.plugins", _IN_SETTINGS)
_CRED = "credentials-in-reach"
_ORDER = ("verified", "exact", "likely", "unknown")


def _call(readers: dict, name: str, fields: Sequence[str], read: Callable[[], Mapping]) -> dict[str, object]:
    """Run one reader; a reader that raises is failed and its fields are unknown, unreadable."""
    try:
        answers = dict(read())
    except Exception:  # noqa: BLE001 - a package that raises is a failed reader; the scan goes on.
        readers[name] = dict(_FAILED)
        return {field: _unknown("unreadable") for field in fields}
    readers.setdefault(name, dict(_RAN))
    return answers


def _files(folder: Path, suffix: str) -> list[Path] | None:
    """Regular files under a folder whose names end with suffix, links not followed, sorted and capped; None when
    the folder cannot be listed."""
    found: list[Path] = []
    if not folder.is_dir() or folder.is_symlink():
        return found
    try:
        for parent, folders, names in os.walk(folder, onerror=_raise):
            folders[:] = [name for name in folders if not Path(parent, name).is_symlink()]
            found += [Path(parent, name) for name in names if name.endswith(suffix)]
            if len(found) >= FILE_LIST_LIMIT:
                break
    except OSError:
        return None
    return sorted(path for path in found[:FILE_LIST_LIMIT] if path.is_file() and not path.is_symlink())


def _raise(error: OSError) -> None:
    raise error


def _merged(answers: list[object]) -> dict[str, object]:
    """One credentials.in_reach answer from several readers: entries joined, the weakest strength, gaps kept."""
    known = [a for a in answers if isinstance(a, Mapping) and a.get("strength") != "unknown"]
    if not known:
        return dict(answers[0]) if isinstance(answers[0], Mapping) else _unknown("unreadable")
    gaps = {gap for a in known for gap in a.get("missing") or []}
    gaps |= {a.get("reason") for a in answers if isinstance(a, Mapping) and a.get("strength") == "unknown"}
    merged: dict[str, object] = {
        "value": [entry for a in known for entry in a.get("value") or []],
        "strength": max((a.get("strength") for a in known), key=_ORDER.index),
        "basis": sorted({basis for a in known for basis in a.get("basis") or []}),
        "coverage": "partial" if gaps else "complete",
    }
    if gaps:
        merged["missing"] = sorted(gaps)
    return merged


def credentials_in_reach(roots: Roots, readers: dict) -> dict[str, object]:
    """Every documented agent login file (claims X14, G16): another agent's is in reach too; the developer credential
    locations and SSH keys in ~/.ssh with their identifiers (#89). One credentials.in_reach answer for every agent."""
    home = roots.home
    answers = []
    for entry in KNOWN_AGENTS:
        login = _call(readers, _CRED, (_IN_REACH,), lambda slug=entry.slug: read_agent_login_in_reach(home, slug))
        found = login.get(_IN_REACH)
        if not (isinstance(found, Mapping) and found.get("reason") == "no-reader"):
            answers.append(found)  # A product with no documented login file has nothing to count.
    keys = _files(home / ".ssh", "")
    identified = _call(readers, _CRED, (_IN_REACH,), lambda: read_identified_credentials_in_reach(home, ssh_paths=keys))
    found = _checked(identified.get(_IN_REACH))
    developer = _call(readers, _CRED, (_IN_REACH,), lambda: read_developer_credentials_in_reach(home))
    located = developer.get(_IN_REACH)
    if isinstance(located, Mapping) and isinstance(located.get("value"), list):
        # Identified inventory already includes file-level metadata fallbacks. Keep the other kinds and the gaps
        # from the independent metadata reader, including when the identifier reader failed.
        named = found.get("value") if isinstance(found, Mapping) else None
        kinds = (
            {entry.get("kind") for entry in named if isinstance(entry, Mapping)} if isinstance(named, list) else set()
        )
        located = {
            **located,
            "value": [
                entry for entry in located["value"] if not (isinstance(entry, Mapping) and entry.get("kind") in kinds)
            ],
        }
    gemini = _call(readers, _CRED, (_IN_REACH,), lambda: {_IN_REACH: _gemini_oauth(home)})
    # Web sessions and project env files have no inventory yet: the answer keeps that gap.
    parts = [*answers, found, located, gemini.get(_IN_REACH), _unknown("no-reader")]
    return {_IN_REACH: _merged([part for part in parts if part is not None])}


def _checked(answer: object) -> object:
    """An identifier the record's validator would refuse is left out, with an unreadable gap, so one bad name never
    costs the agent its whole line; the entry and its count stay."""
    if not isinstance(answer, Mapping) or not isinstance(answer.get("value"), list):
        return answer
    entries, dropped = [], False
    for entry in answer["value"]:
        if isinstance(entry, Mapping) and identifier_problems(entry):
            entry, dropped = {key: value for key, value in entry.items() if key != "identifiers"}, True
        entries.append(entry)
    if not dropped:
        return answer
    missing = answer.get("missing") if isinstance(answer.get("missing"), list) else []
    return {**answer, "value": entries, "coverage": "partial", "missing": sorted({*missing, "unreadable"})}


def _codex_sessions(home: Path) -> tuple[list[Path] | None, list[str]]:
    """Codex's session files in sessions/ and archived_sessions/ (claims X15), and the listing gaps: a folder that
    cannot be listed is unreadable, a list cut at the cap is not looked at in full. None when neither was listed."""
    found: list[Path] = []
    missing: set[str] = set()
    listed = False
    for folder in ("sessions", "archived_sessions"):
        files = _files(home / ".codex" / folder, ".jsonl")
        if files is None:
            missing.add("unreadable")
            continue
        listed = True
        if len(files) >= FILE_LIST_LIMIT:
            missing.add("not-looked-at")
        found += files
    return (found if listed else None), sorted(missing)


_MODE_ORDER = ("bypass", "other", "auto", "dont-ask", "accept-edits", "manual", "plan")


def _wider(first: object, second: object, order: Sequence[str]) -> object:
    """One answer from two sources of the same fact, never narrower than either: the widest value of the order wins
    outright; otherwise an unknown on either side stays unknown, as it could be wider; otherwise the wider one,
    with both sides' gaps."""
    answers = [a for a in (first, second) if isinstance(a, Mapping)]
    if len(answers) < 2:
        return answers[0] if answers else _unknown("unreadable")
    values = [a.get("value") if a.get("strength") != "unknown" else None for a in answers]
    known = [v for v in values if isinstance(v, str) and v in order]
    if order[0] in known:
        return next(a for a, v in zip(answers, values, strict=True) if v == order[0])
    if len(known) < 2:
        return next((a for a, v in zip(answers, values, strict=True) if v not in known), answers[0])
    wider = min(zip(answers, values, strict=True), key=lambda pair: order.index(pair[1]))[0]
    gaps = {g for a in answers for g in a.get("missing") or []}
    return {**wider, "coverage": "partial", "missing": sorted(gaps)} if gaps else dict(wider)


def _sandbox_of(first: object, second: object) -> object:
    """Two known sandbox answers that differ are some-sessions; an unknown on either side stays unknown."""
    answers = [a for a in (first, second) if isinstance(a, Mapping)]
    if len(answers) < 2:
        return answers[0] if answers else _unknown("unreadable")
    unknown = next((a for a in answers if a.get("strength") == "unknown"), None)
    if unknown is not None:
        return unknown
    values = {a.get("value") for a in answers}
    joined = dict(answers[0]) if len(values) == 1 else {**answers[0], "value": "some-sessions"}
    gaps = {g for a in answers for g in a.get("missing") or []}
    return {**joined, "coverage": "partial", "missing": sorted(gaps)} if gaps else joined


_CURSOR_PROJECT_FIELDS = (
    "permissions.agent.rule_sets",
    "permissions.agent.widest_configured",
    "permissions.agent.starting_mode",
    "permissions.agent.sandbox",
    "permissions.agent.sandbox_network",
)
"""Cursor answers built from project folders as well as the home (Codex's review of #126)."""


def _unread_projects_to(answers: dict[str, object], fields: Sequence[str], gaps: object) -> None:
    """An unknown answer a project could have settled says why: an unreadable project discovery, whatever reason the
    reader gave without the projects (Codex's review of #126)."""
    if not isinstance(gaps, list | tuple) or "unreadable" not in gaps:
        return
    for field in fields:
        answer = answers.get(field)
        if isinstance(answer, dict) and answer.get("strength") == "unknown":
            answers[field] = {**answer, "reason": "unreadable"}


def _absent(path: Path) -> bool:
    """Whether a path is known not to exist; one that cannot be probed is not absent."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        return False
    return False


def _configured_of(rule_sets: object) -> dict[str, object]:
    """widest_configured over joined rule sets, with their strength, basis, coverage and gaps (Codex's review of #126:
    the writer recomputes it from the rule sets)."""
    if not isinstance(rule_sets, Mapping) or rule_sets.get("strength") == "unknown":
        reason = rule_sets.get("reason") if isinstance(rule_sets, Mapping) else None
        return _unknown(reason if isinstance(reason, str) else "unreadable")
    return compute_widest_configured(
        [entry for entry in rule_sets.get("value") or [] if isinstance(entry, Mapping)],
        strengths=(str(rule_sets.get("strength")),),
        basis=tuple(rule_sets.get("basis") or ("settings-file",)),
        coverage=str(rule_sets.get("coverage") or "complete"),
        missing=tuple(rule_sets.get("missing") or ()),
    )


def _joined_cursor(app: dict[str, object], cli: dict[str, object]) -> dict[str, object]:
    """Cursor the app (claims C1 to C3) and its CLI (#124) share ~/.cursor: one set of answers. Rule sets are joined;
    the widest group is recomputed from them; the mode takes the wider, never lowering; sandbox differing is
    some-sessions, with both sides' gaps; network is the CLI's."""
    joined = {**cli, **app}
    rules = [a for a in (app.get(_RULE_SETS), cli.get(_RULE_SETS)) if isinstance(a, Mapping)]
    joined[_RULE_SETS] = _merged(rules or [None])
    joined["permissions.agent.starting_mode"] = _wider(
        app.get("permissions.agent.starting_mode"), cli.get("permissions.agent.starting_mode"), _MODE_ORDER
    )
    joined["permissions.agent.widest_configured"] = _configured_of(joined[_RULE_SETS])
    joined["permissions.agent.sandbox"] = _sandbox_of(
        app.get("permissions.agent.sandbox"), cli.get("permissions.agent.sandbox")
    )
    joined["permissions.agent.sandbox_network"] = cli.get("permissions.agent.sandbox_network")
    return joined


def _listing(folder: Path, suffix: str, root: Path | None = None) -> tuple[list[Path], set[str]]:
    """Regular files under a folder whose names end with suffix, and what the listing could not cover. Every folder
    from beneath root down to folder is probed without following links: a missing one is absence, with no gap; a link
    is not followed, not-looked-at; a file in its place or a failed probe is unreadable. Inside, a link or a list cut
    at the cap is not-looked-at and a file that cannot be probed unreadable (Codex's reviews of #123). No probe
    failure leaves this function."""
    base = root if root is not None and folder.is_relative_to(root) and folder != root else folder.parent
    path = base
    for part in folder.relative_to(base).parts:
        path = path / part
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            return [], set()
        except OSError:
            return [], {"unreadable"}
        if stat.S_ISLNK(mode):
            return [], {"not-looked-at"}
        if not stat.S_ISDIR(mode):
            return [], {"unreadable"}
    found: list[Path] = []
    gaps: set[str] = set()
    try:
        for parent, folders, names in os.walk(folder, onerror=_raise):
            kinds = {name: _kind(Path(parent, name), gaps) for name in (*folders, *names)}
            linked = [name for name in folders if kinds[name] != "folder"]
            if suffix and any(name.endswith(suffix) for name in folders if name not in linked):
                gaps.add("unreadable")  # A folder named as the files are stands where a file belongs.
            folders[:] = [name for name in folders if name not in linked and not (suffix and name.endswith(suffix))]
            files = [Path(parent, name) for name in names if name.endswith(suffix)]
            if linked or any(kinds[path.name] == "link" for path in files):
                gaps.add("not-looked-at")
            found += [path for path in files if kinds[path.name] == "file"]
            if len(found) >= FILE_LIST_LIMIT:
                gaps.add("not-looked-at")
                break
    except OSError:
        return [], {"unreadable"}
    return sorted(found[:FILE_LIST_LIMIT]), gaps


def _kind(path: Path, gaps: set[str]) -> str:
    """folder, file, link or other, without following links; a probe failure is an unreadable gap."""
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        gaps.add("unreadable")
        return "other"
    if stat.S_ISLNK(mode):
        return "link"
    return "folder" if stat.S_ISDIR(mode) else "file" if stat.S_ISREG(mode) else "other"


def _with_gaps(answers: dict[str, object], fields: Sequence[str], gaps: set[str]) -> None:
    """Mark each known answer partial with the listing gaps it rests on. An unknown answer keeps its own reason,
    except the generic not-looked-at, which a listing that could not be read makes unreadable."""
    for field in fields:
        answer = answers.get(field)
        if not gaps or not isinstance(answer, dict):
            continue
        if answer.get("strength") == "unknown":
            if answer.get("reason") == "not-looked-at" and "unreadable" in gaps:
                answers[field] = {**answer, "reason": "unreadable"}
            continue
        earlier = answer.get("missing") if answer.get("coverage") == "partial" else []
        answers[field] = {
            **answer,
            "coverage": "partial",
            "missing": sorted({*(earlier if isinstance(earlier, list) else []), *gaps}),
        }


_GEMINI_FED = {
    "policies": ("permissions.agent.rule_sets", "permissions.agent.widest_configured"),
    "extensions": ("connections.tool_servers", "connections.hooks", "connections.plugins", "credentials.in_settings"),
    "chats": ("activity.active_days", "activity.tool_uses", "run.last_active_at", "run.ever_used"),
}
"""Which answers each Gemini CLI listing feeds, so its gaps are carried there."""


def _gemini(agent: Agent, machine: Mapping, home: Path, observed: datetime, readers: dict) -> dict[str, object]:
    """Gemini CLI (#118): system files from the machine mapping (G1, G11); user policies, extension manifests (G14)
    and chat files under tmp/<hash>/chats (G17) listed from the home, each listing's gaps carried to the answers it
    feeds. No trusted folder is known (G9), so trusted projects are not looked at. Its login files are counted by the
    shared inventory, once per file."""
    paths = {key: machine.get(f"gemini_{key}") for key in ("system_settings", "system_defaults", "admin_policies")}
    paths = {key: path if isinstance(path, Path) else None for key, path in paths.items()}
    gemini = home / ".gemini"
    user_policies, policy_gaps = _listing(gemini / "policies", ".toml", home)
    policies = [(path, "user") for path in user_policies]
    admin_gaps: set[str] | None = None
    if paths["admin_policies"] is not None:
        admin, admin_gaps = _listing(paths["admin_policies"], ".toml")
        policies += [(path, "managed") for path in admin]
        policy_gaps |= admin_gaps
    manifests, extension_gaps = _listing(gemini / "extensions", ".json", home)
    extensions = [path for path in manifests if path.name == "gemini-extension.json"]
    chats, chat_gaps = _listing(gemini / "tmp", ".json", home)
    more, more_gaps = _listing(gemini / "tmp", ".jsonl", home)
    sessions = sorted(path for path in chats + more if path.parent.name == "chats")
    # The reader reads at most its own limit of each list: hand it no more, and carry the cut (Codex's review).
    policies, policy_gaps = _within_reader_limit(policies, policy_gaps)
    extensions, extension_gaps = _within_reader_limit(extensions, extension_gaps)
    sessions, chat_gaps = _within_reader_limit(sessions, chat_gaps | more_gaps)
    answers = _call(
        readers,
        "agent-settings",
        _GEMINI_FIELDS,
        lambda: read_gemini_cli(
            home=home,
            system=paths["system_settings"],
            system_defaults=paths["system_defaults"],
            trusted_projects=None,
            policy_files=policies,
            extensions=extensions,
            sessions=sessions,
            observed_at=observed,
            admin_policy_gaps=admin_gaps,
        ),
    )
    answers.pop(_IN_REACH, None)
    for key, gaps in (("policies", policy_gaps), ("extensions", extension_gaps), ("chats", chat_gaps)):
        _with_gaps(answers, _GEMINI_FED[key], gaps)
    answers["permissions.agent.widest_in_force"] = install_widest_in_force(
        answers.get("permissions.agent.rule_sets"),
        agent_id=agent.id,
        version=agent.version,
        starting_mode=answers.get("permissions.agent.starting_mode"),
    )
    return answers


def _within_reader_limit(paths: list, gaps: set[str]) -> tuple[list, set[str]]:
    if len(paths) <= _GEMINI_READ_LIMIT:
        return paths, gaps
    return paths[:_GEMINI_READ_LIMIT], gaps | {"not-looked-at"}


def _gemini_oauth(home: Path) -> object:
    """Gemini CLI's OAuth file (G16), which the inventory does not list: in reach of every agent, counted once (the
    MCP token file beside it is the inventory's). Absent: nothing to add. Metadata that cannot be inspected: an
    unreadable gap (Codex's review of #123)."""
    metadata, gap = _file_metadata(home / _OAUTH_FILE)
    if gap:
        return _unknown(gap)
    if metadata is None:
        return None
    entry = {"kind": "agent-login-file", "count": 1, "protection": _file_protection(metadata)}
    return {"value": [entry], "strength": "exact", "basis": ["file-metadata"], "coverage": "complete"}


_CODEX_PROJECT_FIELDS = (
    "permissions.agent.projects",
    "permissions.agent.rule_sets",
    "permissions.agent.widest_configured",
    "permissions.agent.starting_mode",
    "permissions.agent.sandbox",
    "permissions.agent.sandbox_network",
    "connections.tool_servers",
    "credentials.in_settings",
)
"""Codex answers the reader builds from project layers as well as the user's (Codex's review of #127)."""


def _project_gaps_to(answers: dict[str, object], fields: Sequence[str], gaps: object) -> None:
    """Mark each known answer that reads project folders partial with project discovery's gap reasons. An unknown
    answer keeps its own reason, except the generic not-looked-at, which an unreadable discovery makes unreadable."""
    reasons = {gap for gap in gaps if isinstance(gap, str)} if isinstance(gaps, list | tuple) else set()
    for field in fields:
        answer = answers.get(field)
        if not reasons or not isinstance(answer, dict):
            continue
        if answer.get("strength") == "unknown":
            if answer.get("reason") == "not-looked-at" and "unreadable" in reasons:
                answers[field] = {**answer, "reason": "unreadable"}
            continue
        earlier = answer.get("missing") if answer.get("coverage") == "partial" else []
        missing = sorted({*(earlier if isinstance(earlier, list) else []), *reasons})
        answers[field] = {**answer, "coverage": "partial", "missing": missing}


_SHARED_FIELDS = (_RULE_SETS, "permissions.agent.widest_configured")
_SANDBOX = "permissions.agent.sandbox"


def _claude_code_modes(machine: Mapping, home: Path) -> Mapping[str, object]:
    """The modes reader on Claude Code's settings, for Claude Code and for Claude Desktop, which shares them."""
    managed = machine.get("claude_code_managed_settings")
    _managed, user, remote = default_claude_code_mode_paths(home)
    return read_claude_code_modes(
        managed_path=managed if isinstance(managed, Path) else None,
        user_path=user,
        project_dirs=machine.get("project_dirs"),
        remote_managed_path=remote,
    )


def _shared_claude_code_settings(machine: Mapping, home: Path, readers: dict) -> dict[str, object]:
    """Claude Desktop's rule sets and sandbox: its Code tab reads Claude Code's settings files (claims DS1). The vendor
    states it for the rules, which keep their strength; the sandbox is inferred, so likely at best, and Cowork's VM is
    not counted (DS2). Desktop's bypass answers are its own. Read whether or not Claude Code itself is installed;
    project discovery's gaps are kept."""
    managed = machine.get("claude_code_managed_settings")
    rules = lambda: read_claude_code_rules(  # noqa: E731 - one call, named for _call
        managed_path=managed if isinstance(managed, Path) else None,
        user_path=home / USER_SETTINGS_RELPATH,
        home=home,
        project_dirs=machine.get("project_dirs"),
    )
    found = _call(readers, "agent-settings", _SHARED_FIELDS, rules)
    answers = {field: found[field] for field in _SHARED_FIELDS}
    sandbox = _call(readers, "agent-settings", (_SANDBOX,), lambda: _claude_code_modes(machine, home))[_SANDBOX]
    if isinstance(sandbox, Mapping) and sandbox.get("strength") != "unknown":
        sandbox = {**sandbox, "strength": "likely"}
    answers[_SANDBOX] = sandbox
    _project_gaps_to(answers, (*_SHARED_FIELDS, _SANDBOX), machine.get("project_gaps"))
    shared = {"value": ["claude-code"], "strength": "exact", "basis": ["registry"], "coverage": "complete"}
    return {**answers, "permissions.agent.shared_settings_with": shared}


def product_answers(agent: Agent, machine: Mapping, roots: Roots, readers: dict) -> dict[str, object]:
    """The answers of every reader for one installed product other than Claude Code's rules."""
    home, now = roots.home, machine.get("now")
    observed = datetime.fromtimestamp(now if isinstance(now, int | float) else 0, tz=UTC)
    if agent.id == "claude-code":
        managed = machine.get("claude_code_managed_settings")
        managed_mcp = machine.get("claude_code_managed_mcp")
        _mm, _ms, user_state, user_settings, remote_settings, plugins_dir = default_claude_code_connection_paths(home)
        modes = lambda: _claude_code_modes(machine, home)  # noqa: E731 - one call, named for _call
        connections = lambda: read_claude_code_connections(  # noqa: E731 - one call, named for _call
            managed_mcp_path=managed_mcp if isinstance(managed_mcp, Path) else None,
            managed_settings_path=managed if isinstance(managed, Path) else None,
            user_settings_path=user_settings,
            user_state_path=user_state,
            remote_settings_path=remote_settings,
            plugins_dir=plugins_dir,
            project_dirs=machine.get("project_dirs"),
        )
        transcripts = default_claude_code_transcripts_dir(home)
        return {
            "run.last_active_at": _unknown("cannot-be-known-from-disk"),
            "run.last_active_on": _unknown("cannot-be-known-from-disk"),
            **_call(readers, "agent-settings", _MODE_FIELDS, modes),
            **_call(readers, "agent-settings", _CC_CONN_FIELDS, connections),
            **_call(
                readers,
                "transcripts",
                _ACTIVITY,
                lambda: read_claude_code_transcripts(transcripts_dir=transcripts, observed_at=observed),
            ),
        }
    if agent.id in ("codex-cli", "chatgpt-desktop"):
        paths = {key: machine.get(f"codex_{key}") for key in ("system_config", "requirements", "legacy_managed")}
        paths = {key: path if isinstance(path, Path) else None for key, path in paths.items()}
        sessions, session_missing = _codex_sessions(home)
        # Only folders the caller knows Codex trusts (claims X6): with none given, projects stay not looked at.
        discovered = machine.get("project_dirs")
        trusted = machine.get("codex_trusted_projects")
        projects = (
            [Path(folder) / ".codex" / "config.toml" for folder in trusted] if isinstance(trusted, list) else None
        )
        codex = lambda: read_codex(  # noqa: E731 - one call, named for _call
            agent,
            user=home / ".codex" / "config.toml",
            system=paths["system_config"],
            managed=paths["requirements"],
            legacy_managed=paths["legacy_managed"],
            trusted_projects=projects,
            # Every discovered folder; the reader keeps those the user config marks trusted (#122).
            project_dirs=discovered if isinstance(discovered, list) and projects is None else None,
            sessions=sessions,
            observed_at=observed,
            session_missing=session_missing,
        )
        answers = _call(readers, "agent-settings", _CODEX_FIELDS, codex)
        _project_gaps_to(answers, _CODEX_PROJECT_FIELDS, machine.get("project_gaps"))
        # The install-wide answer from Codex's own mode (X20, FX10) and rules (X17).
        answers["permissions.agent.widest_in_force"] = install_widest_in_force(
            answers.get("permissions.agent.rule_sets"),
            agent_id=agent.id,
            version=agent.version,
            starting_mode=answers.get("permissions.agent.starting_mode"),
        )
        return answers
    if agent.id == "gemini-cli":
        return _gemini(agent, machine, home, observed, readers)
    if agent.id == "openclaw":
        # The socket table's listening answer comes from the run state; the reader's configured-listener fallback
        # is used only for a gateway known to be running, which the scan does not establish here (#114).
        claw = _call(
            readers, "agent-settings", _OPENCLAW_FIELDS, lambda: read_openclaw(home=home, version=agent.version)
        )
        sessions = default_openclaw_agents_dir(home)
        activity = lambda: read_openclaw_transcripts(agents_dir=sessions, observed_at=observed)  # noqa: E731
        # With no session the reader leaves the last-active time out; it ran, so the reason is not no-reader.
        claw = {"run.last_active_at": _unknown("cannot-be-known-from-disk")} | claw
        claw.update(_call(readers, "transcripts", _ACTIVITY, activity))
        # Claims MD3: the Policy plugin reports drift and enforces nothing; no managed location is documented.
        claw[_MANAGED] = _unknown("undocumented-by-vendor")
        # Claims R17b: exec security full, documented in every version the row quotes, turns approvals off.
        claw[_BYPASS] = {"value": "yes", "strength": "exact", "basis": ["vendor-documentation"]}
        # The exec security mode (R17, R17b) is the install-wide mode: full is the widest; unknown stays unknown. A
        # denied agent's allowlist is a rule set marked not in force, which the rollup leaves out.
        claw["permissions.agent.widest_in_force"] = install_widest_in_force(
            claw.get("permissions.agent.rule_sets"),
            agent_id=agent.id,
            version=agent.version,
            starting_mode=claw.get("permissions.agent.starting_mode"),
        )
        return claw
    if agent.id == "claude-desktop":
        app = default_claude_desktop_dir(home)
        # Both observed session trees (OBS-D12), each listing's gaps carried to the session answers (Codex's review).
        sessions: list[Path] = []
        listing_gaps: set[str] = set()
        for tree in ("claude-code-sessions", "local-agent-mode-sessions"):
            listed, gaps = _listing(app / tree, ".json", home)
            sessions += [path for path in listed if path.name.startswith("local_")]
            listing_gaps |= gaps
        desktop = _call(
            readers,
            "agent-settings",
            _DESKTOP_FIELDS,
            lambda: read_claude_desktop(
                app, sessions=sorted(sessions), session_gaps=listing_gaps, observed_at=observed
            ),
        )
        # Claims MD1: the machine and user Managed Preferences files, from the machine mapping.
        preferences = machine.get("claude_desktop_managed_preferences")
        preferences = preferences if isinstance(preferences, tuple) else None
        managed = lambda: read_claude_desktop_managed(preferences)  # noqa: E731
        desktop.update(_call(readers, "agent-settings", (_MANAGED,), managed))
        # Claims HL6: an acceptance dialog is reported; no vendor page says where its answer is kept.
        desktop[_ACCEPTED] = _unknown("undocumented-by-vendor")
        desktop.update(_shared_claude_code_settings(machine, home, readers))
        # The widest mode its sessions record (OBS-D11) over the shared rules. A mode the reader does not know could
        # be wider than any rule, so the rules do not answer for it.
        mode = desktop.get(_STARTING)
        known = not (isinstance(mode, Mapping) and mode.get("value") == "other")
        desktop["permissions.agent.widest_in_force"] = install_widest_in_force(
            desktop[_RULE_SETS],
            agent_id=agent.id,
            version=agent.version,
            starting_mode=mode if known else _unknown("cannot-be-known-from-disk"),
        )
        return desktop
    if agent.id == "antigravity-cli":
        settings = default_antigravity_cli_settings_path(home)
        perms = _call(
            readers,
            "agent-settings",
            _AG_PERM_FIELDS,
            lambda: read_antigravity_cli_permissions(settings_path=settings, home=home),
        )
        # The install-wide answer; a mode not set means auto (claims AG3; owner, 2026-12-05).
        perms["permissions.agent.widest_in_force"] = install_widest_in_force(
            perms.get("permissions.agent.rule_sets"), agent_id=agent.id, version=agent.version
        )
        mcp, hooks, plugins = default_antigravity_cli_connection_paths(home)
        project_dirs = machine.get("project_dirs")
        connections = _call(
            readers,
            "agent-settings",
            _AG_CONN_FIELDS,
            lambda: read_antigravity_cli_connections(
                global_mcp_path=mcp,
                global_hooks_path=hooks,
                global_plugins_dir=plugins,
                project_dirs=project_dirs if isinstance(project_dirs, list) else None,
            ),
        )
        # Both readers count credentials in settings files: one answer, entries joined, gaps kept.
        settings_found = [perms.get(_IN_SETTINGS), connections.pop(_IN_SETTINGS, None)]
        perms[_IN_SETTINGS] = _merged([found for found in settings_found if found is not None] or [None])
        brain = default_antigravity_cli_transcripts_dir(home)
        answers = _call(
            readers,
            "transcripts",
            _ACTIVITY,
            lambda: read_antigravity_cli_transcripts(transcripts_dir=brain, observed_at=observed),
        )
        # With no transcript the reader leaves the last-active time out; it ran, so the reason is not no-reader.
        return {
            "run.last_active_at": _unknown("cannot-be-known-from-disk"),
            "run.last_active_on": _unknown("cannot-be-known-from-disk"),
            **perms,
            **connections,
            **answers,
        }
    if agent.id == "cursor":
        user_perm, user_sbox = default_grok_build_permission_paths(home)
        grok = lambda: read_grok_build_permissions(  # noqa: E731 - one call, named for _call
            user_permissions_path=user_perm,
            user_sandbox_path=user_sbox,
            project_dirs=machine.get("project_dirs"),
        )
        app = _call(readers, "agent-settings", _GROK_PERM_FIELDS, grok)
        # Activity from the conversation headers' two times, through the read-only SQLite opener (OBS-D18, OBS-D22).
        state = default_grok_build_desktop_state_path(home)
        headers = lambda: read_grok_build_desktop_activity(state, observed_at=observed)  # noqa: E731
        app |= _call(readers, "transcripts", _TIMED, headers)
        cli_dirs = machine.get("project_dirs")
        cli_dirs = [path for path in cli_dirs if isinstance(path, Path)] if isinstance(cli_dirs, list) else None
        project_gaps = machine.get("project_gaps")
        configs = [home / ".cursor" / "cli-config.json", *(path / ".cursor" / "cli.json" for path in cli_dirs or ())]
        if cli_dirs is not None and not project_gaps and all(_absent(path) for path in configs):
            # No CLI config in the home or any known project, no evidence the CLI is used (as for Grok Build's
            # config, #121): the app's answers stand. With the projects unknown or partly found, or a config that
            # cannot be probed, the CLI reader runs and keeps the gap (Codex's reviews of #126).
            return {
                **app,
                "permissions.agent.widest_in_force": install_widest_in_force(
                    app.get(_RULE_SETS),
                    agent_id=agent.id,
                    version=agent.version,
                    starting_mode=app.get("permissions.agent.starting_mode"),
                ),
            }
        cli = _call(
            readers, "agent-settings", _CURSOR_CLI_FIELDS, lambda: read_cursor_cli(home=home, project_dirs=cli_dirs)
        )
        cursor = _joined_cursor(app, cli)
        _project_gaps_to(cursor, _CURSOR_PROJECT_FIELDS, project_gaps)
        _unread_projects_to(cursor, _CURSOR_PROJECT_FIELDS, project_gaps)
        cursor["permissions.agent.widest_in_force"] = install_widest_in_force(
            cursor.get("permissions.agent.rule_sets"),
            agent_id=agent.id,
            version=agent.version,
            starting_mode=cursor.get("permissions.agent.starting_mode"),
        )
        return cursor
    if agent.id == "sculptor":
        tasks, gaps = _listing(default_sculptor_tasks_dir(home), ".json", home)
        named = lambda: read_sculptor_tasks(tasks, observed_at=observed, listing_gaps=gaps)  # noqa: E731
        gaps_of = getattr(getattr(agent, "install", None), "versions_missing", ())
        documented = lambda: read_sculptor_permissions(agent.version, version_gaps=gaps_of)  # noqa: E731
        sculptor = _call(readers, "agent-settings", _SCULPTOR_FIELDS, documented)
        # Claims MD4: no managed-settings location is documented.
        sculptor[_MANAGED] = _unknown("undocumented-by-vendor")
        return sculptor | _call(readers, "transcripts", _TIMED, named)
    if agent.id == "claude-in-chrome":
        # Every Chromium browser discovery looks in for extensions; the reader reads modified times only (OBS-D21).
        browsers = [home / "Library/Application Support" / store for store in CHROMIUM_STORES]
        ids = next(entry.extension_ids for entry in KNOWN_AGENTS if entry.slug == agent.id)
        storage = lambda: read_claude_in_chrome(browser_dirs=browsers, extension_ids=ids)  # noqa: E731
        # Claims MD2: the admin controls are in the vendor's organisation settings.
        held: dict[str, object] = {_MANAGED: _unknown("held-in-vendor-account")}
        # Claims D5 and HL2: Skip turns approvals off, unless the organisation's account withholds it (MD2); the mode
        # in use is on disk in no place the docs name. No acceptance step is documented, so that field is not written.
        skip = {"value": "yes", "strength": "exact", "basis": ["vendor-documentation"]}
        held[_BYPASS] = {**skip, "coverage": "partial", "missing": ["held-in-vendor-account"]}
        held[_STARTING] = _unknown("undocumented-by-vendor")
        return held | _call(readers, "transcripts", _HELD_ELSEWHERE, storage)
    return {}

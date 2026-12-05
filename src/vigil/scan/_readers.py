"""Which readers the scan runs for each registry product, and the paths it hands each one.

Every reader on main is called here. A reader takes caller-selected paths: home paths come from the discovery roots
(claims K1, K25, X1, X14, X15, AG9, G16), and system paths (Codex's /etc/codex files, claims X1 and X2) come only
through the machine mapping, so a scan given none looks at none. A reader that raises is recorded as failed and the
fields it feeds are unknown, unreadable. File lists (Codex sessions, SSH keys) are made without following links and
are capped.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from vigil.discovery import Roots
from vigil.readers.antigravity_cli_permissions import (
    default_antigravity_cli_settings_path,
    read_antigravity_cli_permissions,
)
from vigil.readers.antigravity_cli_transcripts import (
    default_antigravity_cli_transcripts_dir,
    read_antigravity_cli_transcripts,
)
from vigil.readers.claude_code_connections import default_claude_code_connection_paths, read_claude_code_connections
from vigil.readers.claude_code_modes import default_claude_code_mode_paths, read_claude_code_modes
from vigil.readers.claude_code_transcripts import default_claude_code_transcripts_dir, read_claude_code_transcripts
from vigil.readers.codex import read_codex
from vigil.readers.credentials import read_agent_login_in_reach, read_developer_credentials_in_reach
from vigil.readers.credentials.ssh import read_ssh_credentials_in_reach
from vigil.readers.grok_build_permissions import default_grok_build_permission_paths, read_grok_build_permissions
from vigil.record import install_widest_in_force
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
_GROK_PERM_FIELDS = (
    "permissions.agent.managed_settings",
    "permissions.agent.starting_mode",
    "permissions.agent.bypass_available",
    "permissions.agent.sandbox",
    "permissions.agent.projects",
    "permissions.agent.rule_sets",
    "permissions.agent.widest_configured",
)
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
_CRED = "credentials-in-reach"
_ORDER = ("verified", "exact", "likely", "unknown")


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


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
    locations of #74; and SSH keys in ~/.ssh. One credentials.in_reach answer for every agent."""
    home = roots.home
    answers = []
    for entry in KNOWN_AGENTS:
        login = _call(readers, _CRED, (_IN_REACH,), lambda slug=entry.slug: read_agent_login_in_reach(home, slug))
        found = login.get(_IN_REACH)
        if not (isinstance(found, Mapping) and found.get("reason") == "no-reader"):
            answers.append(found)  # A product with no documented login file has nothing to count.
    developer = _call(readers, _CRED, (_IN_REACH,), lambda: read_developer_credentials_in_reach(home))
    keys = _files(home / ".ssh", "")
    ssh = _call(readers, _CRED, (_IN_REACH,), lambda: read_ssh_credentials_in_reach(keys))
    return {_IN_REACH: _merged([*answers, developer.get(_IN_REACH), ssh.get(_IN_REACH)])}


def product_answers(agent: Agent, machine: Mapping, roots: Roots, readers: dict) -> dict[str, object]:
    """The answers of every reader for one installed product other than Claude Code's rules."""
    home, now = roots.home, machine.get("now")
    observed = datetime.fromtimestamp(now if isinstance(now, int | float) else 0, tz=UTC)
    if agent.id == "claude-code":
        managed = machine.get("claude_code_managed_settings")
        managed_mcp = machine.get("claude_code_managed_mcp")
        _managed, user, remote = default_claude_code_mode_paths(home)
        _mm, _ms, user_state, user_settings, remote_settings, plugins_dir = default_claude_code_connection_paths(home)
        modes = lambda: read_claude_code_modes(  # noqa: E731 - one call, named for _call
            managed_path=managed if isinstance(managed, Path) else None,
            user_path=user,
            project_dirs=machine.get("project_dirs"),
            remote_managed_path=remote,
        )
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
        sessions = _files(home / ".codex" / "sessions", ".jsonl")
        codex = lambda: read_codex(  # noqa: E731 - one call, named for _call
            agent,
            user=home / ".codex" / "config.toml",
            system=paths["system_config"],
            managed=paths["requirements"],
            legacy_managed=paths["legacy_managed"],
            sessions=sessions,
        )
        return _call(readers, "agent-settings", _CODEX_FIELDS, codex)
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
            **answers,
        }
    if agent.id == "cursor":
        user_perm, user_sbox = default_grok_build_permission_paths(home)
        grok = lambda: read_grok_build_permissions(  # noqa: E731 - one call, named for _call
            user_permissions_path=user_perm,
            user_sandbox_path=user_sbox,
            project_dirs=machine.get("project_dirs"),
        )
        return _call(readers, "agent-settings", _GROK_PERM_FIELDS, grok)
    return {}

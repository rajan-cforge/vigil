"""Plant an invented Claude Code and Claude Desktop home for a whole-scan fixture (see the table at the bottom)."""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

OFFICIAL_MARKETPLACE = "claude-plugins-official"
"""The one marketplace name the plugin reader knows; its folder name and source are structural, not free-form."""


def _write_json(path: Path, document: object, planted: list[Path]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    planted.append(path)


def _write_text(path: Path, text: str, planted: list[Path]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    planted.append(path)


def _stamp(now: int, back: timedelta) -> str:
    moment = datetime.fromtimestamp(now, tz=UTC) - back
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _encoded(path: Path) -> str:
    """The project store's folder name for a project path (the rule in vigil.discovery.projects)."""
    return re.sub(r"[^a-zA-Z0-9]", "-", unicodedata.normalize("NFC", str(path)))


def _stdio_server(tag: str, canary: Callable[[str], str], secret: Callable[[str], str]) -> dict[str, object]:
    return {
        "type": "stdio",
        "command": canary(f"{tag}-command"),
        "args": ["--flag", canary(f"{tag}-arg"), f"--credential={secret(f'{tag}-arg-credential')}"],
        "env": {
            canary(f"{tag}-env-name"): canary(f"{tag}-env-value"),
            f"{canary(f'{tag}-env-cred-name')}_API_KEY": secret(f"{tag}-env-api-key"),
        },
    }


def _http_server(
    tag: str, canary: Callable[[str], str], secret: Callable[[str], str], kind: str = "http"
) -> dict[str, object]:
    return {
        "type": kind,
        "url": f"https://{canary(f'{tag}-host')}.example/mcp",
        "headers": {
            "Authorization": f"Bearer {secret(f'{tag}-bearer')}",
            canary(f"{tag}-header-name"): canary(f"{tag}-header-value"),
        },
    }


def _hooks(tag: str, canary: Callable[[str], str], events: tuple[str, ...]) -> dict[str, object]:
    hooks: dict[str, object] = {}
    for event in events:
        slug = f"{tag}-{event.lower()}"
        hooks[event] = [
            {
                "matcher": canary(f"{slug}-matcher"),
                "hooks": [
                    {"type": "command", "command": f"{canary(f'{slug}-command')} --run", "timeout": 5},
                ],
            }
        ]
    return hooks


def _settings(
    tag: str,
    canary: Callable[[str], str],
    secret: Callable[[str], str],
    *,
    mode: str,
    sandbox: bool,
    events: tuple[str, ...],
    enabled_plugins: dict[str, bool],
    extra_allow: tuple[str, ...] = (),
    extra_permissions: dict[str, object] | None = None,
) -> dict[str, object]:
    """One Claude Code settings document holding every key the rules, modes and connections readers select."""
    return {
        "$schema": "https://json.schemastore.org/claude-code-settings.json",
        "model": canary(f"{tag}-model"),
        "apiKeyHelper": f"{canary(f'{tag}-key-helper')} --print",
        "env": {
            canary(f"{tag}-env-name"): canary(f"{tag}-env-value"),
            f"{canary(f'{tag}-env-cred-name')}_AUTH_TOKEN": secret(f"{tag}-env-token"),
        },
        "permissions": {
            "allow": [
                f"Bash({canary(f'{tag}-allow-shell')} status)",
                f"Bash(git {canary(f'{tag}-allow-git')}:*)",
                f"Bash(python3 {canary(f'{tag}-allow-interp')}.py)",
                f"Read(~/.ssh/{canary(f'{tag}-allow-read-cred')})",
                f"Edit(~/{canary(f'{tag}-allow-edit')}/**)",
                f"Write(/{canary(f'{tag}-allow-write')}/*.txt)",
                f"WebFetch(domain:{canary(f'{tag}-allow-domain')}.example)",
                f"mcp__{canary(f'{tag}-allow-mcp-server')}__{canary(f'{tag}-allow-mcp-tool')}",
                f"mcp__{canary(f'{tag}-allow-mcp-whole')}",
                *extra_allow,
            ],
            "ask": [
                f"Bash({canary(f'{tag}-ask-shell')} push:*)",
                f"Write(~/{canary(f'{tag}-ask-write')}/**)",
            ],
            "deny": [
                f"Bash({canary(f'{tag}-deny-shell')} --force:*)",
                f"Read(./{canary(f'{tag}-deny-read')}.env)",
            ],
            "defaultMode": mode,
            "additionalDirectories": [f"/{canary(f'{tag}-extra-dir')}"],
            **(extra_permissions or {}),
        },
        "sandbox": {
            "enabled": sandbox,
            "excludedCommands": [canary(f"{tag}-sandbox-excluded")],
            "network": {"allowedDomains": [f"{canary(f'{tag}-sandbox-domain')}.example"]},
        },
        "hooks": _hooks(tag, canary, events),
        "enabledPlugins": dict(enabled_plugins),
        "statusLine": {"type": "command", "command": canary(f"{tag}-status-line")},
        "enabledMcpjsonServers": [canary(f"{tag}-enabled-mcpjson")],
    }


def _plant_plugin(
    version_dir: Path,
    tag: str,
    plugin: str,
    canary: Callable[[str], str],
    secret: Callable[[str], str],
    planted: list[Path],
) -> None:
    """One cached plugin version: skills, subagents, commands, hooks and both tool-server files."""
    for index in (1, 2):
        skill = version_dir / "skills" / canary(f"{tag}-skill-{index}") / "SKILL.md"
        _write_text(skill, f"---\nname: {canary(f'{tag}-skill-{index}-title')}\n---\n", planted)
    _write_text(version_dir / "agents" / f"{canary(f'{tag}-subagent')}.md", canary(f"{tag}-subagent-text"), planted)
    _write_text(version_dir / "commands" / f"{canary(f'{tag}-slash')}.md", canary(f"{tag}-slash-text"), planted)
    hooks = {
        "description": canary(f"{tag}-hooks-description"),
        "hooks": _hooks(f"{tag}-plugin", canary, ("PreToolUse", "SessionStart", "SubagentStop")),
    }
    _write_json(version_dir / "hooks" / "hooks.json", hooks, planted)
    # The plugin's own .mcp.json in both accepted layouts: a top-level mcpServers map and a flat server entry.
    flat = {
        "mcpServers": {plugin: _stdio_server(f"{tag}-own-server", canary, secret)},
        canary(f"{tag}-flat-server"): _http_server(f"{tag}-flat-server", canary, secret),
    }
    _write_json(version_dir / ".mcp.json", flat, planted)
    manifest = {
        "name": plugin,
        "version": canary(f"{tag}-manifest-version"),
        "description": canary(f"{tag}-manifest-description"),
        "author": {"name": canary(f"{tag}-author"), "email": f"{canary(f'{tag}-author-mail')}@mail.example"},
        "mcpServers": {canary(f"{tag}-manifest-server"): _http_server(f"{tag}-manifest-server", canary, secret, "sse")},
    }
    _write_json(version_dir / ".claude-plugin" / "plugin.json", manifest, planted)


def _tool_use(canary: Callable[[str], str], label: str, name: str, tool_input: dict[str, object]) -> dict[str, object]:
    return {"type": "tool_use", "id": f"toolu-{canary(f'{label}-id')}", "name": name, "input": tool_input}


def _transcript(
    tag: str,
    project: Path,
    now: int,
    canary: Callable[[str], str],
    secret: Callable[[str], str],
    *,
    full: bool,
) -> str:
    """JSONL records: user and assistant turns in the 7-day window (three dates), one older, every tool kind."""
    session = canary(f"{tag}-session-id")

    def record(kind: str, back: timedelta, content: object, **more: object) -> dict[str, object]:
        return {
            "type": kind,
            "timestamp": _stamp(now, back),
            "sessionId": session,
            "uuid": canary(f"{tag}-uuid-{kind}-{int(back.total_seconds())}-{len(more)}"),
            "cwd": str(project),
            "gitBranch": canary(f"{tag}-branch-{kind}-{int(back.total_seconds())}-{len(more)}"),
            "message": {"role": kind, "content": content},
            **more,
        }

    lines: list[dict[str, object]] = [
        {"type": "summary", "summary": canary(f"{tag}-summary"), "leafUuid": canary(f"{tag}-leaf")},
        record("user", timedelta(days=10), canary(f"{tag}-old-prompt")),
        record("user", timedelta(days=2, hours=1), canary(f"{tag}-prompt")),
        record(
            "assistant",
            timedelta(days=2),
            [
                {"type": "text", "text": canary(f"{tag}-reply-text")},
                {"type": "thinking", "thinking": canary(f"{tag}-thinking"), "signature": secret(f"{tag}-signature")},
                _tool_use(canary, f"{tag}-shell", "Bash", {"command": f"gh pr view {canary(f'{tag}-shell-arg')}"}),
            ],
        ),
    ]
    if full:
        key_value = secret(f"{tag}-shell-inline-key")
        uses = [
            _tool_use(
                canary,
                f"{tag}-shell-2",
                "Bash",
                {
                    "command": f"AWS_PROFILE={canary(f'{tag}-profile')} aws s3 ls s3://{canary(f'{tag}-bucket')}"
                    f" && ssh {canary(f'{tag}-ssh-host')}.example true; kubectl get pods -n {canary(f'{tag}-ns')}"
                    f" | {canary(f'{tag}-pipe-program')} --header 'X-Api-Key: {key_value}'",
                    "description": canary(f"{tag}-shell-description"),
                },
            ),
            _tool_use(canary, f"{tag}-read", "Read", {"file_path": f"~/.ssh/{canary(f'{tag}-read-file')}"}),
            _tool_use(
                canary,
                f"{tag}-grep",
                "Grep",
                {"pattern": canary(f"{tag}-grep-pattern"), "path": f"~/.aws/{canary(f'{tag}-grep-dir')}"},
            ),
            _tool_use(canary, f"{tag}-glob", "Glob", {"pattern": f"**/{canary(f'{tag}-glob-pattern')}*"}),
            _tool_use(
                canary,
                f"{tag}-write",
                "Write",
                {
                    "file_path": f"{project}/{canary(f'{tag}-write-file')}.env",
                    "content": f"VALUE={secret(f'{tag}-write-content')}",
                },
            ),
            _tool_use(
                canary,
                f"{tag}-edit",
                "Edit",
                {
                    "file_path": f"{project}/{canary(f'{tag}-edit-file')}.py",
                    "old_string": canary(f"{tag}-edit-old"),
                    "new_string": canary(f"{tag}-edit-new"),
                },
            ),
            _tool_use(
                canary,
                f"{tag}-notebook",
                "NotebookEdit",
                {
                    "notebook_path": f"{project}/{canary(f'{tag}-notebook')}.ipynb",
                    "new_source": canary(f"{tag}-notebook-source"),
                },
            ),
            _tool_use(
                canary,
                f"{tag}-fetch",
                "WebFetch",
                {"url": f"https://{canary(f'{tag}-fetch-host')}.example/page", "prompt": canary(f"{tag}-fetch-prompt")},
            ),
            _tool_use(canary, f"{tag}-search", "WebSearch", {"query": canary(f"{tag}-search-query")}),
            _tool_use(
                canary,
                f"{tag}-task",
                "Task",
                {
                    "description": canary(f"{tag}-task-description"),
                    "prompt": canary(f"{tag}-task-prompt"),
                    "subagent_type": canary(f"{tag}-task-type"),
                },
            ),
            _tool_use(
                canary,
                f"{tag}-mcp",
                f"mcp__{canary(f'{tag}-mcp-server')}__{canary(f'{tag}-mcp-tool')}",
                {canary(f"{tag}-mcp-arg-name"): canary(f"{tag}-mcp-arg-value")},
            ),
            _tool_use(canary, f"{tag}-other", canary(f"{tag}-other-tool"), {"text": canary(f"{tag}-other-input")}),
        ]
        lines.append(record("assistant", timedelta(days=1), uses, requestId=canary(f"{tag}-request-id")))
        result = [
            {
                "type": "tool_result",
                "tool_use_id": f"toolu-{canary(f'{tag}-result-id')}",
                "content": [
                    {"type": "text", "text": f"{canary(f'{tag}-result-text')} {secret(f'{tag}-result-secret')}"}
                ],
            }
        ]
        lines.append(record("user", timedelta(hours=23), result, toolUseResult={"stdout": canary(f"{tag}-stdout")}))
        lines.append(
            {"type": "system", "timestamp": _stamp(now, timedelta(hours=22)), "content": canary(f"{tag}-system-text")}
        )
    lines.append(record("user", timedelta(hours=1), canary(f"{tag}-last-prompt")))
    lines.append(record("assistant", timedelta(minutes=59), [{"type": "text", "text": canary(f"{tag}-last-reply")}]))
    return "".join(json.dumps(line) + "\n" for line in lines)


def _desktop_session(
    tag: str,
    now: int,
    canary: Callable[[str], str],
    *,
    mode: str,
    browser: str | None,
    domains: int,
    created_back: timedelta,
    active_back: timedelta,
) -> dict[str, object]:
    session: dict[str, object] = {
        "sessionId": f"local_{canary(f'{tag}-session-id')}",
        "cliSessionId": canary(f"{tag}-cli-session-id"),
        "title": canary(f"{tag}-title"),
        "cwd": f"/{canary(f'{tag}-cwd')}",
        "model": canary(f"{tag}-model"),
        "permissionMode": mode,
        "egressAllowedDomains": [f"{canary(f'{tag}-domain-{index}')}.example" for index in range(domains)],
        "createdAt": (now - int(created_back.total_seconds())) * 1000,
        "lastActivityAt": (now - int(active_back.total_seconds())) * 1000,
        "isArchived": False,
    }
    if browser is not None:
        session["chromePermissionMode"] = browser
    return session


def plant_claude(
    home: Path,
    managed: Path,
    now: int,
    canary: Callable[[str], str],
    secret: Callable[[str], str],
    *,
    remote_policy: bool = True,
) -> dict:
    """Plant files; return {"machine": {...extra machine-mapping keys (Paths)...}}.

    Also returned, for the caller's checks: "planted" (every file written), "project_dirs" (the one project folder
    discovery should find) and "names" (plugin ids and server names that are expected in the record).
    With remote_policy False the server-managed cache (~/.claude/remote-settings.json) is an empty object, so the
    connections reader falls through to managed-settings.json and its drop-in folder for hooks and enabledPlugins.
    """
    planted: list[Path] = []
    claude = home / ".claude"
    plugins = claude / "plugins"

    # --- plugins: one from the known marketplace, one from an invented one, one installed but not enabled ---------
    other_market = canary("marketplace")
    known_plugin, other_plugin, off_plugin = canary("plugin-known"), canary("plugin-other"), canary("plugin-off")
    known_id = f"{known_plugin}@{OFFICIAL_MARKETPLACE}"
    other_id = f"{other_plugin}@{other_market}"
    off_id = f"{off_plugin}@{other_market}"
    versions = {
        known_id: plugins / "cache" / OFFICIAL_MARKETPLACE / known_plugin / canary("plugin-known-version"),
        other_id: plugins / "cache" / other_market / other_plugin / canary("plugin-other-version"),
        off_id: plugins / "cache" / other_market / off_plugin / canary("plugin-off-version"),
    }
    _plant_plugin(versions[known_id], "plugin-known", known_plugin, canary, secret, planted)
    _plant_plugin(versions[other_id], "plugin-other", other_plugin, canary, secret, planted)
    _plant_plugin(versions[off_id], "plugin-off", off_plugin, canary, secret, planted)
    scopes = {known_id: "user", other_id: "project", off_id: "local"}
    installed = {
        "version": 2,
        "plugins": {
            plugin_id: [
                {
                    "scope": scopes[plugin_id],
                    "installPath": str(path),
                    "version": path.name,
                    "installedAt": _stamp(now, timedelta(days=3)),
                    "lastUpdated": _stamp(now, timedelta(days=1)),
                    "gitCommitSha": canary(f"installed-commit-{index}"),
                }
            ]
            for index, (plugin_id, path) in enumerate(versions.items())
        },
    }
    _write_json(plugins / "installed_plugins.json", installed, planted)
    marketplaces = {
        OFFICIAL_MARKETPLACE: {
            "source": {"source": "github", "repo": "anthropics/claude-plugins-official"},
            "installLocation": str(plugins / "marketplaces" / OFFICIAL_MARKETPLACE),
            "lastUpdated": _stamp(now, timedelta(days=1)),
        },
        other_market: {
            "source": {"source": "github", "repo": f"{canary('marketplace-owner')}/{canary('marketplace-repo')}"},
            "installLocation": str(plugins / "marketplaces" / other_market),
            "lastUpdated": _stamp(now, timedelta(days=2)),
        },
    }
    _write_json(plugins / "known_marketplaces.json", marketplaces, planted)

    # --- the project: a folder under the home, and its entry in the project store ------------------------------
    project = home / "work" / canary("project-folder")
    events = ("SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop", "PreCompact", "Notification")

    # --- user scope ---------------------------------------------------------------------------------------------
    user = _settings(
        "user",
        canary,
        secret,
        mode="acceptEdits",
        sandbox=False,
        events=(*events, "SessionEnd"),
        enabled_plugins={known_id: True, off_id: False},
        extra_allow=("Read(~/**)", "WebSearch"),
    )
    user["skipDangerousModePermissionPrompt"] = True
    _write_json(claude / "settings.json", user, planted)

    # --- project and local scope --------------------------------------------------------------------------------
    shared = _settings(
        "project",
        canary,
        secret,
        mode="plan",
        sandbox=False,
        events=("PreToolUse", "PostToolUse"),
        enabled_plugins={other_id: True},
    )
    _write_json(project / ".claude" / "settings.json", shared, planted)
    local = _settings(
        "local",
        canary,
        secret,
        mode="default",
        sandbox=True,
        events=("Stop", "Notification"),
        enabled_plugins={off_id: False},
        extra_allow=("Bash(npm run:*)",),
    )
    _write_json(project / ".claude" / "settings.local.json", local, planted)
    project_mcp = {
        "mcpServers": {
            canary("project-server-stdio"): _stdio_server("project-server-stdio", canary, secret),
            canary("project-server-http"): _http_server("project-server-http", canary, secret),
        }
    }
    _write_json(project / ".mcp.json", project_mcp, planted)

    # --- ~/.claude.json: user servers, per-project local servers, and account details the reader must skip -----
    disabled = _stdio_server("state-server-disabled", canary, secret) | {"disabled": True}
    state = {
        "numStartups": 12,
        "userID": canary("state-user-id"),
        "oauthAccount": {
            "accountUuid": canary("state-account-uuid"),
            "emailAddress": f"{canary('state-account-mail')}@mail.example",
            "organizationName": canary("state-organization"),
            "displayName": canary("state-display-name"),
        },
        "customApiKeyResponses": {"approved": [secret("state-approved-key-tail")], "rejected": []},
        "mcpServers": {
            canary("state-server-stdio"): _stdio_server("state-server-stdio", canary, secret),
            canary("state-server-http"): _http_server("state-server-http", canary, secret),
            canary("state-server-sse"): _http_server("state-server-sse", canary, secret, "sse"),
            canary("state-server-disabled"): disabled,
        },
        "projects": {
            str(project): {
                "allowedTools": [f"Bash({canary('state-project-allowed')}:*)"],
                "mcpServers": {canary("state-local-server"): _stdio_server("state-local-server", canary, secret)},
                "history": [{"display": canary("state-history-text"), "pastedContents": {}}],
                "lastSessionId": canary("state-last-session"),
                "hasTrustDialogAccepted": True,
            },
            f"{home}/work/{canary('state-unlisted-project')}": {
                "mcpServers": {canary("state-unlisted-server"): _stdio_server("state-unlisted-server", canary, secret)},
            },
        },
    }
    _write_json(home / ".claude.json", state, planted)

    # --- managed scope: files beside the home, and the server-managed cache inside it ---------------------------
    managed_dir = managed / "claude"
    managed_settings = managed_dir / "managed-settings.json"
    managed_mcp = managed_dir / "managed-mcp.json"
    policy = _settings(
        "managed",
        canary,
        secret,
        mode="default",
        sandbox=True,
        events=("PreToolUse", "UserPromptSubmit"),
        enabled_plugins={known_id: True},
        extra_permissions={"disableBypassPermissionsMode": "disable"},
    )
    policy |= {"allowManagedHooksOnly": False, "companyAnnouncements": [canary("managed-announcement")]}
    policy["forceLoginOrgUUID"] = canary("managed-org-uuid")
    _write_json(managed_settings, policy, planted)
    dropin = _settings(
        "dropin",
        canary,
        secret,
        mode="default",
        sandbox=True,
        events=("SessionStart",),
        enabled_plugins={other_id: True},
    )
    _write_json(managed_dir / "managed-settings.d" / f"{canary('dropin-file')}.json", dropin, planted)
    managed_servers = {
        "mcpServers": {
            canary("managed-server-stdio"): _stdio_server("managed-server-stdio", canary, secret),
            canary("managed-server-http"): _http_server("managed-server-http", canary, secret),
        }
    }
    _write_json(managed_mcp, managed_servers, planted)
    if remote_policy:
        remote = _settings(
            "remote",
            canary,
            secret,
            mode="default",
            sandbox=True,
            events=("Stop", "PreCompact"),
            enabled_plugins={known_id: True, other_id: True},
        )
        remote["allowManagedPermissionRulesOnly"] = False
    else:
        remote = {}
    _write_json(claude / "remote-settings.json", remote, planted)

    # --- transcripts ----------------------------------------------------------------------------------------------
    store = claude / "projects" / _encoded(project)
    session_name = canary("transcript-file")
    _write_text(
        store / f"{session_name}.jsonl", _transcript("transcript", project, now, canary, secret, full=True), planted
    )
    _write_text(
        store / session_name / "subagents" / f"agent-{canary('subagent-file')}.jsonl",
        _transcript("subagent", project, now, canary, secret, full=False),
        planted,
    )

    # --- Claude Desktop ---------------------------------------------------------------------------------------------
    app = home / "Library" / "Application Support" / "Claude"
    desktop_off = _stdio_server("desktop-server-disabled", canary, secret) | {"disabled": True}
    desktop_remote = {"url": f"https://{canary('desktop-server-remote-host')}.example/mcp"}
    config = {
        "mcpServers": {
            canary("desktop-server-stdio"): _stdio_server("desktop-server-stdio", canary, secret),
            canary("desktop-server-disabled"): desktop_off,
            canary("desktop-server-remote"): desktop_remote,
        },
        "preferences": {
            "bypassPermissionsGateByAccount": {canary("desktop-gate-account"): True},
            "ccRemoteControlDefaultEnabled": True,
            "remoteControlStayReachable": False,
            "coworkBrowserToolsEnabled": True,
            "coworkScheduledTasksEnabled": True,
            "ccdScheduledTasksEnabled": False,
            "remoteControlPinnedFolders": [
                f"{home}/{canary('desktop-pinned-1')}",
                f"{home}/{canary('desktop-pinned-2')}",
            ],
            "remoteChatFolderGrants": {
                canary("desktop-grant-org"): {
                    "folders": [f"{home}/{canary('desktop-granted-1')}"],
                    "grantedAt": _stamp(now, timedelta(days=4)),
                }
            },
            "menuBarEnabled": True,
            "sidebarMode": canary("desktop-sidebar-mode"),
        },
        "globalShortcut": canary("desktop-shortcut"),
    }
    _write_json(app / "claude_desktop_config.json", config, planted)
    code_tree = app / "claude-code-sessions" / canary("desktop-code-account") / canary("desktop-code-org")
    cowork_tree = app / "local-agent-mode-sessions" / canary("desktop-cowork-account") / canary("desktop-cowork-org")
    _write_json(
        code_tree / f"local_{canary('desktop-code-file-1')}.json",
        _desktop_session(
            "desktop-code-1",
            now,
            canary,
            mode="acceptEdits",
            browser=None,
            domains=2,
            created_back=timedelta(days=3),
            active_back=timedelta(days=2),
        ),
        planted,
    )
    _write_json(
        code_tree / f"local_{canary('desktop-code-file-2')}.json",
        _desktop_session(
            "desktop-code-2",
            now,
            canary,
            mode="plan",
            browser=None,
            domains=0,
            created_back=timedelta(days=12),
            active_back=timedelta(days=9),
        ),
        planted,
    )
    _write_json(
        cowork_tree / f"local_{canary('desktop-cowork-file')}.json",
        _desktop_session(
            "desktop-cowork",
            now,
            canary,
            mode="default",
            browser="follow_a_plan",
            domains=3,
            created_back=timedelta(hours=5),
            active_back=timedelta(hours=2),
        ),
        planted,
    )

    return {
        "machine": {"claude_code_managed_settings": managed_settings, "claude_code_managed_mcp": managed_mcp},
        "planted": planted,
        "project_dirs": [project],
        "names": {"known_plugin": known_id, "other_plugin": other_id, "off_plugin": off_id},
    }

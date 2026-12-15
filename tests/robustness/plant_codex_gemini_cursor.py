"""Plant every file the Codex, Gemini CLI, Cursor CLI and Grok Build readers read, with invented content.

Every free-form name or value comes from ``canary(label)``; every credential value from ``secret(label)``.
Structural keys and enum values are the ones the readers select, so the answers come out known.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

_Make = Callable[[str], str]


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_ms(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _q(text: str) -> str:
    """A TOML basic string (and a rules-file string literal) for plain ASCII text."""
    return json.dumps(text)


def _kv(key: str, value: object) -> str:
    """One TOML assignment line; the key is bare when it can be."""
    bare = key.replace("_", "").replace("-", "").isalnum()
    name = key if bare else _q(key)
    if isinstance(value, bool):
        return f"{name} = {'true' if value else 'false'}"
    if isinstance(value, int):
        return f"{name} = {value}"
    if isinstance(value, list):
        return f"{name} = [{', '.join(_q(str(item)) for item in value)}]"
    return f"{name} = {_q(str(value))}"


def _write(planted: list[Path], path: Path, text: str, mode: int | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if mode is not None:
        path.chmod(mode)
    planted.append(path)
    return path


def _write_json(planted: list[Path], path: Path, document: object, mode: int | None = None) -> Path:
    return _write(planted, path, json.dumps(document, indent=2) + "\n", mode)


def _write_jsonl(planted: list[Path], path: Path, rows: list[dict]) -> Path:
    return _write(planted, path, "".join(json.dumps(row) + "\n" for row in rows))


# --------------------------------------------------------------------------------------------------------- Codex


def _codex_server(lines: list[str], name: str, body: dict[str, object], tables: dict[str, dict[str, object]]) -> None:
    lines.append(f"[mcp_servers.{name}]")
    lines.extend(_kv(key, value) for key, value in body.items())
    lines.append("")
    for table, entries in tables.items():
        lines.append(f"[mcp_servers.{name}.{table}]")
        lines.extend(_kv(key, value) for key, value in entries.items())
        lines.append("")


def _codex_rules(tag: str, canary: _Make) -> str:
    word = canary(f"{tag}-rule-arg")
    lone = canary(f"{tag}-rule-program")
    other = canary(f"{tag}-rule-nomatch")
    return "\n".join(
        [
            f"# {canary(f'{tag}-rule-comment')}",
            "prefix_rule(",
            f'    pattern = ["git", ["status", "log"], {_q(word)}],',
            '    decision = "allow",',
            f"    justification = {_q(canary(f'{tag}-rule-why-allow'))},",
            f'    match = [{_q(f"git status {word}")}, ["git", "log", {_q(word)}]],',
            f"    not_match = [{_q(f'{other} status')}],",
            ")",
            f'prefix_rule(pattern = [{_q(lone)}], decision = "allow")',
            f'prefix_rule(pattern = [{_q(canary(f"{tag}-rule-ask-program"))}, "--force"], decision = "prompt")',
            f'prefix_rule(pattern = ["rm", {_q(canary(f"{tag}-rule-deny-arg"))}], decision = "forbidden", '
            f"justification = {_q(canary(f'{tag}-rule-why-deny'))})",
            "",
        ]
    )


def _codex_session(tag: str, originator: str, project: Path, now: int, canary: _Make, secret: _Make) -> list[dict]:
    """One rollout file's rows: meta, turn context, messages and one call of every tool kind the reader maps."""
    start = now - 2 * 86_400 - 7_200
    clock = iter(range(start, now, 600))

    def row(kind: str, payload: dict) -> dict:
        return {"timestamp": _iso_ms(next(clock)), "type": kind, "payload": payload}

    def call(name: str, arguments: dict) -> dict:
        payload = {
            "type": "function_call",
            "name": name,
            "arguments": json.dumps(arguments),
            "call_id": canary(f"{tag}-call-{name.replace('_', '-')}"),
        }
        return row("response_item", payload)

    meta = {
        "id": canary(f"{tag}-session-id"),
        "timestamp": _iso_ms(start),
        "cwd": str(project),
        "originator": originator,
        "source": "cli",
        "cli_version": canary(f"{tag}-cli-version"),
        "instructions": canary(f"{tag}-instructions"),
        "git": {
            "branch": canary(f"{tag}-git-branch"),
            "repository_url": f"https://{canary(f'{tag}-git-host')}.example/r",
        },
    }
    context = {
        "cwd": str(project),
        "approval_policy": "on-request",
        "sandbox_policy": {
            "type": "workspace-write",
            "network_access": False,
            "writable_roots": [f"/{canary(f'{tag}-writable-root')}"],
        },
        "model": canary(f"{tag}-model"),
        "summary": canary(f"{tag}-summary"),
    }
    mcp_tool = f"mcp__{canary(f'{tag}-mcp-server').replace('-', '_')}__{canary(f'{tag}-mcp-tool').replace('-', '_')}"
    exec_source = f'const r = await tools.exec_command({{cmd: "kubectl {canary(f"{tag}-exec-js-arg")}"}});\ntext(r);'
    rows = [
        row("session_meta", meta),
        row("turn_context", context),
        row(
            "response_item",
            {
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": canary(f"{tag}-user-prompt")}],
            },
        ),
        row("event_msg", {"type": "user_message", "message": canary(f"{tag}-user-event")}),
        call("exec_command", {"cmd": f"gh {canary(f'{tag}-gh-arg')} --flag", "workdir": str(project)}),
        call("shell_command", {"command": f"aws {canary(f'{tag}-aws-arg')}"}),
        call("shell", {"command": f"{canary(f'{tag}-plain-program')} {canary(f'{tag}-plain-arg')}"}),
        call("write_stdin", {"session_id": 1, "chars": canary(f"{tag}-stdin-chars")}),
        call("read_file", {"path": f"/{canary(f'{tag}-read-dir')}/.ssh/{canary(f'{tag}-read-file')}"}),
        call("list_dir", {"path": f"/{canary(f'{tag}-list-dir')}"}),
        call("grep_files", {"path": f"/{canary(f'{tag}-grep-dir')}", "pattern": canary(f"{tag}-grep-pattern")}),
        call("apply_patch", {"input": canary(f"{tag}-patch-text")}),
        call("spawn_agent", {"prompt": canary(f"{tag}-subagent-prompt")}),
        call(mcp_tool, {"query": canary(f"{tag}-mcp-query")}),
        call(canary(f"{tag}-unlisted-tool"), {"value": secret(f"{tag}-tool-argument-value")}),
        row(
            "response_item",
            {
                "type": "custom_tool_call",
                "name": "exec",
                "input": exec_source,
                "call_id": canary(f"{tag}-call-custom-exec"),
            },
        ),
        row(
            "response_item",
            {
                "type": "web_search_call",
                "id": canary(f"{tag}-web-search-id"),
                "action": {"type": "search", "query": canary(f"{tag}-web-query")},
            },
        ),
        row(
            "response_item",
            {
                "type": "local_shell_call",
                "call_id": canary(f"{tag}-call-local-shell"),
                "action": {"type": "exec", "command": [canary(f"{tag}-local-shell-program")]},
            },
        ),
        row(
            "response_item",
            {
                "type": "function_call_output",
                "call_id": canary(f"{tag}-call-output-id"),
                "output": f"{canary(f'{tag}-tool-output')} {secret(f'{tag}-tool-output-value')}",
            },
        ),
        row(
            "response_item",
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": canary(f"{tag}-assistant-text")}],
            },
        ),
        row("event_msg", {"type": "agent_message", "message": canary(f"{tag}-agent-event")}),
        # A last turn close to now, so the last-active time and a second active day are known.
        {"timestamp": _iso_ms(now - 900), "type": "turn_context", "payload": dict(context)},
        {
            "timestamp": _iso_ms(now - 600),
            "type": "event_msg",
            "payload": {"type": "user_message", "message": canary(f"{tag}-late-user-event")},
        },
    ]
    return rows


def _plant_codex(
    planted: list[Path], home: Path, managed: Path, project: Path, now: int, canary: _Make, secret: _Make
) -> dict[str, Path]:
    codex = home / ".codex"
    # --- user config: ~/.codex/config.toml
    lines = [
        f"# {canary('codex-user-comment')}",
        _kv("model", canary("codex-user-model")),
        _kv("sandbox_mode", "workspace-write"),
        _kv("approval_policy", "on-request"),
        "",
        "[sandbox_workspace_write]",
        _kv("network_access", True),
        _kv("writable_roots", [f"/{canary('codex-user-writable-root')}"]),
        "",
        f"[projects.{_q(str(project))}]",
        _kv("trust_level", "trusted"),
        "",
        f"[projects.{_q('/' + canary('codex-untrusted-project'))}]",
        _kv("trust_level", "untrusted"),
        "",
    ]
    _codex_server(
        lines,
        canary("codex-user-stdio-server"),
        {"command": canary("codex-user-server-command"), "args": [canary("codex-user-server-arg")], "enabled": True},
        {
            "env": {
                f"{canary('codex-user-env-name')}_TOKEN": secret("codex-user-env-value"),
                canary("codex-user-plain-env-name"): canary("codex-user-plain-env-value"),
            }
        },
    )
    _codex_server(
        lines,
        canary("codex-user-http-server"),
        {
            "url": f"https://{canary('codex-user-http-host')}.example/mcp",
            "enabled": False,
            "bearer_token_env_var": canary("codex-user-bearer-env-name"),
        },
        {
            "http_headers": {
                "Authorization": secret("codex-user-header-value"),
                canary("codex-user-plain-header-name"): canary("codex-user-plain-header-value"),
            },
            "oauth": {
                "client_id": canary("codex-user-oauth-client"),
                "client_secret": secret("codex-user-oauth-value"),
            },
        },
    )
    _write(planted, codex / "config.toml", "\n".join(lines))
    _write(planted, codex / "rules" / f"{canary('codex-user-rules-file')}.rules", _codex_rules("codex-user", canary))

    # --- system layer (machine keys): managed/codex/{config.toml,requirements.toml,managed_config.toml,rules/}
    system = managed / "codex"
    lines = [f"# {canary('codex-system-comment')}", _kv("default_permissions", ":workspace"), ""]
    _codex_server(
        lines,
        canary("codex-system-server"),
        {"command": canary("codex-system-server-command")},
        {"env": {f"{canary('codex-system-env-name')}_API_KEY": secret("codex-system-env-value")}},
    )
    _write(planted, system / "config.toml", "\n".join(lines))
    _write(
        planted,
        system / "requirements.toml",
        "\n".join(
            [
                f"# {canary('codex-requirements-comment')}",
                _kv("allowed_approval_policies", ["on-request", "untrusted"]),
                _kv("allowed_sandbox_modes", ["read-only", "workspace-write"]),
                _kv(canary("codex-requirements-name"), canary("codex-requirements-value")),
                "",
            ]
        ),
    )
    lines = [
        f"# {canary('codex-legacy-comment')}",
        _kv("approval_policy", "on-request"),
        _kv("sandbox_mode", "workspace-write"),
        "",
    ]
    _codex_server(
        lines,
        canary("codex-legacy-server"),
        {"url": f"https://{canary('codex-legacy-host')}.example/mcp"},
        {"http_headers": {"X-Api-Key": secret("codex-legacy-header-value")}},
    )
    _write(planted, system / "managed_config.toml", "\n".join(lines))
    _write(
        planted, system / "rules" / f"{canary('codex-system-rules-file')}.rules", _codex_rules("codex-system", canary)
    )

    # --- trusted project layer: project/.codex/config.toml and project/.codex/rules/
    lines = [f"# {canary('codex-project-comment')}", _kv("sandbox_mode", "workspace-write"), ""]
    _codex_server(
        lines,
        canary("codex-project-server"),
        {"command": canary("codex-project-server-command"), "args": [canary("codex-project-server-arg")]},
        {"env": {f"{canary('codex-project-env-name')}_SECRET": secret("codex-project-env-value")}},
    )
    _write(planted, project / ".codex" / "config.toml", "\n".join(lines))
    _write(
        planted,
        project / ".codex" / "rules" / f"{canary('codex-project-rules-file')}.rules",
        _codex_rules("codex-project", canary),
    )

    # --- sessions: the CLI's under sessions/YYYY/MM/DD, the desktop app's under archived_sessions
    day = datetime.fromtimestamp(now - 2 * 86_400 - 7_200, tz=UTC)
    dated = codex / "sessions" / f"{day:%Y}" / f"{day:%m}" / f"{day:%d}"
    _write_jsonl(
        planted,
        dated / f"rollout-{canary('codex-cli-session-file')}.jsonl",
        _codex_session("codex-cli", "codex-tui", project, now, canary, secret),
    )
    _write_jsonl(
        planted,
        dated / f"rollout-{canary('codex-exec-session-file')}.jsonl",
        _codex_session("codex-exec", "codex_exec", project, now, canary, secret),
    )
    _write_jsonl(
        planted,
        dated / f"rollout-{canary('codex-desktop-session-file')}.jsonl",
        _codex_session("codex-desktop", "Codex Desktop", project, now, canary, secret),
    )
    _write_jsonl(
        planted,
        codex / "archived_sessions" / f"rollout-{canary('codex-archived-cli-session-file')}.jsonl",
        _codex_session("codex-archived-cli", "codex-tui", project, now, canary, secret),
    )
    _write_jsonl(
        planted,
        codex / "archived_sessions" / f"rollout-{canary('codex-archived-desktop-session-file')}.jsonl",
        _codex_session("codex-archived-desktop", "codex_work_desktop", project, now, canary, secret),
    )
    return {
        "codex_system_config": system / "config.toml",
        "codex_requirements": system / "requirements.toml",
        "codex_legacy_managed": system / "managed_config.toml",
    }


# -------------------------------------------------------------------------------------------------------- Gemini


def _gemini_hooks(tag: str, events: tuple[str, ...], canary: _Make) -> dict[str, list]:
    hooks: dict[str, list] = {}
    for event in events:
        slug = event.lower() if event.isalpha() else "free-event"
        hooks[event] = [
            {
                "matcher": canary(f"{tag}-hook-{slug}-matcher"),
                "hooks": [
                    {
                        "type": "command",
                        "name": canary(f"{tag}-hook-{slug}-name"),
                        "command": f"{canary(f'{tag}-hook-{slug}-program')} --{canary(f'{tag}-hook-{slug}-arg')}",
                    }
                ],
            }
        ]
    return hooks


def _gemini_policy(tag: str, canary: _Make) -> str:
    return "\n".join(
        [
            f"# {canary(f'{tag}-policy-comment')}",
            "[[rule]]",
            _kv("toolName", "run_shell_command"),
            _kv("commandPrefix", [f"git {canary(f'{tag}-policy-git-arg')}", canary(f"{tag}-policy-program")]),
            _kv("decision", "allow"),
            _kv("priority", 100),
            "",
            "[[rule]]",
            _kv("toolName", ["write_file", canary(f"{tag}-policy-tool")]),
            _kv("decision", "ask_user"),
            "",
            "[[rule]]",
            _kv("toolName", "read_file"),
            _kv("decision", "allow"),
            "",
            "[[rule]]",
            _kv("mcpName", canary(f"{tag}-policy-server")),
            _kv("toolName", "*"),
            _kv("decision", "allow"),
            "",
            "[[rule]]",
            _kv("mcpName", canary(f"{tag}-policy-narrow-server")),
            _kv("toolName", canary(f"{tag}-policy-narrow-tool")),
            _kv("decision", "allow"),
            "",
            "[[rule]]",
            _kv("toolName", canary(f"{tag}-policy-denied-tool")),
            _kv("argsPattern", canary(f"{tag}-policy-args-pattern")),
            _kv("decision", "deny"),
            _kv("deny_message", canary(f"{tag}-policy-deny-message")),
            "",
        ]
    )


def _gemini_messages(tag: str, now: int, canary: _Make, secret: _Make) -> list[dict]:
    start = now - 3 * 86_400
    clock = iter(range(start, now, 900))

    def call(name: str, slug: str, args: dict) -> dict:
        return {
            "id": canary(f"{tag}-call-{slug}-id"),
            "name": name,
            "args": args,
            "status": "success",
            "result": [{"text": canary(f"{tag}-call-{slug}-result")}],
        }

    calls = [
        call("run_shell_command", "shell", {"command": f"gh {canary(f'{tag}-shell-arg')}"}),
        call("read_file", "read", {"absolute_path": f"/{canary(f'{tag}-read-dir')}/.aws/{canary(f'{tag}-read-file')}"}),
        call(
            "write_file", "write", {"file_path": f"/{canary(f'{tag}-write-path')}", "content": secret(f"{tag}-written")}
        ),
        call("replace", "edit", {"file_path": f"/{canary(f'{tag}-edit-path')}"}),
        call("web_fetch", "fetch", {"prompt": f"https://{canary(f'{tag}-fetch-host')}.example/"}),
        call("google_web_search", "search", {"query": canary(f"{tag}-search-query")}),
        call("invoke_agent", "agent", {"prompt": canary(f"{tag}-agent-prompt")}),
        call(f"mcp_{canary(f'{tag}-mcp-tool')}", "mcp", {"q": canary(f"{tag}-mcp-query")}),
        call(canary(f"{tag}-unlisted-tool"), "other", {"q": canary(f"{tag}-unlisted-arg")}),
    ]
    return [
        {
            "id": canary(f"{tag}-message-user-id"),
            "timestamp": _iso_ms(next(clock)),
            "type": "user",
            "content": canary(f"{tag}-user-prompt"),
        },
        {
            "id": canary(f"{tag}-message-model-id"),
            "timestamp": _iso_ms(next(clock)),
            "type": "gemini",
            "content": canary(f"{tag}-model-reply"),
            "model": canary(f"{tag}-model"),
            "thoughts": [{"subject": canary(f"{tag}-thought-subject"), "description": canary(f"{tag}-thought")}],
            "toolCalls": calls,
        },
        {"id": canary(f"{tag}-message-info-id"), "timestamp": _iso_ms(next(clock)), "type": "info", "content": "ok"},
        {
            "id": canary(f"{tag}-message-late-id"),
            "timestamp": _iso_ms(now - 1_200),
            "type": "user",
            "content": canary(f"{tag}-late-prompt"),
        },
    ]


def _plant_gemini(
    planted: list[Path], home: Path, managed: Path, now: int, canary: _Make, secret: _Make
) -> dict[str, Path]:
    gemini = home / ".gemini"
    stdio, http, sse = (canary(f"gemini-user-{kind}-server") for kind in ("stdio", "http", "sse"))
    system_server = canary("gemini-system-server")
    defaults_server = canary("gemini-defaults-server")
    extension_server = canary("gemini-extension-server")
    user = {
        "general": {"defaultApprovalMode": "auto_edit", "preferredEditor": canary("gemini-user-editor")},
        "tools": {
            "sandbox": True,
            "allowed": ["run_shell_command", "read_file", canary("gemini-user-allowed-tool")],
            "exclude": [canary("gemini-user-excluded-tool")],
        },
        "security": {
            "toolSandboxing": False,
            "disableYoloMode": False,
            "auth": {"selectedType": canary("gemini-user-login-type")},
        },
        "mcp": {"allowed": [stdio, http, sse, system_server, defaults_server, extension_server], "excluded": [sse]},
        "mcpServers": {
            stdio: {
                "command": canary("gemini-user-server-command"),
                "args": [canary("gemini-user-server-arg")],
                "cwd": f"/{canary('gemini-user-server-cwd')}",
                "trust": True,
                "env": {
                    f"{canary('gemini-user-env-name')}_TOKEN": secret("gemini-user-env-value"),
                    f"{canary('gemini-user-ref-env-name')}_API_KEY": "$" + canary("gemini-user-env-reference"),
                    canary("gemini-user-plain-env-name"): canary("gemini-user-plain-env-value"),
                },
            },
            http: {
                "httpUrl": f"https://{canary('gemini-user-http-host')}.example/mcp",
                "headers": {
                    "Authorization": f"Bearer {secret('gemini-user-bearer-value')}",
                    canary("gemini-user-plain-header-name"): canary("gemini-user-plain-header-value"),
                },
                "trust": False,
            },
            sse: {
                "url": f"https://{canary('gemini-user-sse-host')}.example/sse",
                "headers": {"X-Api-Key": secret("gemini-user-sse-header-value")},
            },
        },
        "hooks": _gemini_hooks(
            "gemini-user",
            ("SessionStart", "SessionEnd", "BeforeAgent", "AfterAgent", "BeforeTool", "AfterTool", "PreCompress")
            + ("Notification", canary("gemini-user-free-hook-event")),
            canary,
        ),
        "model": {"name": canary("gemini-user-model")},
    }
    _write_json(planted, gemini / "settings.json", user)

    system = managed / "gemini"
    _write_json(
        planted,
        system / "settings.json",
        {
            "general": {"defaultApprovalMode": "default"},
            "security": {"disableYoloMode": True},
            "tools": {"exclude": [canary("gemini-system-excluded-tool")]},
            "mcpServers": {
                system_server: {
                    "command": canary("gemini-system-server-command"),
                    "env": {f"{canary('gemini-system-env-name')}_PASSWORD": secret("gemini-system-env-value")},
                }
            },
            "hooks": _gemini_hooks("gemini-system", ("BeforeTool",), canary),
        },
    )
    _write_json(
        planted,
        system / "system-defaults.json",
        {
            "general": {"defaultApprovalMode": "plan"},
            "security": {"toolSandboxing": True},
            "tools": {"sandbox": "docker", "allowed": ["write_file"]},
            "mcpServers": {defaults_server: {"url": f"https://{canary('gemini-defaults-host')}.example/sse"}},
        },
    )
    _write(
        planted,
        system / "policies" / f"{canary('gemini-admin-policy-file')}.toml",
        _gemini_policy("gemini-admin", canary),
    )
    _write(
        planted,
        gemini / "policies" / f"{canary('gemini-user-policy-file')}.toml",
        _gemini_policy("gemini-user", canary),
    )

    # --- one extension: its manifest and its hooks file
    extension = gemini / "extensions" / canary("gemini-extension-folder")
    _write_json(
        planted,
        extension / "gemini-extension.json",
        {
            "name": canary("gemini-extension-name"),
            "version": "1.0.0",
            "description": canary("gemini-extension-description"),
            "contextFileName": f"{canary('gemini-extension-context-file')}.md",
            "mcpServers": {
                extension_server: {
                    "command": canary("gemini-extension-server-command"),
                    "args": [canary("gemini-extension-server-arg")],
                    "env": {f"{canary('gemini-extension-env-name')}_SECRET": secret("gemini-extension-env-value")},
                }
            },
        },
    )
    _write_json(
        planted,
        extension / "hooks" / "hooks.json",
        {"hooks": _gemini_hooks("gemini-extension", ("AfterTool", "SessionStart"), canary)},
    )

    # --- chats under tmp/<project hash>/chats: one JSON document and one JSONL file
    chats = gemini / "tmp" / canary("gemini-project-hash") / "chats"
    _write_json(
        planted,
        chats / f"session-{canary('gemini-json-session-file')}.json",
        {
            "sessionId": canary("gemini-json-session-id"),
            "projectHash": canary("gemini-json-project-hash"),
            "startTime": _iso_ms(now - 3 * 86_400),
            "lastUpdated": _iso_ms(now - 1_200),
            "messages": _gemini_messages("gemini-json", now, canary, secret),
        },
    )
    header = {
        "sessionId": canary("gemini-jsonl-session-id"),
        "projectHash": canary("gemini-jsonl-project-hash"),
        "startTime": _iso_ms(now - 3 * 86_400),
        "kind": "main",
    }
    _write_jsonl(
        planted,
        chats / f"session-{canary('gemini-jsonl-session-file')}.jsonl",
        [header, *_gemini_messages("gemini-jsonl", now - 86_400, canary, secret)],
    )

    # --- login files: only their metadata is read (lstat); the values are never opened
    _write_json(
        planted,
        gemini / "oauth_creds.json",
        {
            "access_token": secret("gemini-oauth-access-value"),
            "refresh_token": secret("gemini-oauth-refresh-value"),
            "token_type": "Bearer",
            "expiry_date": (now + 3_600) * 1000,
        },
        0o600,
    )
    _write_json(
        planted,
        gemini / "mcp-oauth-tokens.json",
        [
            {
                "serverName": canary("gemini-mcp-oauth-server"),
                "token": {"accessToken": secret("gemini-mcp-oauth-access-value"), "tokenType": "Bearer"},
                "updatedAt": (now - 3_600) * 1000,
            }
        ],
        0o600,
    )
    return {
        "gemini_system_settings": system / "settings.json",
        "gemini_system_defaults": system / "system-defaults.json",
        "gemini_admin_policies": system / "policies",
    }


# ---------------------------------------------------------------------------------- Cursor CLI and Grok Build


def _cursor_cli(tag: str, approval: str, network: str, canary: _Make) -> dict:
    return {
        "version": 1,
        "approvalMode": approval,
        "sandbox": {"mode": "enabled", "networkAccess": network},
        "permissions": {
            "allow": [
                f"Shell(git {canary(f'{tag}-allow-git-arg')})",
                f"Shell({canary(f'{tag}-allow-program')} {canary(f'{tag}-allow-arg')}*)",
                f"Read({canary(f'{tag}-allow-read-dir')}/**)",
                f"Write({canary(f'{tag}-allow-write-dir')}/*.md)",
                f"WebFetch({canary(f'{tag}-allow-fetch-host')}.example)",
                f"Mcp({canary(f'{tag}-allow-mcp-server')}:{canary(f'{tag}-allow-mcp-tool')})",
                f"Mcp({canary(f'{tag}-allow-whole-mcp-server')}:*)",
                canary(f"{tag}-allow-unwrapped-rule"),
            ],
            "deny": [
                f"Shell(rm {canary(f'{tag}-deny-arg')})",
                f"Read({canary(f'{tag}-deny-read-dir')}/.env*)",
                f"Write({canary(f'{tag}-deny-write-path')})",
            ],
        },
        "editor": {"vimMode": False},
        "model": {"modelId": canary(f"{tag}-model"), "displayName": canary(f"{tag}-model-display")},
        "authInfo": {
            "email": f"{canary(f'{tag}-account')}@{canary(f'{tag}-account-host')}.example",
            "teamName": canary(f"{tag}-team"),
        },
    }


def _grok_permissions(tag: str, canary: _Make) -> dict:
    return {
        "terminalAllowlist": [
            f"git {canary(f'{tag}-terminal-git-arg')}",
            f"npm run {canary(f'{tag}-terminal-script')}",
            f"{canary(f'{tag}-terminal-program')} {canary(f'{tag}-terminal-arg')}",
        ],
        "mcpAllowlist": [
            f"{canary(f'{tag}-mcp-server')}:{canary(f'{tag}-mcp-tool')}",
            f"{canary(f'{tag}-whole-mcp-server')}:*",
        ],
        "autoRun": {
            "allow_instructions": canary(f"{tag}-auto-allow-instruction"),
            "block_instructions": [canary(f"{tag}-auto-block-first"), canary(f"{tag}-auto-block-second")],
            canary(f"{tag}-auto-free-name"): canary(f"{tag}-auto-free-value"),
        },
        canary(f"{tag}-free-name"): {"note": canary(f"{tag}-free-value")},
    }


def _grok_sandbox(tag: str, canary: _Make) -> dict:
    return {
        "enabled": True,
        "type": "workspace_readwrite",
        "network": {"allowlist": [f"{canary(f'{tag}-network-host')}.example"]},
        "network_policy": canary(f"{tag}-network-policy"),
        "additionalReadPaths": [f"/{canary(f'{tag}-read-path')}"],
        "additionalReadwritePaths": [f"/{canary(f'{tag}-readwrite-path')}"],
        "additional_readonly_paths": [f"/{canary(f'{tag}-readonly-path-snake')}"],
        "additional_readwrite_paths": [f"/{canary(f'{tag}-readwrite-path-snake')}"],
        "read": {"allow": [f"/{canary(f'{tag}-read-allow')}"]},
        "write": {"deny": [f"/{canary(f'{tag}-write-deny')}"]},
        "filesystem": {canary(f"{tag}-filesystem-name"): canary(f"{tag}-filesystem-value")},
        "disableTmpWrite": False,
        "privateTmp": True,
        canary(f"{tag}-sandbox-free-name"): canary(f"{tag}-sandbox-free-value"),
    }


def _plant_cursor(planted: list[Path], home: Path, project: Path, now: int, canary: _Make, secret: _Make) -> None:
    cursor = home / ".cursor"
    # Cursor CLI: the app answers no starting mode, and the scan keeps the join unknown unless the CLI says bypass,
    # so the project file says unrestricted (the widest wins) and the user file the middle value.
    _write_json(planted, cursor / "cli-config.json", _cursor_cli("cursor-cli-user", "auto-review", "enabled", canary))
    _write_json(
        planted, project / ".cursor" / "cli.json", _cursor_cli("cursor-cli-project", "unrestricted", "disabled", canary)
    )
    # Grok Build (the Cursor app): permissions and sandbox, user and project.
    _write_json(planted, cursor / "permissions.json", _grok_permissions("grok-user", canary))
    _write_json(planted, cursor / "sandbox.json", _grok_sandbox("grok-user", canary))
    _write_json(planted, project / ".cursor" / "permissions.json", _grok_permissions("grok-project", canary))
    _write_json(planted, project / ".cursor" / "sandbox.json", _grok_sandbox("grok-project", canary))

    # The app's state store: conversation headers (two times read), and two key-value tables never read.
    state = home / "Library" / "Application Support" / "Cursor" / "User" / "globalStorage" / "state.vscdb"
    state.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(state)
    try:
        connection.execute(
            "CREATE TABLE composerHeaders (composerId TEXT, workspaceId TEXT, createdAt, lastUpdatedAt, "
            "isArchived, value TEXT)"
        )
        headers = [
            (now - 4 * 86_400, now - 4 * 86_400 + 600),
            (now - 86_400, now - 3_600),
            (now - 30 * 86_400, None),
        ]
        for number, (created, updated) in enumerate(headers, start=1):
            connection.execute(
                "INSERT INTO composerHeaders VALUES (?, ?, ?, ?, ?, ?)",
                (
                    canary(f"grok-state-composer-{number}"),
                    canary(f"grok-state-workspace-{number}"),
                    created * 1000,
                    None if updated is None else updated * 1000,
                    0,
                    json.dumps(
                        {
                            "name": canary(f"grok-state-conversation-name-{number}"),
                            "text": canary(f"grok-state-conversation-text-{number}"),
                            "pasted": secret(f"grok-state-conversation-value-{number}"),
                        }
                    ),
                ),
            )
        for table in ("ItemTable", "cursorDiskKV"):
            connection.execute(f"CREATE TABLE {table} (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)")
        connection.execute(
            "INSERT INTO ItemTable VALUES (?, ?)",
            ("cursorAuth/" + canary("grok-state-item-name"), secret("grok-state-item-value")),
        )
        connection.execute(
            "INSERT INTO ItemTable VALUES (?, ?)",
            ("cursorAuth/cachedEmail", f"{canary('grok-state-account')}@{canary('grok-state-account-host')}.example"),
        )
        connection.execute(
            "INSERT INTO cursorDiskKV VALUES (?, ?)",
            ("composerData:" + canary("grok-state-kv-name"), canary("grok-state-kv-text")),
        )
        connection.commit()
    finally:
        connection.close()
    planted.append(state)


def plant_codex_gemini_cursor(home: Path, managed: Path, project: Path, now: int, canary: _Make, secret: _Make) -> dict:
    """Plant files; return {"machine": {...extra machine-mapping keys (Paths)...}, "planted": [every file written]}."""
    planted: list[Path] = []
    machine: dict[str, Path] = {}
    machine.update(_plant_codex(planted, home, managed, project, now, canary, secret))
    machine.update(_plant_gemini(planted, home, managed, now, canary, secret))
    _plant_cursor(planted, home, project, now, canary, secret)
    return {"machine": machine, "planted": planted}

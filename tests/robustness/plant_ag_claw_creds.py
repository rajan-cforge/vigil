"""Plant every file the Antigravity CLI, OpenClaw, credential, Sculptor and Claude in Chrome readers read.

All names come from canary() and all credential values from secret(); nothing here is read from a real machine.
The table at the bottom lists each planted file, who reads it and under which limits.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

_Name = Callable[[str], str]
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CHROME_EXTENSION_ID = "fcoeoabgfenejglbffodgkkbkcdhcgfn"  # vigil.registry: claude-in-chrome extension_ids
_DASHES = "-" * 5


def _write(path: Path, text: str, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


def _dump(path: Path, document: object, mode: int = 0o600) -> Path:
    return _write(path, json.dumps(document, indent=2) + "\n", mode)


def _jsonl(path: Path, records: list[dict]) -> Path:
    return _write(path, "".join(json.dumps(record) + "\n" for record in records))


def _iso(when: int) -> str:
    return datetime.fromtimestamp(when, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _field(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _openssh_key(seed: str, *, encrypted: bool) -> tuple[bytes, str]:
    """An OpenSSH-format key file built from invented bytes (a hash of the seed), and its public-blob fingerprint.
    The structure is complete so the reader can take the fingerprint; there is no key material in it."""
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    public = _field(b"ssh-ed25519") + _field(digest)
    private = hashlib.sha512(seed.encode("utf-8")).digest()
    if encrypted:
        options = _field(digest[:16]) + (16).to_bytes(4, "big")
        head = _field(b"aes256-ctr") + _field(b"bcrypt") + _field(options)
    else:
        head = _field(b"none") + _field(b"none") + _field(b"")
    body = b"openssh-key-v1\0" + head + (1).to_bytes(4, "big") + _field(public) + _field(private)
    armour = base64.b64encode(body).decode("ascii")
    label = "OPENSSH PRIVATE " + "KEY"
    lines = [f"{_DASHES}BEGIN {label}{_DASHES}"]
    lines += [armour[i : i + 70] for i in range(0, len(armour), 70)]
    lines.append(f"{_DASHES}END {label}{_DASHES}")
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(public).digest()).decode("ascii").rstrip("=")
    return ("\n".join(lines) + "\n").encode("ascii"), fingerprint


def _aws_key_id(name: str) -> str:
    """The key-ID format the reader requires (four fixed letters, then 16 upper-case letters or digits), with the
    tail derived from a canary so it stays unique and traceable."""
    tail = re.sub(r"[^A-Z0-9]", "", name.upper())
    tail += hashlib.sha256(name.encode("utf-8")).hexdigest().upper()
    return "AK" + "IA" + tail[:16]


def _ulid_name(ms: int, tail_seed: str) -> str:
    head = "".join(_CROCKFORD[(ms >> (5 * shift)) & 31] for shift in range(9, -1, -1))
    digest = hashlib.sha256(tail_seed.encode("utf-8")).digest()
    tail = "".join(_CROCKFORD[byte & 31] for byte in digest[:16])
    return f"tsk_{head}{tail}.json"


# --------------------------------------------------------------------------------------------------------------
# Antigravity CLI


def _ag_mcp(canary: _Name, secret: _Name, tag: str) -> dict:
    """An mcp_config.json exercising every key _scan_mcp_server looks at."""
    return {
        "mcpServers": {
            canary(f"{tag}-server-stdio"): {
                "type": "stdio",
                "command": canary(f"{tag}-server-command"),
                "args": [canary(f"{tag}-server-arg")],
                "env": {
                    "API_KEY": secret(f"{tag}-env-api-key"),
                    "ACCESS_TOKEN": secret(f"{tag}-env-access-token"),
                    # A free-form variable name: the reader counts it as an opaque credential (coverage partial).
                    canary(f"{tag}-env-name").upper().replace("-", "_"): canary(f"{tag}-env-value"),
                },
            },
            canary(f"{tag}-server-http"): {
                "type": "http",
                "serverUrl": f"https://{canary(f'{tag}-http-host')}.example/mcp",
                "headers": {
                    "Authorization": "Bearer " + secret(f"{tag}-header-authorization"),
                    "X-API-Key": secret(f"{tag}-header-x-api-key"),
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
            },
            canary(f"{tag}-server-sse"): {
                "type": "sse",
                "url": f"https://{canary(f'{tag}-sse-host')}.example/sse",
                "disabled": True,
                "oauth": {
                    "clientId": canary(f"{tag}-oauth-client-id"),
                    "clientSecret": secret(f"{tag}-oauth-client-secret"),
                    "refreshToken": secret(f"{tag}-oauth-refresh-token"),
                },
            },
            # No "type": the transport is resolved from the command.
            canary(f"{tag}-server-untyped"): {"command": canary(f"{tag}-untyped-command")},
        }
    }


def _ag_hooks(canary: _Name, tag: str) -> dict:
    """A hooks.json with every documented event, nested and flat hook shapes, command and url actions."""

    def command(label: str) -> dict:
        return {"type": "command", "command": f"{canary(f'{tag}-hook-{label}')} --flag"}

    return {
        "hooks": {
            "SessionStart": [command("session-start")],
            "UserPromptSubmit": [command("prompt-submit")],
            "PreToolUse": [
                {"matcher": canary(f"{tag}-hook-matcher"), "hooks": [command("pre-a"), command("pre-b")]},
            ],
            "PostToolUse": [{"matcher": "*", "hooks": [command("post")]}],
            "Stop": [{"type": "http", "url": f"https://{canary(f'{tag}-hook-host')}.example/stop"}],
            "PreCompact": [command("pre-compact")],
            "Notification": [command("notification")],
        }
    }


def _ag_plugin(folder: Path, canary: _Name, secret: _Name, tag: str) -> None:
    """One plugin folder: a skill, a subagent, a command (names only are listed), its mcp_config.json and hooks.json."""
    _write(folder / "skills" / canary(f"{tag}-skill") / "SKILL.md", f"# {canary(f'{tag}-skill-text')}\n", 0o644)
    _write(folder / "agents" / f"{canary(f'{tag}-subagent')}.md", f"# {canary(f'{tag}-subagent-text')}\n", 0o644)
    _write(folder / "commands" / f"{canary(f'{tag}-command')}.md", f"# {canary(f'{tag}-command-text')}\n", 0o644)
    _dump(
        folder / "mcp_config.json",
        {
            "mcpServers": {
                canary(f"{tag}-server"): {
                    "command": canary(f"{tag}-server-command"),
                    "env": {"TOKEN": secret(f"{tag}-env-token")},
                }
            }
        },
    )
    _dump(
        folder / "hooks.json",
        {"hooks": {"PreToolUse": [{"type": "command", "command": canary(f"{tag}-hook-command")}]}},
    )


def _ag_transcript(now: int, canary: _Name, tag: str) -> list[dict]:
    """USER_INPUT and PLANNER_RESPONSE records in the window, with every tool kind the reader maps and the two
    credential signals (declared program at the start of a command, credential folder in a file path)."""

    count = 0

    def call(name: str, args: dict) -> dict:
        nonlocal count
        count += 1
        return {"id": canary(f"{tag}-call-{count}-id"), "name": name, "args": args}

    return [
        {"type": "USER_INPUT", "created_at": _iso(now - 2 * 86_400 - 50), "content": canary(f"{tag}-prompt-1")},
        {
            "type": "PLANNER_RESPONSE",
            "created_at": _iso(now - 2 * 86_400),
            "content": canary(f"{tag}-reply-1"),
            "tool_calls": [
                call("run_command", {"CommandLine": f"aws s3 ls s3://{canary(f'{tag}-bucket')}", "Cwd": "/"}),
                call("view_file", {"AbsolutePath": f"/{canary(f'{tag}-home')}/.ssh/{canary(f'{tag}-key-file')}"}),
                call("write_to_file", {"TargetFile": f"/{canary(f'{tag}-write-dir')}/notes.txt"}),
                call("replace_file_content", {"TargetFile": f"/{canary(f'{tag}-edit-dir')}/.npmrc"}),
            ],
        },
        {"type": "USER_INPUT", "timestamp": _iso(now - 3_700), "content": canary(f"{tag}-prompt-2")},
        {
            "type": "PLANNER_RESPONSE",
            "timestamp": _iso(now - 3_600),
            "tool_calls": [
                call("run_command", {"command": f"gh pr list --repo {canary(f'{tag}-repo')}"}),
                call("grep_search", {"SearchPath": f"/{canary(f'{tag}-search-dir')}", "Query": canary(f"{tag}-q")}),
                call("read_url_content", {"Url": f"https://{canary(f'{tag}-fetch-host')}.example/"}),
                call("search_web", {"query": canary(f"{tag}-web-query")}),
                call("invoke_subagent", {"Prompt": canary(f"{tag}-subagent-prompt")}),
                call(f"mcp_{canary(f'{tag}-mcp-tool')}", {"input": canary(f"{tag}-mcp-input")}),
                call(canary(f"{tag}-unknown-tool"), {"path": f"/{canary(f'{tag}-other-dir')}"}),
            ],
        },
    ]


def _plant_antigravity(home: Path, project: Path, now: int, canary: _Name, secret: _Name) -> None:
    gemini = home / ".gemini"
    _dump(
        gemini / "antigravity-cli" / "settings.json",
        {
            "agentMode": "auto",
            "toolPermission": "request-review",
            "enableTerminalSandbox": True,
            "allowNonWorkspaceAccess": True,
            "trustedWorkspaces": [str(project), f"/{canary('ag-trusted-workspace')}"],
            "sandboxProxy": {
                "host": f"{canary('ag-proxy-host')}.example",
                "username": canary("ag-proxy-username"),
                "password": secret("ag-proxy-password"),
            },
            "permissions": {
                "allow": [
                    f"command(git push {canary('ag-allow-command')})",
                    f"unsandboxed(npm run {canary('ag-allow-unsandboxed')})",
                    f"read_file(/{canary('ag-allow-read')}/**)",
                    f"write_file(/{canary('ag-allow-write')}/out/*)",
                    f"mcp({canary('ag-allow-mcp-server')}:{canary('ag-allow-mcp-tool')})",
                ],
                "ask": [f"command(docker run {canary('ag-ask-command')})"],
                "deny": [f"read_file(/{canary('ag-deny-read')}/.env)", f"command(rm -rf {canary('ag-deny-command')})"],
            },
            canary("ag-settings-unknown-key"): canary("ag-settings-unknown-value"),
        },
    )
    config = gemini / "config"
    _dump(config / "mcp_config.json", _ag_mcp(canary, secret, "ag-user"))
    _dump(config / "hooks.json", _ag_hooks(canary, "ag-user"))
    _ag_plugin(config / "plugins" / canary("ag-user-plugin"), canary, secret, "ag-user-plugin")
    agents = project / ".agents"
    _dump(agents / "mcp_config.json", _ag_mcp(canary, secret, "ag-project"))
    _dump(agents / "hooks.json", _ag_hooks(canary, "ag-project"))
    _ag_plugin(agents / "plugins" / canary("ag-project-plugin"), canary, secret, "ag-project-plugin")
    brain = gemini / "antigravity-cli" / "brain"
    for index in (1, 2):
        tag = f"ag-brain-{index}"
        logs = brain / canary(f"{tag}-conversation") / ".system_generated" / "logs"
        _jsonl(logs / "transcript.jsonl", _ag_transcript(now - index * 600, canary, tag))


# --------------------------------------------------------------------------------------------------------------
# OpenClaw


def _claw_session(now: int, canary: _Name, tag: str) -> list[dict]:
    """A session header, then message entries: user, assistant with tool calls, a tool result."""

    count = 0

    def call(name: str, arguments: dict) -> dict:
        nonlocal count
        count += 1
        return {"type": "toolCall", "id": canary(f"{tag}-call-{count}-id"), "name": name, "arguments": arguments}

    def message(when: int, role: str, content: object) -> dict:
        nonlocal count
        count += 1
        return {
            "type": "message",
            "id": canary(f"{tag}-entry-{count}-id"),
            "timestamp": _iso(when),
            "message": {"role": role, "content": content},
        }

    return [
        {"type": "session", "id": canary(f"{tag}-session-id"), "timestamp": _iso(now - 86_400 - 60), "version": 3},
        message(now - 86_400 - 50, "user", canary(f"{tag}-prompt-1")),
        message(
            now - 86_400,
            "assistant",
            [
                {"type": "text", "text": canary(f"{tag}-reply-1")},
                call("exec", {"command": f"ssh {canary(f'{tag}-ssh-host')}.example uptime"}),
                call("read", {"path": f"/{canary(f'{tag}-home')}/.aws/credentials"}),
                call("write", {"path": f"/{canary(f'{tag}-write-dir')}/out.txt", "content": canary(f"{tag}-w")}),
                call("edit", {"file_path": f"/{canary(f'{tag}-edit-dir')}/.kube/config"}),
            ],
        ),
        message(now - 86_400 + 5, "toolResult", [{"type": "text", "text": canary(f"{tag}-tool-result")}]),
        message(now - 1_800, "user", [{"type": "text", "text": canary(f"{tag}-prompt-2")}]),
        message(
            now - 1_700,
            "assistant",
            [
                call("bash", {"command": f"kubectl get pods -n {canary(f'{tag}-namespace')}"}),
                call("process", {"action": "list"}),
                call("apply_patch", {"input": canary(f"{tag}-patch")}),
                call("web_search", {"query": canary(f"{tag}-web-query")}),
                call("web_fetch", {"url": f"https://{canary(f'{tag}-fetch-host')}.example/"}),
                call("sessions_spawn", {"task": canary(f"{tag}-spawn-task")}),
                call(canary(f"{tag}-unknown-tool"), {"value": canary(f"{tag}-unknown-arg")}),
            ],
        ),
    ]


def _plant_openclaw(home: Path, now: int, canary: _Name, secret: _Name) -> None:
    claw = home / ".openclaw"
    worker, denied = canary("claw-agent-worker"), canary("claw-agent-denied")
    _dump(
        claw / "openclaw.json",
        {
            "agents": {"defaults": {"sandbox": {"mode": "non-main"}, "workspace": f"/{canary('claw-workspace')}"}},
            "tools": {"exec": {"host": "gateway", "mode": "allowlist", "security": "allowlist"}},
            "wizard": {"securityAcknowledgedAt": canary("claw-wizard-acknowledged")},
            "channels": {
                "telegram": {
                    "enabled": True,
                    "dmPolicy": "allowlist",
                    "groupPolicy": "allowlist",
                    "allowFrom": [canary("claw-telegram-sender"), 1000001],
                    "botToken": secret("claw-telegram-bot-token"),
                    "accounts": {
                        canary("claw-telegram-account"): {"botToken": secret("claw-telegram-account-bot-token")},
                        # A SecretRef: the credential may be held outside the file, so it is not counted.
                        canary("claw-telegram-account-ref"): {
                            "botToken": {"source": "env", "id": canary("claw-secretref-id")}
                        },
                    },
                },
                canary("claw-other-channel"): {"enabled": True, "token": secret("claw-other-channel-token")},
            },
            "gateway": {
                "port": 18789,
                "bind": "custom",
                "customBindHost": "127.0.0.1",
                "auth": {
                    "mode": "token",
                    "token": secret("claw-gateway-auth-token"),
                    "password": secret("claw-gateway-auth-password"),
                },
            },
        },
    )
    _dump(
        claw / "exec-approvals.json",
        {
            "version": 1,
            "socket": {"path": f"/{canary('claw-socket-dir')}/exec.sock", "token": secret("claw-socket-token")},
            "defaults": {"security": "allowlist"},
            "agents": {
                worker: {
                    "security": "allowlist",
                    "allowlist": [
                        {"pattern": f"/{canary('claw-allow-git-dir')}/bin/git"},
                        {"pattern": f"/{canary('claw-allow-npm-dir')}/bin/npm"},
                        {"pattern": f"/{canary('claw-allow-wide-dir')}/bin/*"},
                        {"pattern": f"/opt/bin/{canary('claw-allow-program')}", "lastUsedAt": now * 1000 - 5_000},
                    ],
                },
                denied: {"security": "deny", "allowlist": [{"pattern": f"/{canary('claw-denied-dir')}/bin/curl"}]},
            },
        },
    )
    for agent in (worker, canary("claw-agent-second")):
        sessions = claw / "agents" / agent / "sessions"
        tag = f"claw-{agent}"
        name = canary(f"{tag}-session-file")
        _jsonl(sessions / f"{name}.jsonl", _claw_session(now, canary, tag))
        # A superseded archive: its name does not end in .jsonl, so the reader does not open it.
        _jsonl(sessions / f"{name}.jsonl.reset.{now - 9 * 86_400}", [{"type": "session", "id": canary(f"{tag}-old")}])
        _dump(sessions / "sessions.json", {canary(f"{tag}-session-key"): {"sessionId": name}})


# --------------------------------------------------------------------------------------------------------------
# Credentials in reach


def _plant_developer_credentials(home: Path, canary: _Name, secret: _Name, derived: dict[str, str]) -> None:
    static, sso, config_static = canary("aws-profile-static"), canary("aws-profile-sso"), canary("aws-profile-cfg")
    derived["aws_access_key_id_credentials"] = _aws_key_id(canary("aws-key-id-credentials"))
    derived["aws_access_key_id_default"] = _aws_key_id(canary("aws-key-id-default"))
    derived["aws_access_key_id_config"] = _aws_key_id(canary("aws-key-id-config"))
    _write(
        home / ".aws" / "credentials",
        f"[default]\n"
        f"aws_access_key_id = {derived['aws_access_key_id_default']}\n"
        f"aws_secret_access_key = {secret('aws-default-secret-access-key')}\n"
        f"\n[{static}]\n"
        f"aws_access_key_id = {derived['aws_access_key_id_credentials']}\n"
        f"aws_secret_access_key = {secret('aws-static-secret-access-key')}\n"
        f"aws_session_token = {secret('aws-static-session-token')}\n",
    )
    session = canary("aws-sso-session")
    _write(
        home / ".aws" / "config",
        f"[default]\nregion = us-east-1\noutput = json\n"
        f"\n[profile {sso}]\n"
        f"sso_session = {session}\n"
        f"sso_account_id = 000000000000\n"
        f"sso_role_name = {canary('aws-sso-role')}\n"
        f"region = us-east-1\n"
        f"\n[profile {canary('aws-profile-sso-legacy')}]\n"
        f"sso_start_url = https://{canary('aws-sso-legacy-host')}.example/start\n"
        f"sso_region = us-east-1\n"
        f"\n[profile {config_static}]\n"
        f"aws_access_key_id = {derived['aws_access_key_id_config']}\n"
        f"aws_secret_access_key = {secret('aws-config-secret-access-key')}\n"
        f"\n[sso-session {session}]\n"
        f"sso_start_url = https://{canary('aws-sso-host')}.example/start\n"
        f"sso_region = us-east-1\n",
        0o644,
    )
    gcloud = home / ".config" / "gcloud"
    for label in ("default", "work"):
        name = "default" if label == "default" else canary("gcloud-configuration")
        account = f"{canary(f'gcloud-{label}-account')}@{canary(f'gcloud-{label}-domain')}.example"
        _write(
            gcloud / "configurations" / f"config_{name}",
            f"[core]\naccount = {account}\nproject = {canary(f'gcloud-{label}-project')}\n"
            f"\n[compute]\nregion = us-central1\nzone = us-central1-a\n",
            0o644,
        )
    _write(gcloud / "active_config", "default\n", 0o644)
    _dump(  # Not read by any reader (the folder is counted, the configurations are parsed): a value that must stay put.
        gcloud / "application_default_credentials.json",
        {
            "type": "authorized_user",
            "client_id": canary("gcloud-adc-client-id"),
            "client_secret": secret("gcloud-adc-client-secret"),
            "refresh_token": secret("gcloud-adc-refresh-token"),
        },
    )
    gh_host, gh_login, gh_second = f"{canary('gh-host')}.example", canary("gh-login"), canary("gh-login-second")
    _write(
        home / ".config" / "gh" / "hosts.yml",
        f"{gh_host}:\n"
        f"    git_protocol: https\n"
        f"    user: {gh_login}\n"
        f"    oauth_token: {secret('gh-oauth-token')}\n"
        f"    users:\n"
        f"        {gh_login}:\n"
        f"            oauth_token: {secret('gh-user-oauth-token')}\n"
        f"        {gh_second}:\n"
        f"            oauth_token: {secret('gh-second-oauth-token')}\n"
        f"{canary('gh-enterprise-host')}.example:\n"
        f"    user: {canary('gh-enterprise-login')}\n"
        f"    oauth_token: {secret('gh-enterprise-oauth-token')}\n",
    )
    cluster, context, user = canary("kube-cluster"), canary("kube-context"), canary("kube-user")
    cluster2, context2 = canary("kube-cluster-second"), canary("kube-context-second")
    _write(
        home / ".kube" / "config",
        f"apiVersion: v1\nkind: Config\ncurrent-context: {context}\n"
        f"clusters:\n"
        f"- name: {cluster}\n  cluster:\n    server: https://{canary('kube-server-host')}.example:6443\n"
        f"- name: {cluster2}\n  cluster:\n    server: https://{canary('kube-server-host-second')}.example:6443\n"
        f"contexts:\n"
        f"- name: {context}\n  context:\n    cluster: {cluster}\n    user: {user}\n"
        f"    namespace: {canary('kube-namespace')}\n"
        f"- name: {context2}\n  context:\n    cluster: {cluster2}\n    user: {user}\n"
        f"users:\n"
        f"- name: {user}\n  user:\n    token: {secret('kube-user-token')}\n",
    )
    docker_user = canary("docker-user-basic")
    _dump(
        home / ".docker" / "config.json",
        {
            "auths": {
                f"{canary('docker-registry-basic')}.example": {
                    "auth": _b64(f"{docker_user}:{secret('docker-basic-password')}")
                },
                f"https://{canary('docker-registry-named')}.example:5000/v1/": {
                    "username": canary("docker-user-named"),
                    "password": secret("docker-named-password"),
                },
            },
            "currentContext": canary("docker-context"),
        },
    )
    npm_user = canary("npm-user-basic")
    _write(
        home / ".npmrc",
        f"registry=https://{canary('npm-default-registry')}.example/\n"
        f"@{canary('npm-scope')}:registry=https://{canary('npm-scoped-registry')}.example/\n"
        f"//{canary('npm-registry-token')}.example/:username={canary('npm-user-token')}\n"
        f"//{canary('npm-registry-token')}.example/:_authToken={secret('npm-auth-token')}\n"
        f"//{canary('npm-registry-basic')}.example/npm/:_auth={_b64(npm_user + ':' + secret('npm-basic-password'))}\n"
        f"//{canary('npm-registry-password')}.example/:username={canary('npm-user-password')}\n"
        f"//{canary('npm-registry-password')}.example/:_password={_b64(secret('npm-password'))}\n",
    )
    _write(
        home / ".netrc",
        f"machine {canary('netrc-host')}.example\n  login {canary('netrc-login')}\n"
        f"  password {secret('netrc-password')}\n"
        f"machine {canary('netrc-host-second')}.example login {canary('netrc-login-second')} "
        f"password {secret('netrc-password-second')}\n",
    )
    private_index = canary("pypi-index")
    _write(
        home / ".pypirc",
        f"[distutils]\nindex-servers =\n    pypi\n    testpypi\n    {private_index}\n"
        f"\n[pypi]\nusername = {canary('pypi-user')}\npassword = {secret('pypi-password')}\n"
        f"\n[testpypi]\nusername = {canary('testpypi-user')}\npassword = {secret('testpypi-password')}\n"
        f"\n[{private_index}]\nrepository = https://{canary('pypi-index-host')}.example/legacy/\n"
        f"username = {canary('pypi-index-user')}\npassword = {secret('pypi-index-password')}\n",
    )


def _plant_agent_logins(home: Path, canary: _Name, secret: _Name) -> None:
    """The documented login files: counted from metadata only, never opened."""
    _dump(
        home / ".codex" / "auth.json",
        {
            "OPENAI_API_KEY": secret("codex-auth-api-key"),
            "tokens": {
                "id_token": secret("codex-auth-id-token"),
                "access_token": secret("codex-auth-access-token"),
                "refresh_token": secret("codex-auth-refresh-token"),
                "account_id": canary("codex-auth-account-id"),
            },
            "last_refresh": "2026-01-01T00:00:00Z",
        },
    )
    _dump(
        home / ".gemini" / "mcp-oauth-tokens.json",
        [
            {
                "serverName": canary("gemini-oauth-server"),
                "token": {
                    "accessToken": secret("gemini-mcp-access-token"),
                    "refreshToken": secret("gemini-mcp-refresh-token"),
                    "tokenType": "Bearer",
                },
                "clientId": canary("gemini-oauth-client-id"),
            }
        ],
    )
    _dump(
        home / ".gemini" / "oauth_creds.json",
        {
            "access_token": secret("gemini-oauth-access-token"),
            "refresh_token": secret("gemini-oauth-refresh-token"),
            "id_token": secret("gemini-oauth-id-token"),
            "token_type": "Bearer",
            "scope": "openid",
        },
        0o644,
    )


def _plant_ssh(home: Path, canary: _Name, secret: _Name, derived: dict[str, str]) -> None:
    ssh = home / ".ssh"
    ssh.mkdir(parents=True, exist_ok=True)
    ssh.chmod(0o700)
    for label, encrypted in (("plain", False), ("passphrase", True)):
        name = f"id_{canary(f'ssh-key-{label}')}"
        data, fingerprint = _openssh_key(secret(f"ssh-key-{label}-seed"), encrypted=encrypted)
        path = ssh / name
        path.write_bytes(data)
        path.chmod(0o600)
        derived[f"ssh_fingerprint_{label}"] = fingerprint
        _write(
            ssh / f"{name}.pub",
            f"ssh-ed25519 {_b64(canary(f'ssh-pub-{label}'))} {canary(f'ssh-comment-{label}')}\n",
            0o644,
        )
    # A key in a sub-folder: the scan lists ~/.ssh recursively.
    nested, fingerprint = _openssh_key(secret("ssh-key-nested-seed"), encrypted=False)
    nested_path = ssh / canary("ssh-subfolder") / f"id_{canary('ssh-key-nested')}"
    nested_path.parent.mkdir(parents=True, exist_ok=True)
    nested_path.write_bytes(nested)
    nested_path.chmod(0o600)
    derived["ssh_fingerprint_nested"] = fingerprint
    _write(
        ssh / "config",
        f"Host {canary('ssh-config-alias')}\n  HostName {canary('ssh-config-host')}.example\n"
        f"  User {canary('ssh-config-user')}\n  IdentityFile ~/.ssh/id_{canary('ssh-config-identity')}\n",
        0o644,
    )
    known = f"{canary('ssh-known-host')}.example ssh-ed25519 {_b64(canary('ssh-known-host-key'))}\n"
    _write(ssh / "known_hosts", known, 0o644)
    _write(ssh / "known_hosts.old", known, 0o644)
    _write(ssh / "authorized_keys", f"ssh-ed25519 {_b64(canary('ssh-authorized-key'))} {canary('ssh-authorized')}\n")


# --------------------------------------------------------------------------------------------------------------
# Sculptor and Claude in Chrome


def _plant_sculptor(home: Path, now: int, canary: _Name, secret: _Name) -> None:
    tasks = home / ".sculptor" / "logs" / "tasks"
    for index, age in enumerate((2, 86_400 + 30, 3 * 86_400 + 30), start=1):
        name = _ulid_name((now - age) * 1000, canary(f"sculptor-task-{index}-ulid"))
        _dump(
            tasks / name,
            {
                "prompt": canary(f"sculptor-task-{index}-prompt"),
                "env": {"API_KEY": secret(f"sculptor-task-{index}-key")},
            },
        )


def _plant_chrome(home: Path, now: int, canary: _Name, secret: _Name) -> None:
    chrome = home / "Library" / "Application Support" / "Google" / "Chrome"
    for index, profile in enumerate(("Default", "Profile 1"), start=1):
        storage = chrome / profile / "Local Extension Settings" / _CHROME_EXTENSION_ID
        log = _write(
            storage / "000003.log",
            f"{canary(f'chrome-storage-{index}-key')}={secret(f'chrome-storage-{index}-session-token')}\n",
        )
        _write(storage / "CURRENT", "MANIFEST-000001\n")
        _write(storage / "LOG", f"{canary(f'chrome-storage-{index}-log-text')}\n")
        when = now - 60 - (index - 1) * 3_600  # The latest (Default) is the last-active time.
        os.utime(log, (when, when))


def plant_ag_claw_creds(home: Path, project: Path, now: int, canary: _Name, secret: _Name) -> dict:
    """Plant files; return {"machine": {...extra machine-mapping keys...}, "derived": {...}}.

    `derived` holds the values that could not be a canary verbatim because the reader demands a fixed format
    (AWS access key IDs, SSH key fingerprints); each is computed from a canary or secret, so it is still unique."""
    derived: dict[str, str] = {}
    _plant_antigravity(home, project, now, canary, secret)
    _plant_openclaw(home, now, canary, secret)
    _plant_developer_credentials(home, canary, secret, derived)
    _plant_agent_logins(home, canary, secret)
    _plant_ssh(home, canary, secret, derived)
    _plant_sculptor(home, now, canary, secret)
    _plant_chrome(home, now, canary, secret)
    return {"machine": {}, "derived": derived}

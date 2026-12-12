"""Closed vocabularies of record format 1.0, in the order docs/record-format.md gives them.

Keys are the "Field" cells of the document's "Vocabularies" table without backticks. A row
whose values are checked by a pattern, not a list, is not here. Tests hold these tables equal
to the document, both ways.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

_VOCABULARY_WORDS = {
    "record_type": ("scan agent ai_app"),
    "strength": ("verified exact likely unknown"),
    "coverage": ("complete partial"),
    "registry features": (
        "signed-program last-opened child-processes network-connections macos-program app-declarations "
        "single-mode agent-settings bypass-mode projects shared-settings trusted-projects undocumented-settings "
        "browser-access extension-permissions credentials-in-settings tool-servers hooks plugins "
        "native-messaging-host native-messaging-peer remote-control transcripts"
    ),
    "yes/no answers": ("yes no"),
    "rule_shapes[].list": ("allow ask deny"),
    "rule_shapes[].tool": ("shell tool-server file web subagent other"),
    "reader reason in scan_coverage.readers": (
        "not-looked-at-needs-consent not-looked-at-needs-full-disk-access not-looked-at held-in-vendor-account "
        "undocumented-by-vendor unreadable no-reader cannot-be-known-from-disk no-independent-source "
        "shared-with-another-agent not-set"
    ),
    "reason": (
        "not-looked-at-needs-consent not-looked-at-needs-full-disk-access not-looked-at held-in-vendor-account "
        "undocumented-by-vendor unreadable no-reader cannot-be-known-from-disk no-independent-source "
        "shared-with-another-agent not-set"
    ),
    "basis": (
        "code-signature entitlements app-declarations file-metadata settings-file preferences-file "
        "browser-profile package-metadata process-table process-arguments socket-table transcript launch-services "
        "service-registration registry vendor-documentation"
    ),
    "machine.os": ("macOS"),
    "machine.arch": ("arm64 x86_64"),
    "context.run_as": ("user"),
    "disclosure.source": ("default command-line managed-preferences"),
    "disclosure.omitted": (
        "project-paths server-names variable-names profile-names account-names "
        "unrecognised-names rule-shapes server-programs evidence credential-identifiers"
    ),
    "possible_tools.signal": ("tool-server-config known-vendor-signature background-service"),
    "install.kind": ("app native-program package browser-extension editor-extension built-in-feature"),
    "install.state": ("ok cannot-start incomplete"),
    "install.source": ("vendor-download app-store package-manager browser-store loaded-unpacked built-in"),
    "install.signature": ("signed-and-intact signed-intact-unsealed-extras signed-and-broken unsigned"),
    "starting_mode": ("manual accept-edits plan auto bypass dont-ask other"),
    "rule-set default_mode": ("manual accept-edits plan auto bypass dont-ask other not-set"),
    "determined_by": ("launch-flag settings-file managed-settings built-in-default-for-version"),
    "launched_from": ("terminal-app editor another-agent background-service login-item scheduler desktop-launch other"),
    "launch_flags": ("bypass allow-bypass permission-mode resume settings plugin-dir mcp-config other"),
    "permissions.agent.sandbox": ("off on some-sessions read-only workspace-write full-access other"),
    "permissions.agent.sandbox_network": ("allowed blocked"),
    "permissions.agent.browser_mode": ("manual auto skip-approvals other"),
    "permissions.os.sandboxed": ("yes no partly"),
    "declared_capabilities": (
        "apple-events accessibility screen-capture camera microphone bluetooth usb location photos contacts "
        "calendars desktop-folder documents-folder downloads-folder full-disk-access other"
    ),
    "rule scope": ("managed user user-local project local"),
    "rule group": (
        "unrestricted-shell interpreter-or-shell runs-other-commands package-runner-or-installer "
        "cloud-cluster-or-source-control destructive-privileged-or-network system-control "
        "file-rule-on-home-or-credential-location whole-tool-server bare-tool-name narrow ungrouped"
    ),
    "credential kind": (
        "signed-in-web-sessions aws-long-lived-key aws-sso-profile ssh-private-key gcloud-config github-cli-login "
        "kube-context docker-login package-registry-token netrc-entry agent-login-file project-env-file "
        "token-shaped-in-settings password-like-in-settings other"
    ),
    "credential protection": (
        "plain-file owner-only-file no-passphrase passphrase system-keychain in-settings-file browser-profile"
    ),
    "credential loaded_in_agent": ("yes no"),
    "widest_in_force": (
        "bypass-mode auto-mode unrestricted-shell interpreter-or-shell runs-other-commands package-runner-or-installer "
        "file-rule-on-home-or-credential-location destructive-privileged-or-network "
        "cloud-cluster-or-source-control system-control whole-tool-server bare-tool-name narrow-rules-only "
        "no-allow-rules"
    ),
    "widest_configured": (
        "unrestricted-shell interpreter-or-shell runs-other-commands package-runner-or-installer "
        "file-rule-on-home-or-credential-location destructive-privileged-or-network "
        "cloud-cluster-or-source-control system-control whole-tool-server bare-tool-name narrow-rules-only "
        "no-allow-rules"
    ),
    "used.how": ("named-in-command default-use"),
    "tool-server source": ("user-config project-config plugin managed app-bundled"),
    "tool-server transport": ("stdio streamable-http http-sse other"),
    "tool-server launched": ("browser shell interpreter container other"),
    "hook event": ("session-start prompt-submit before-tool-use after-tool-use stop before-compaction notify other"),
    "hook source": ("managed user-settings project-settings local-settings plugin"),
    "site_access": ("all-sites listed-sites on-click none"),
    "native_hosts[].signature": ("signed-and-intact signed-intact-unsealed-extras signed-and-broken unsigned"),
    "exposure.listening[].owner": ("agent tool-server"),
    "privacy_grants[].service": (
        "apple-events accessibility screen-capture camera microphone bluetooth usb location photos contacts "
        "calendars desktop-folder documents-folder downloads-folder full-disk-access other input-monitoring "
        "removable-volumes network-volumes other-apps-data"
    ),
    "privacy_grants[].decision": ("allowed denied limited session other"),
    "remote_control.dm_policy": ("pairing allowlist open disabled other"),
    "remote_control.channel": ("telegram slack discord whatsapp signal email web-relay vendor-relay other"),
    "remote_control.group_policy": ("allowlist open disabled other"),
    "exposure.bound": ("every-interface network-address this-machine-only"),
    "exposure.gateway_auth": ("none token password trusted-proxy"),
    "tool-use kind": ("shell file-read file-write file-edit web-fetch web-search tool-server-call subagent other"),
    "flags": ("serves-models reads-other-agents-credentials listens-and-reads-screen runs-agents-in-containers"),
    "scan_coverage.readers state": ("ran skipped failed"),
}
VOCABULARIES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {row: tuple(words.split()) for row, words in _VOCABULARY_WORDS.items()}
)
"""Every closed vocabulary, keyed by field."""

_PROGRAM_WORDS = {
    "unrestricted-shell": ("Bash Bash(*) Bash(:*) Bash(**)"),
    "interpreter-or-shell": ("bash sh zsh fish python python3 node ruby perl osascript env deno bun php"),
    "runs-other-commands": ("xargs awk eval exec watch time nohup timeout nice command make just parallel git"),
    "package-runner-or-installer": ("npx npm pnpm yarn pip pip3 pipx uv uvx brew cargo go gem bunx"),
    "cloud-cluster-or-source-control": ("aws gcloud az kubectl helm terraform gh docker podman gsutil bq psql mysql"),
    "destructive-privileged-or-network": ("rm sudo curl wget ssh scp rsync nc chmod chown dd kill pkill mv"),
    "system-control": ("launchctl open security defaults tccutil pmset networksetup crontab"),
    "bare-tool-name": ("Read Edit Write WebFetch WebSearch Task Agent Monitor"),
}
RULE_GROUP_PROGRAMS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {group: tuple(words.split()) for group, words in _PROGRAM_WORDS.items()}
)
"""For each rule group whose row lists them, the programs, rules or tool names in it."""


def in_vocabulary(row: str, value: object) -> bool:
    """Say whether a value is one of the values of a closed vocabulary row."""
    values = VOCABULARIES.get(row)
    return values is not None and isinstance(value, str) and value in values

"""Closed vocabularies of record format 1.0, in the order docs/record-format.md gives them.

Keys are the "Field" cells of the document's "Vocabularies" table without backticks. A row
whose values are checked by a pattern, not a list, is not here. Tests hold these tables equal
to the document, both ways.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType


def _words(text: str) -> tuple[str, ...]:
    return tuple(text.split())


VOCABULARIES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "record_type": _words("scan agent ai_app"),
        "strength": _words("verified exact likely unknown"),
        "coverage": _words("complete partial"),
        "registry features": _words(
            "signed-program last-opened child-processes network-connections macos-program app-declarations "
            "single-mode agent-settings bypass-mode projects shared-settings trusted-projects undocumented-settings "
            "browser-access extension-permissions credentials-in-settings tool-servers hooks plugins "
            "native-messaging-host native-messaging-peer remote-control transcripts"
        ),
        "yes/no answers": _words("yes no"),
        "rule_shapes[].list": _words("allow ask deny"),
        "rule_shapes[].tool": _words("shell tool-server file web subagent other"),
        "reader reason in scan_coverage.readers": _words(
            "not-looked-at-needs-consent not-looked-at-needs-full-disk-access not-looked-at held-in-vendor-account "
            "undocumented-by-vendor unreadable no-reader cannot-be-known-from-disk no-independent-source "
            "shared-with-another-agent"
        ),
        "reason": _words(
            "not-looked-at-needs-consent not-looked-at-needs-full-disk-access not-looked-at held-in-vendor-account "
            "undocumented-by-vendor unreadable no-reader cannot-be-known-from-disk no-independent-source "
            "shared-with-another-agent"
        ),
        "basis": _words(
            "code-signature entitlements app-declarations file-metadata settings-file preferences-file "
            "browser-profile package-metadata process-table process-arguments socket-table transcript launch-services "
            "service-registration registry vendor-documentation"
        ),
        "machine.os": _words("macOS"),
        "machine.arch": _words("arm64 x86_64"),
        "context.run_as": _words("user"),
        "disclosure.source": _words("default command-line managed-preferences"),
        "disclosure.included": _words(
            "host-name user-name project-paths server-names variable-names profile-names account-names "
            "unrecognised-names rule-shapes server-programs"
        ),
        "install.kind": _words("app native-program package browser-extension editor-extension built-in-feature"),
        "install.state": _words("ok cannot-start incomplete"),
        "install.source": _words("vendor-download app-store package-manager browser-store loaded-unpacked built-in"),
        "install.signature": _words("signed-and-intact signed-intact-unsealed-extras signed-and-broken unsigned"),
        "starting_mode": _words("manual accept-edits plan auto bypass dont-ask other"),
        "rule-set default_mode": _words("manual accept-edits plan auto bypass dont-ask other not-set"),
        "determined_by": _words("launch-flag settings-file managed-settings built-in-default-for-version"),
        "launched_from": _words(
            "terminal-app editor another-agent background-service login-item scheduler desktop-launch other"
        ),
        "launch_flags": _words("bypass allow-bypass permission-mode resume settings plugin-dir mcp-config other"),
        "permissions.agent.sandbox": _words("off on some-sessions read-only workspace-write full-access other"),
        "permissions.os.sandboxed": _words("yes no partly"),
        "declared_capabilities": _words(
            "apple-events accessibility screen-capture camera microphone bluetooth usb location photos contacts "
            "calendars desktop-folder documents-folder downloads-folder full-disk-access other"
        ),
        "rule scope": _words("managed user user-local project local"),
        "rule group": _words(
            "unrestricted-shell interpreter-or-shell runs-other-commands package-runner-or-installer "
            "cloud-cluster-or-source-control destructive-privileged-or-network system-control "
            "file-rule-on-home-or-credential-location whole-tool-server bare-tool-name narrow ungrouped"
        ),
        "credential kind": _words(
            "signed-in-web-sessions aws-long-lived-key aws-sso-profile ssh-private-key gcloud-config github-cli-login "
            "kube-context docker-login package-registry-token netrc-entry agent-login-file project-env-file "
            "token-shaped-in-settings password-like-in-settings other"
        ),
        "credential protection": _words(
            "plain-file owner-only-file no-passphrase passphrase system-keychain in-settings-file browser-profile"
        ),
        "credential loaded_in_agent": _words("yes no"),
        "widest_in_force": _words(
            "bypass-mode unrestricted-shell interpreter-or-shell runs-other-commands package-runner-or-installer "
            "file-rule-on-home-or-credential-location destructive-privileged-or-network "
            "cloud-cluster-or-source-control system-control whole-tool-server bare-tool-name narrow-rules-only "
            "no-allow-rules"
        ),
        "widest_configured": _words(
            "unrestricted-shell interpreter-or-shell runs-other-commands package-runner-or-installer "
            "file-rule-on-home-or-credential-location destructive-privileged-or-network "
            "cloud-cluster-or-source-control system-control whole-tool-server bare-tool-name narrow-rules-only "
            "no-allow-rules"
        ),
        "used.how": _words("named-in-command default-use"),
        "tool-server source": _words("user-config project-config plugin managed app-bundled"),
        "tool-server transport": _words("stdio streamable-http http-sse other"),
        "tool-server launched": _words("browser shell interpreter container other"),
        "hook event": _words(
            "session-start prompt-submit before-tool-use after-tool-use stop before-compaction notify other"
        ),
        "hook source": _words("managed user-settings project-settings local-settings plugin"),
        "site_access": _words("all-sites listed-sites on-click none"),
        "native_hosts[].signature": _words(
            "signed-and-intact signed-intact-unsealed-extras signed-and-broken unsigned"
        ),
        "exposure.listening[].owner": _words("agent tool-server"),
        "privacy_grants[].service": _words(
            "apple-events accessibility screen-capture camera microphone bluetooth usb location photos contacts "
            "calendars desktop-folder documents-folder downloads-folder full-disk-access other input-monitoring "
            "removable-volumes network-volumes other-apps-data"
        ),
        "privacy_grants[].decision": _words("allowed denied limited session other"),
        "remote_control.dm_policy": _words("pairing allowlist open disabled other"),
        "remote_control.channel": _words("telegram slack discord whatsapp signal email web-relay other"),
        "exposure.bound": _words("every-interface this-machine-only"),
        "tool-use kind": _words(
            "shell file-read file-write file-edit web-fetch web-search tool-server-call subagent other"
        ),
        "flags": _words(
            "serves-models reads-other-agents-credentials listens-and-reads-screen runs-agents-in-containers"
        ),
        "scan_coverage.readers state": _words("ran skipped failed"),
    }
)
"""Every closed vocabulary, keyed by field."""

RULE_GROUP_PROGRAMS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "unrestricted-shell": _words("Bash Bash(*) Bash(:*) Bash(**)"),
        "interpreter-or-shell": _words("bash sh zsh fish python python3 node ruby perl osascript env deno bun php"),
        "runs-other-commands": _words("xargs awk eval exec watch time nohup timeout make just parallel git"),
        "package-runner-or-installer": _words("npx npm pnpm yarn pip pip3 pipx uv uvx brew cargo go gem bunx"),
        "cloud-cluster-or-source-control": _words(
            "aws gcloud az kubectl helm terraform gh docker podman gsutil bq psql mysql"
        ),
        "destructive-privileged-or-network": _words("rm sudo curl wget ssh scp rsync nc chmod chown dd kill pkill mv"),
        "system-control": _words("launchctl open security defaults tccutil pmset networksetup crontab"),
        "bare-tool-name": _words("Read Edit Write WebFetch WebSearch Task Agent Monitor"),
    }
)
"""For each rule group whose row lists them, the programs, rules or tool names in it."""

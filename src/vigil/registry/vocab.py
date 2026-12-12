"""Closed vocabularies for registry entries. Values match docs/record-format.md."""

from __future__ import annotations

REGISTRY_VERSION = "2026.12.12.1"
"""Written as scan.registry_version. Raised whenever a tier, a flag or an entry changes."""

REASONS = (
    "not-looked-at-needs-consent",
    "not-looked-at-needs-full-disk-access",
    "not-looked-at",
    "held-in-vendor-account",
    "undocumented-by-vendor",
    "unreadable",
    "no-reader",
    "cannot-be-known-from-disk",
    "no-independent-source",
    "shared-with-another-agent",
    "not-set",
)
"""Why an answer is unknown: the record format's reason vocabulary, in its order."""

TIER_AGENT = "agent"
"""Can act with the user's authority, on the machine or in the user's signed-in sessions."""
TIER_AI_APP = "ai_app"
"""Has AI features that produce content for the user and do not act for them."""
TIERS = (TIER_AGENT, TIER_AI_APP)

BASIS_VENDOR = "vendor-documentation"
BASIS_OBSERVED = "install-observation"
BASIS_NOT_READ = "not-read-from-vendor-documentation"
TIER_BASES = (BASIS_VENDOR, BASIS_OBSERVED, BASIS_NOT_READ)

INSTALL_KINDS = ("app", "native-program", "package", "browser-extension", "editor-extension", "built-in-feature")

FLAGS = ("serves-models", "reads-other-agents-credentials", "listens-and-reads-screen", "runs-agents-in-containers")
"""What the product is built to do, the same on every machine (record format, "Flags")."""

FEATURES = (
    "signed-program",
    "last-opened",
    "child-processes",
    "network-connections",
    "macos-program",
    "app-declarations",
    "single-mode",
    "agent-settings",
    "bypass-mode",
    "projects",
    "shared-settings",
    "trusted-projects",
    "undocumented-settings",
    "browser-access",
    "extension-permissions",
    "credentials-in-settings",
    "tool-servers",
    "hooks",
    "plugins",
    "native-messaging-host",
    "native-messaging-peer",
    "remote-control",
    "transcripts",
)
"""Registry feature keys: each brings fixed fields into the record ("Registry features")."""
_A, _B, _C = "permissions.agent.", "permissions.browser.", "connections."
FEATURE_FIELDS = {
    "signed-program": (
        "install.signature",
        "install.team_id",
        "install.certificate_name",
        "install.publisher_confirmed",
    ),
    "last-opened": ("run.last_opened_on",),
    "child-processes": ("run.descendants",),
    "network-connections": ("run.open_connections",),
    "macos-program": ("permissions.os.sandboxed", "permissions.os.privacy_grants"),
    "app-declarations": ("permissions.os.declared_capabilities",),
    "single-mode": (_A + "starting_mode",),
    "agent-settings": (_A + "sandbox", _A + "rule_sets", _A + "widest_configured"),
    "bypass-mode": (_A + "bypass_available", _A + "bypass_previously_accepted"),
    "projects": (_A + "projects",),
    "shared-settings": (_A + "shared_settings_with",),
    "trusted-projects": (_A + "trusted_projects",),
    "undocumented-settings": (_A + "undocumented_settings",),
    "browser-access": (_B + "site_access", _B + "profiles"),
    "extension-permissions": (_B + "powers", _B + "withheld"),
    "credentials-in-settings": ("credentials.in_settings",),
    "tool-servers": (_C + "tool_servers",),
    "hooks": (_C + "hooks",),
    "plugins": (_C + "plugins",),
    "native-messaging-host": (_C + "native_hosts",),
    "native-messaging-peer": (_C + "browser_link",),
    "remote-control": (_C + "remote_control",),
    "transcripts": ("activity.active_days",),
}
"""The fields each feature key brings into the record, as the format's "Registry features" table lists them."""

PUBLISHER_VERIFIED = "verified"
PUBLISHER_NOT_CONFIRMED = "not confirmed"
PUBLISHERS = (PUBLISHER_VERIFIED, PUBLISHER_NOT_CONFIRMED)

BIND_EVERY = "every-interface"
BIND_LOCAL = "this-machine-only"
BIND_VALUES = (BIND_EVERY, BIND_LOCAL)

OCSF_UNKNOWN = 0
OCSF_NATIVE = 1
OCSF_OTHER = 99
OCSF_TYPE_IDS = (OCSF_UNKNOWN, OCSF_NATIVE, OCSF_OTHER)

"""The known agents and AI-enabled apps that discovery reads.

Team IDs: each was read on 2026-12-02 from an install that passed a strict signature
check. ``verified`` needs a page by the vendor, outside the app, that states the Team ID;
a certificate name or a third-party catalogue is not one. Every other Team ID is
``not confirmed``.
"""

from __future__ import annotations

from vigil.registry.entry import RegistryEntry
from vigil.registry.vocab import (
    BASIS_NOT_READ,
    BASIS_OBSERVED,
    BASIS_VENDOR,
    BIND_LOCAL,
    OCSF_NATIVE,
    PUBLISHER_NOT_CONFIRMED,
    PUBLISHER_VERIFIED,
    TIER_AGENT,
    TIER_AI_APP,
)

_NODE = ("{brew}/lib/node_modules/%s", "{home}/.nvm/versions/node/*/lib/node_modules/%s")

# OpenAI (read 2026-12-02) states the Team ID on its allowlist help page.
_OPENAI_TEAM_SOURCE = (
    "https://help.openai.com/en/articles/20001159-how-to-add-openai-apps-to-your-macos-application-allowlist"
)
# CodexBar (read 2026-12-02): line 5 of the project's own signing script, at the commit cited, names the Team ID.
_CODEXBAR_TEAM_SOURCE = (
    "https://raw.githubusercontent.com/steipete/CodexBar/"
    "6f59667e12c2c297bacd5b76295a2e6a2a2340e5/Scripts/sign-and-notarize.sh"
)

_CODEX_FEATURES = (
    "agent-settings",
    "bypass-mode",
    "projects",
    "shared-settings",
    "trusted-projects",
    "credentials-in-settings",
    "tool-servers",
)
"""Codex CLI and ChatGPT Desktop share one reader (vigil.readers.codex) and its fields."""
KNOWN_AGENTS: tuple[RegistryEntry, ...] = (
    RegistryEntry(
        slug="claude-code",
        name="Claude Code",
        install_kind="native-program",
        paths=("{home}/.local/share/claude/versions/*",),
        tier=TIER_AGENT,
        tier_reason="Runs shell commands and edits files with the user's permissions.",
        tier_basis=BASIS_VENDOR,
        tier_claims=("K6", "R5"),
        team_id="Q6L2SF6YDW",
        publisher=PUBLISHER_NOT_CONFIRMED,
        # Filled by the rules reader (agent-settings, projects) and the modes reader (sandbox, bypass-mode).
        features=("agent-settings", "bypass-mode", "projects", "transcripts"),
        ocsf_type_id=OCSF_NATIVE,
        remote_relay="yes",
        remote_relay_claims=("RL1",),
    ),
    RegistryEntry(
        slug="claude-desktop",
        name="Claude Desktop",
        install_kind="app",
        bundle_ids=("com.anthropic.claudefordesktop",),
        tier=TIER_AGENT,
        tier_reason="Runs local tool servers and hosts Claude Code sessions.",
        tier_basis=BASIS_OBSERVED,
        tier_claims=("D1",),
        team_id="Q6L2SF6YDW",
        publisher=PUBLISHER_NOT_CONFIRMED,
        ocsf_type_id=OCSF_NATIVE,
        features=("transcripts",),  # activity from its session files (OBS-D17, OBS-D22)
    ),
    RegistryEntry(
        slug="chatgpt-desktop",
        name="ChatGPT Desktop",
        install_kind="app",
        bundle_ids=("com.openai.codex", "com.openai.chat"),
        helper_paths=("{home}/.codex/computer-use/*.app/Contents/MacOS/*",),
        bundle_helpers=("Contents/Resources/native/bare-modifier-monitor",),
        tier=TIER_AGENT,
        tier_reason="Shares Codex's configuration and has a computer-use helper.",
        tier_basis=BASIS_OBSERVED,
        tier_claims=("H7",),
        team_id="2DC432GLL2",
        publisher=PUBLISHER_VERIFIED,
        publisher_source=_OPENAI_TEAM_SOURCE,
        ocsf_type_id=OCSF_NATIVE,
        features=_CODEX_FEATURES,
        remote_relay="yes",
        remote_relay_claims=("RL3",),
    ),
    RegistryEntry(
        slug="codex-cli",
        name="Codex CLI",
        install_kind="package",
        paths=tuple(t % "@openai/codex" for t in _NODE),
        interpreter_hosted=True,
        tier=TIER_AGENT,
        tier_reason="Runs commands under a sandbox mode; its rules can let a command run without prompting.",
        tier_basis=BASIS_VENDOR,
        tier_claims=("X4", "X17"),
        # Read from the signed macOS binary the package carries; the launcher itself is JavaScript.
        team_id="2DC432GLL2",
        publisher=PUBLISHER_VERIFIED,
        publisher_source=_OPENAI_TEAM_SOURCE,
        ocsf_type_id=OCSF_NATIVE,
        features=_CODEX_FEATURES,
        remote_relay="yes",
        remote_relay_claims=("RL3",),
    ),
    RegistryEntry(
        # Owner ruling 2026-12-07: this is Cursor, the app (bundle and ~/.cursor); xAI's grok CLI is grok-build below.
        slug="cursor",
        name="Grok Build desktop (formerly Cursor)",
        install_kind="app",
        bundle_ids=("com.todesktop.230313mzl4w4u92",),
        tier=TIER_AGENT,
        tier_reason="Coding agent with a terminal; an allowlist lets terminal commands run without approval.",
        tier_basis=BASIS_VENDOR,
        tier_claims=("C1",),
        team_id="VDXQ22DGB9",
        publisher=PUBLISHER_NOT_CONFIRMED,
        ocsf_type_id=OCSF_NATIVE,
        features=(
            "transcripts",  # activity from the conversation headers' times (OBS-D18, OBS-D22)
            "agent-settings",
            "bypass-mode",
            "projects",
            "single-mode",
            "hooks",
            "tool-servers",
            "credentials-in-settings",
        ),
        remote_relay="yes",
        remote_relay_claims=("RL4",),
    ),
    RegistryEntry(
        slug="openclaw",
        name="OpenClaw",
        install_kind="package",
        paths=tuple(t % "openclaw" for t in _NODE),
        launchd_labels=("ai.openclaw.gateway",),
        interpreter_hosted=True,
        tier=TIER_AGENT,
        tier_reason="A gateway that runs agent sessions able to execute commands, reachable from chat channels.",
        tier_basis=BASIS_VENDOR,
        tier_claims=("R17",),
        # Vendor (read 2026-12-02): `bind`: ... `loopback` (default on regular hosts); port falls back to `18789`.
        default_bind=((18789, BIND_LOCAL),),
        remote_relay="yes",
        remote_relay_claims=("RL7",),
        features=("transcripts",),  # its agents' session transcripts (OBS-D19, OBS-D22)
    ),
    RegistryEntry(
        slug="ollama",
        name="Ollama",
        install_kind="app",
        bundle_ids=("com.electron.ollama",),
        launchd_labels=("com.ollama.ollama",),
        tier=TIER_AI_APP,
        tier_reason="Serves models to other programs. No tool-running feature confirmed yet; see claims F26.",
        tier_basis=BASIS_OBSERVED,
        tier_ruling="reviewer accepted ai_app with flags, 2026-12-02",
        tier_provisional=True,
        tier_provisional_reason="no claims row on what it can do",
        flags=("serves-models",),
        team_id="3MU9H2V9Y9",
        publisher=PUBLISHER_NOT_CONFIRMED,
        # Vendor (read 2026-12-02): "Ollama binds 127.0.0.1 port 11434 by default."
        default_bind=((11434, BIND_LOCAL),),
    ),
    RegistryEntry(
        slug="gemini-cli",
        name="Gemini CLI",
        install_kind="package",
        paths=("{brew}/Cellar/gemini-cli/*", *(t % "@google/gemini-cli" for t in _NODE)),
        interpreter_hosted=True,
        tier=TIER_AGENT,
        tier_reason="Runs tools under an approval mode; a trusted tool server skips confirmations.",
        tier_basis=BASIS_VENDOR,
        tier_claims=("G5", "G6"),
        ocsf_type_id=OCSF_NATIVE,
    ),
    RegistryEntry(
        slug="claude-in-chrome",
        name="Claude in Chrome",
        install_kind="browser-extension",
        extension_ids=("fcoeoabgfenejglbffodgkkbkcdhcgfn",),
        tier=TIER_AGENT,
        tier_reason=(
            "Reads and changes sites in the user's signed-in browser; linked to Claude Desktop and Claude Code."
        ),
        tier_basis=BASIS_OBSERVED,
        tier_claims=("D5", "D6"),
        ocsf_type_id=OCSF_NATIVE,
        remote_relay="yes",
        remote_relay_claims=("RL2",),
        features=("transcripts",),  # activity held in the account, last active from storage dates (OBS-D21)
    ),
    RegistryEntry(
        slug="sculptor",
        name="Sculptor",
        install_kind="app",
        bundle_ids=("com.electron.sculptor",),
        tier=TIER_AGENT,
        tier_reason='Vendor: "run multiple coding agents in safe containers".',
        tier_basis=BASIS_VENDOR,
        tier_ruling="owner ruled agent, 2026-12-02",
        tier_claims=("R19",),
        tier_provisional=True,
        tier_provisional_reason="row is PARTLY: product page only, no permission documentation",
        flags=("runs-agents-in-containers",),
        features=("transcripts",),  # activity from task file names (OBS-D20, OBS-D22)
        team_id="LDDYAR29MP",
        publisher=PUBLISHER_NOT_CONFIRMED,
    ),
    RegistryEntry(
        slug="cluely",
        name="Cluely",
        install_kind="app",
        bundle_ids=("com.cluely.app",),
        tier=TIER_AI_APP,
        tier_reason="Meeting assistant that listens and reads the screen. It answers the user and does not act.",
        tier_basis=BASIS_VENDOR,
        tier_ruling="reviewer accepted as provisional, 2026-12-02",
        tier_claims=("R20",),
        tier_provisional=True,
        tier_provisional_reason="row is PARTLY: vendor site only, no permission documentation",
        flags=("listens-and-reads-screen",),
    ),
    RegistryEntry(
        slug="codexbar",
        name="CodexBar",
        install_kind="app",
        bundle_ids=("com.steipete.codexbar",),
        tier=TIER_AI_APP,
        tier_reason="Runs no tools. By its README it reuses other tools' sessions: OAuth, API keys, cookies, files.",
        tier_basis=BASIS_VENDOR,
        tier_ruling="reviewer accepted ai_app with flags, 2026-12-02",
        tier_claims=("R18",),
        flags=("reads-other-agents-credentials",),
        team_id="Y5PE65HELJ",
        publisher=PUBLISHER_VERIFIED,
        publisher_source=_CODEXBAR_TEAM_SOURCE,
    ),
    RegistryEntry(
        # AG1: the installer's default binary. ~/.gemini is shared with Gemini CLI and anchors nothing. The
        # Antigravity app and IDE stay out of version 1: no Team ID or bundle ID has been read from a signature.
        slug="antigravity-cli",
        name="Antigravity CLI",
        install_kind="native-program",
        paths=("{home}/.local/bin/agy",),
        tier=TIER_AGENT,
        tier_reason="Runs terminal commands; always-proceed runs them without prompting, and allow rules can too.",
        tier_basis=BASIS_VENDOR,
        tier_claims=("AG3", "AG4"),
        ocsf_type_id=OCSF_NATIVE,
        features=("transcripts",),
        remote_relay="yes",
        remote_relay_claims=("RL6",),
        remote_relay_strength="likely",
    ),
    RegistryEntry(
        # Owner ruling 2026-12-07: xAI's grok CLI, discovery only for now. No claims row names where the program is
        # installed (docs.x.ai/build redirected to a host that did not resolve, 2026-12-09). The config file claims C6
        # names is evidence of use, not of an install (Codex's review of #116): a helper path, so discovery says
        # installed unknown, never installed. The alias keeps the sweep out of ~/.grok.
        slug="grok-build",
        name="Grok Build terminal",
        install_kind="native-program",
        helper_paths=("{home}/.grok/config.toml",),
        extra_aliases=("grok",),
        tier=TIER_AGENT,
        tier_reason="xAI's coding agent CLI; its config sets permission modes, rules and sandbox profiles.",
        tier_basis=BASIS_NOT_READ,
        tier_ruling="owner ruled a separate entry, 2026-12-07",
        tier_claims=("C6",),
        tier_provisional=True,
        tier_provisional_reason="discovery only; install path and permission docs not read",
        ocsf_type_id=OCSF_NATIVE,
        remote_relay="yes",
        remote_relay_claims=("RL5",),
    ),
)
"""Discovery walks this table, in this order."""


KNOWN_SERVER_NAMES = frozenset(name for entry in KNOWN_AGENTS for name in entry.bundled_servers)
"""Every tool-server name a known vendor's app bundles: real names allowed under default disclosure."""

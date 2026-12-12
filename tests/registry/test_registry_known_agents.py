"""The table of agents and AI-enabled apps that discovery reads.

Team IDs. Each was read on 2026-12-02 from a signed install. One is
"verified" only when a page published by the vendor, outside the app, states
it; the others are "not confirmed". Sources are the URLs in VERIFIED.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from vigil.registry import KNOWN_AGENTS, RegistryEntry

CLAIMS = Path(__file__).resolve().parents[2] / "docs" / "claims.md"

OPENAI_SOURCE = (
    "https://help.openai.com/en/articles/20001159-how-to-add-openai-apps-to-your-macos-application-allowlist"
)
CODEXBAR_SOURCE = (
    "https://raw.githubusercontent.com/steipete/CodexBar/"
    "6f59667e12c2c297bacd5b76295a2e6a2a2340e5/Scripts/sign-and-notarize.sh"
)

IDS = [
    "claude-code",
    "claude-desktop",
    "chatgpt-desktop",
    "codex-cli",
    "cursor",
    "openclaw",
    "ollama",
    "gemini-cli",
    "claude-in-chrome",
    "sculptor",
    "cluely",
    "codexbar",
    "antigravity-cli",
    "grok-build",
]

# Every claims row a tier here cites, with the verdict docs/claims.md gives it.
CLAIM_VERDICTS = {
    "K6": "CONFIRMED",
    "R5": "DIRECT",
    "D1": "CONFIRMED",
    "D5": "CONFIRMED",
    "D6": "CONFIRMED",
    "H1": "REFUTED for the desktop app",
    "H7": "CONFIRMED",
    "X4": "CONFIRMED",
    "X17": "NEW",
    "C1": "CONFIRMED",
    "C6": "CANNOT CONFIRM",
    "R17": "DIRECT",
    "G5": "CONFIRMED",
    "G6": "CONFIRMED",
    "R18": "DIRECT",
    "R19": "PARTLY",
    "R20": "PARTLY",
    "AG3": "CONFIRMED",
    "AG4": "CONFIRMED",
}
WEAK_VERDICTS = (
    "PARTLY",
    "NOT READ",
    "CANNOT CONFIRM",
    "not reproduced here",
    "lead",
    "OBSERVED",
    "CONFIRMED, in part",
)
ANCHORS = 23

TEAM_IDS = {
    "claude-code": "Q6L2SF6YDW",
    "claude-desktop": "Q6L2SF6YDW",
    "chatgpt-desktop": "2DC432GLL2",
    "codex-cli": "2DC432GLL2",
    "cursor": "VDXQ22DGB9",
    "ollama": "3MU9H2V9Y9",
    "sculptor": "LDDYAR29MP",
    "codexbar": "Y5PE65HELJ",
}
VERIFIED = {"chatgpt-desktop": OPENAI_SOURCE, "codex-cli": OPENAI_SOURCE, "codexbar": CODEXBAR_SOURCE}


def by_slug() -> dict[str, RegistryEntry]:
    return {e.slug: e for e in KNOWN_AGENTS}


def claims_row(claim: str) -> str:
    for line in CLAIMS.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"| {claim} |"):
            return line
    raise AssertionError(f"{claim} is not a row in docs/claims.md")


def weak(claim: str) -> bool:
    return any(word in CLAIM_VERDICTS[claim] for word in WEAK_VERDICTS)


@pytest.mark.happy
def test_known_agents_ids_in_table_order():
    assert [e.slug for e in KNOWN_AGENTS] == IDS


@pytest.mark.unhappy
def test_known_agents_ids_and_aliases_are_unique():
    every = [i for e in KNOWN_AGENTS for i in (e.slug, *e.aliases)]
    assert sorted({i for i in every if every.count(i) > 1}) == []


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "field", ["bundle_ids", "paths", "helper_paths", "bundle_helpers", "launchd_labels", "extension_ids"]
)
def test_known_agents_claim_no_anchor_twice(field):
    values = [v for e in KNOWN_AGENTS for v in getattr(e, field)]
    assert sorted({v for v in values if values.count(v) > 1}) == []


@pytest.mark.happy
def test_known_agents_anchor_count():
    """The old table had 31; asset sources and session types fed the old database and are left behind."""
    fields = ("bundle_ids", "paths", "helper_paths", "bundle_helpers", "launchd_labels", "extension_ids")
    assert sum(len(getattr(e, f)) for e in KNOWN_AGENTS for f in fields) == ANCHORS


@pytest.mark.unhappy
def test_known_agents_has_no_entry_for_vigil():
    """INV-E: Vigil does not report itself."""
    for entry in KNOWN_AGENTS:
        text = " ".join((entry.slug, entry.name, *entry.aliases, *entry.paths, *entry.launchd_labels)).lower()
        assert "vigil" not in text, entry.slug


@pytest.mark.happy
def test_known_agents_tiers():
    tiers = {e.slug: e.tier for e in KNOWN_AGENTS}
    assert {s for s, t in tiers.items() if t == "ai_app"} == {"ollama", "cluely", "codexbar"}
    assert {s for s, t in tiers.items() if t == "agent"} == set(IDS) - {"ollama", "cluely", "codexbar"}


@pytest.mark.happy
def test_known_agents_flags():
    assert {e.slug: e.flags for e in KNOWN_AGENTS if e.flags} == {
        "ollama": ("serves-models",),
        "sculptor": ("runs-agents-in-containers",),
        "cluely": ("listens-and-reads-screen",),
        "codexbar": ("reads-other-agents-credentials",),
    }


@pytest.mark.happy
@pytest.mark.parametrize("claim", sorted(CLAIM_VERDICTS))
def test_known_agents_claim_verdicts_are_the_ones_in_the_claims_file(claim):
    assert CLAIM_VERDICTS[claim] in claims_row(claim)


@pytest.mark.unhappy
def test_known_agents_cite_only_rows_with_a_verdict_and_none_refuted():
    for entry in KNOWN_AGENTS:
        for claim in entry.tier_claims:
            assert claim in CLAIM_VERDICTS, (entry.slug, claim)
            assert not CLAIM_VERDICTS[claim].startswith("REFUTED"), (entry.slug, claim)


@pytest.mark.unhappy
@pytest.mark.parametrize("entry", KNOWN_AGENTS, ids=lambda e: e.slug)
def test_known_agents_weak_or_missing_row_means_provisional(entry):
    assert entry.tier_provisional is (not entry.tier_claims or any(weak(c) for c in entry.tier_claims))


@pytest.mark.happy
def test_known_agents_provisional_and_rulings():
    assert {e.slug for e in KNOWN_AGENTS if e.tier_provisional} == {"ollama", "sculptor", "cluely", "grok-build"}
    assert {e.slug: e.tier_ruling for e in KNOWN_AGENTS if e.tier_ruling} == {
        "sculptor": "owner ruled agent, 2026-12-02",
        "ollama": "reviewer accepted ai_app with flags, 2026-12-02",
        "codexbar": "reviewer accepted ai_app with flags, 2026-12-02",
        "cluely": "reviewer accepted as provisional, 2026-12-02",
        "grok-build": "owner ruled a separate entry, 2026-12-07",
    }


@pytest.mark.unhappy
def test_known_agents_describe_no_test_machine():
    for entry in KNOWN_AGENTS:
        text = " ".join((entry.tier_reason, entry.tier_provisional_reason, entry.publisher_note)).lower()
        assert "installed here" not in text and "this machine" not in text, entry.slug


@pytest.mark.happy
def test_known_agents_team_ids_and_verified_sources():
    entries = by_slug()
    assert {s: e.team_id for s, e in entries.items() if e.team_id} == TEAM_IDS
    assert {s: e.publisher_source for s, e in entries.items() if e.publisher == "verified"} == VERIFIED


@pytest.mark.unhappy
def test_known_agents_repository_sources_are_pinned_to_a_commit():
    for entry in KNOWN_AGENTS:
        if "github" in entry.publisher_source or "googlesource" in entry.publisher_source:
            assert re.search(r"/[0-9a-f]{40}/", entry.publisher_source), entry.slug


@pytest.mark.happy
def test_known_agents_cursor_keeps_its_id_after_the_rename():
    """Owner rulings 2026-12-07 and 2026-12-10: slug cursor is Grok Build's desktop app, formerly Cursor (bundle
    com.todesktop.230313mzl4w4u92, ~/.cursor); Grok Build's terminal program is a separate entry. Ids unchanged."""
    cursor = by_slug()["cursor"]
    assert (cursor.name, cursor.extra_aliases) == ("Grok Build desktop (formerly Cursor)", ())
    assert cursor.bundle_ids == ("com.todesktop.230313mzl4w4u92",)


@pytest.mark.happy
def test_known_agents_grok_build_is_xais_grok_cli_found_by_its_config():
    """Discovery only for now: no claims row names the program's install path, so the config file claims C6 names
    stands in as the anchor; the tier is provisional and cites the ruling."""
    grok = by_slug()["grok-build"]
    assert (grok.name, grok.install_kind, grok.paths) == ("Grok Build terminal", "native-program", ())
    # A config file is evidence of use, not of an install (Codex's review of #116): a helper path, never an install.
    assert grok.helper_paths == ("{home}/.grok/config.toml",)
    assert grok.extra_aliases == ("grok",) and grok.tier_provisional and grok.features == ()


@pytest.mark.happy
def test_known_agents_ocsf_and_default_bind():
    assert {e.slug for e in KNOWN_AGENTS if e.ocsf_type_id == 1} == {
        "claude-code",
        "claude-desktop",
        "chatgpt-desktop",
        "codex-cli",
        "cursor",
        "gemini-cli",
        "claude-in-chrome",
        "antigravity-cli",
        "grok-build",
    }
    assert {e.slug: e.default_bind for e in KNOWN_AGENTS if e.default_bind} == {
        "ollama": ((11434, "this-machine-only"),),
        "openclaw": ((18789, "this-machine-only"),),
    }


@pytest.mark.happy
def test_known_agents_interpreter_hosted():
    assert {e.slug for e in KNOWN_AGENTS if e.interpreter_hosted} == {"codex-cli", "openclaw", "gemini-cli"}


@pytest.mark.happy
def test_known_agents_register_the_antigravity_cli_on_its_documented_binary_only():
    """AG1: the installer's default binary. ~/.gemini is shared with Gemini CLI and anchors nothing; the app and
    the IDE stay out of version 1 until a signature is read."""
    entry = by_slug()["antigravity-cli"]
    assert entry.paths == ("{home}/.local/bin/agy",) and not entry.bundle_ids and not entry.team_id
    assert entry.tier_claims == ("AG3", "AG4") and not entry.tier_provisional
    assert not any(".gemini" in p for e in KNOWN_AGENTS for p in (*e.paths, *e.helper_paths))
    assert not {"antigravity-app", "antigravity-ide"} & set(by_slug())


@pytest.mark.happy
def test_known_agents_count_observed_and_partly_confirmed_rows_as_weak():
    """Owner, 2026-12-04: a row read only on disk, or confirmed in part, makes a tier that cites it provisional."""
    for verdict in ("OBSERVED on disk; UNDOCUMENTED by the vendor", "CONFIRMED, in part"):
        assert any(word in verdict for word in WEAK_VERDICTS)
    assert not any(word in "CONFIRMED" for word in WEAK_VERDICTS)


@pytest.mark.happy
def test_known_agents_known_server_names_are_every_bundled_server_name():
    """KNOWN_SERVER_NAMES is the union of the entries' bundled server names: none read from a signed app yet."""
    from vigil.registry import KNOWN_SERVER_NAMES

    assert frozenset(n for e in KNOWN_AGENTS for n in e.bundled_servers) == KNOWN_SERVER_NAMES == frozenset()


@pytest.mark.happy
def test_known_agents_claude_code_declares_the_features_its_landed_readers_fill():
    """The rules, modes and transcripts readers fill agent-settings, bypass-mode, projects and transcripts."""
    assert by_slug()["claude-code"].features == ("agent-settings", "bypass-mode", "projects", "transcripts")
    with_readers = {"claude-code", "codex-cli", "chatgpt-desktop", "antigravity-cli", "cursor"}
    with_readers |= {"claude-desktop", "openclaw", "sculptor", "claude-in-chrome"}  # activity readers, PLAN item 3
    assert all(not e.features for e in KNOWN_AGENTS if e.slug not in with_readers)


# --- Features matching each product's readers (owner, 2026-12-04).
@pytest.mark.happy
@pytest.mark.parametrize(
    ("slug", "features"),
    [
        ("claude-code", {"agent-settings", "bypass-mode", "projects", "transcripts"}),
        (
            "codex-cli",
            {
                "agent-settings",
                "bypass-mode",
                "projects",
                "shared-settings",
                "trusted-projects",
                "credentials-in-settings",
                "tool-servers",
            },
        ),
        (
            "chatgpt-desktop",
            {
                "agent-settings",
                "bypass-mode",
                "projects",
                "shared-settings",
                "trusted-projects",
                "credentials-in-settings",
                "tool-servers",
            },
        ),
        ("antigravity-cli", {"transcripts"}),
        # PLAN item 3: activity readers, so active_days is written for each (as unknown, with its reason, if need be).
        ("claude-desktop", {"transcripts"}),
        ("openclaw", {"transcripts"}),
        ("sculptor", {"transcripts"}),
        ("claude-in-chrome", {"transcripts"}),
        (
            "cursor",
            {
                "transcripts",
                "agent-settings",
                "bypass-mode",
                "projects",
                "single-mode",
                "hooks",
                "tool-servers",
                "credentials-in-settings",
            },
        ),
    ],
)
def test_known_agents_declare_the_features_their_readers_produce(slug: str, features: set[str]) -> None:
    """Codex CLI, ChatGPT Desktop, Antigravity CLI and Grok Build declare the features of their readers."""
    from vigil.registry import KNOWN_AGENTS

    entry = next(entry for entry in KNOWN_AGENTS if entry.slug == slug)
    assert set(entry.features) == features


# The claims rows a relay statement cites, with the verdict docs/claims.md gives each (draft rows RL1 to RL7).
RELAY_VERDICTS = {
    "RL1": "DIRECT",
    "RL2": "DIRECT",
    "RL3": "DIRECT",
    "RL4": "DIRECT",
    "RL5": "DIRECT",
    "RL6": "DIRECT",
    "RL7": "DIRECT",
}


@pytest.mark.happy
@pytest.mark.parametrize("claim", sorted(RELAY_VERDICTS))
def test_known_agents_relay_claims_are_rows_in_the_claims_file(claim):
    assert RELAY_VERDICTS[claim] in claims_row(claim)


@pytest.mark.unhappy
@pytest.mark.parametrize("entry", KNOWN_AGENTS, ids=lambda e: e.slug)
def test_known_agents_relay_statements_cite_only_direct_rows(entry):
    """A yes or no rests on a page read directly; a relayed or weak row is no basis for it."""
    for claim in entry.remote_relay_claims:
        assert RELAY_VERDICTS.get(claim) == "DIRECT", (entry.slug, claim)


@pytest.mark.happy
def test_known_agents_relay_statements():
    assert {e.slug: (e.remote_relay, e.remote_relay_claims) for e in KNOWN_AGENTS if e.remote_relay} == {
        "claude-code": ("yes", ("RL1",)),
        "claude-in-chrome": ("yes", ("RL2",)),
        "codex-cli": ("yes", ("RL3",)),
        "chatgpt-desktop": ("yes", ("RL3",)),
        "cursor": ("yes", ("RL4",)),
        "grok-build": ("yes", ("RL5",)),
        "antigravity-cli": ("yes", ("RL6",)),
        "openclaw": ("yes", ("RL7",)),
    }
    # RL6 infers the operator, so Antigravity CLI's answer is likely (owner, 2026-12-10); the rest are exact.
    assert {e.slug for e in KNOWN_AGENTS if e.remote_relay_strength == "likely"} == {"antigravity-cli"}

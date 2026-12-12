"""The registry entry type: every rule it enforces on its own data."""

from __future__ import annotations

import pytest

from vigil import registry
from vigil.registry import RegistryEntry

VALID = {
    "slug": "example-agent",
    "name": "Example Agent",
    "install_kind": "app",
    "tier": "agent",
    "tier_reason": "Runs commands with the user's permissions.",
    "tier_basis": "vendor-documentation",
    "tier_claims": ("K6",),
    "bundle_ids": ("com.example.agent",),
}


def make(**changes) -> RegistryEntry:
    return RegistryEntry(**{**VALID, **changes})


class TestVocabularies:
    @pytest.mark.happy
    def test_vocabularies_match_the_record_format(self):
        assert registry.TIERS == ("agent", "ai_app")
        assert registry.TIER_BASES == (
            "vendor-documentation",
            "install-observation",
            "not-read-from-vendor-documentation",
        )
        assert registry.INSTALL_KINDS == (
            "app",
            "native-program",
            "package",
            "browser-extension",
            "editor-extension",
            "built-in-feature",
        )
        assert registry.BIND_VALUES == ("every-interface", "this-machine-only")
        assert registry.OCSF_TYPE_IDS == (0, 1, 99)
        assert registry.PUBLISHERS == ("verified", "not confirmed")

    @pytest.mark.happy
    def test_flags_are_the_four_in_the_record_format(self):
        """Closing edit 5 struck the two flags that were facts about one machine."""
        assert registry.FLAGS == (
            "serves-models",
            "reads-other-agents-credentials",
            "listens-and-reads-screen",
            "runs-agents-in-containers",
        )

    @pytest.mark.happy
    def test_features_are_the_record_formats_registry_feature_keys(self):
        """The registry may declare every key of the record format's "Registry features" table, in its order."""
        from tests.record import spec

        assert registry.FEATURES == tuple(spec.registry_features())

    @pytest.mark.happy
    def test_feature_fields_are_the_record_formats_rows(self):
        """Each feature key brings in exactly the fields its row of "Registry features" names."""
        from tests.record import spec

        assert dict(registry.FEATURE_FIELDS) == {key: tuple(fields) for key, fields in spec.registry_features().items()}


class TestRegistryEntry:
    @pytest.mark.happy
    def test_registry_entry_valid_minimal(self):
        entry = make()
        assert entry.flags == () and entry.features == () and entry.team_id == ""
        assert entry.tier_provisional is False and entry.ocsf_type_id == 0 and entry.default_bind == ()

    @pytest.mark.happy
    def test_registry_entry_with_every_optional_field(self):
        entry = make(
            tier="ai_app",
            tier_claims=("R19",),
            tier_provisional=True,
            tier_provisional_reason="row is PARTLY",
            tier_ruling="owner ruled agent, 2026-12-02",
            flags=("serves-models",),
            features=("signed-program", "last-opened"),
            team_id="ABCDE12345",
            publisher="verified",
            publisher_source="https://example.com/team-id",
            publisher_note="Stated on the vendor's page.",
            default_bind=((11434, "this-machine-only"),),
        )
        assert entry.publisher == "verified"

    @pytest.mark.happy
    def test_registry_entry_without_claims_is_provisional(self):
        assert make(tier_claims=(), tier_provisional=True, tier_provisional_reason="no claims row").tier_provisional

    @pytest.mark.happy
    def test_registry_entry_team_id_not_confirmed_has_no_source(self):
        assert make(team_id="ABCDE12345", publisher="not confirmed").publisher_source == ""

    @pytest.mark.happy
    def test_registry_entry_only_vendor_documentation_may_quote(self):
        assert '"' in make(tier_reason='Vendor: "runs agents".').tier_reason

    @pytest.mark.happy
    @pytest.mark.parametrize("relay", ["yes", "no"])
    def test_registry_entry_records_a_vendor_relay_statement_with_its_claims_row(self, relay):
        entry = make(remote_relay=relay, remote_relay_claims=("RL1",))
        assert (entry.remote_relay, entry.remote_relay_claims) == (relay, ("RL1",))

    @pytest.mark.happy
    def test_registry_entry_without_a_vendor_relay_statement_leaves_it_empty(self):
        assert (make().remote_relay, make().remote_relay_claims, make().remote_relay_strength) == ("", (), "exact")

    @pytest.mark.happy
    def test_registry_entry_relay_statement_resting_on_an_inference_is_likely(self):
        entry = make(remote_relay="yes", remote_relay_claims=("RL6",), remote_relay_strength="likely")
        assert entry.remote_relay_strength == "likely"

    @pytest.mark.happy
    def test_registry_entry_is_frozen(self):
        with pytest.raises(AttributeError):
            make().tier = "ai_app"  # type: ignore[misc]

    @pytest.mark.unhappy
    @pytest.mark.parametrize(
        ("changes", "message"),
        [
            ({"slug": "Example"}, "slug"),
            ({"slug": "x"}, "slug"),
            ({"slug": "app:com.example"}, "slug"),
            ({"name": ""}, "name"),
            ({"name": "x" * 121}, "name"),
            ({"install_kind": "cli"}, "install_kind"),
            ({"tier": ""}, "tier"),
            ({"tier": "tool"}, "tier"),
            ({"tier_reason": " "}, "tier_reason"),
            ({"tier_reason": "x" * 201}, "tier_reason"),
            ({"tier_basis": "hearsay"}, "tier_basis"),
            ({"tier_claims": ("k6",)}, "claim"),
            ({"tier_claims": ("ABC1",)}, "claim"),
            ({"tier_claims": ("AG100",)}, "claim"),
            ({"tier_claims": ("K6", "K6")}, "claim"),
            ({"tier_claims": "K6"}, "claim"),
            ({"tier_claims": ()}, "provisional"),
            ({"tier_provisional": True}, "provisional"),
            ({"tier_provisional_reason": "weak"}, "provisional"),
            ({"tier_provisional": True, "tier_provisional_reason": "x" * 81}, "provisional"),
            ({"tier_ruling": "owner ruled agent"}, "ruling"),
            ({"tier_ruling": "Owner ruled agent, 2026-12-02"}, "ruling"),
            ({"flags": ("holds-accessibility",)}, "flags"),
            ({"flags": ("serves-models", "serves-models")}, "flags"),
            ({"features": ("telemetry",)}, "features"),
            ({"features": ("last-opened", "last-opened")}, "features"),
            ({"team_id": "abcde12345", "publisher": "not confirmed"}, "team_id"),
            ({"team_id": "ABCDE1234", "publisher": "not confirmed"}, "team_id"),
            ({"team_id": "ABCDE12345"}, "publisher"),
            ({"team_id": "ABCDE12345", "publisher": "trusted"}, "publisher"),
            ({"team_id": "ABCDE12345", "publisher": "verified"}, "publisher_source"),
            ({"team_id": "ABCDE12345", "publisher": "verified", "publisher_source": "http://x"}, "publisher_source"),
            ({"team_id": "ABCDE12345", "publisher": "verified", "publisher_source": "https://"}, "publisher_source"),
            (
                {"team_id": "ABCDE12345", "publisher": "verified", "publisher_source": "https:///team-id"},
                "publisher_source",
            ),
            (
                {"team_id": "ABCDE12345", "publisher": "verified", "publisher_source": "https://example"},
                "publisher_source",
            ),
            (
                {"team_id": "ABCDE12345", "publisher": "verified", "publisher_source": "https:// example.com/x"},
                "publisher_source",
            ),
            (
                {"team_id": "ABCDE12345", "publisher": "verified", "publisher_source": "https://example.com/a b"},
                "publisher_source",
            ),
            ({"team_id": "ABCDE12345", "publisher": "not confirmed", "publisher_source": "https://x"}, "source"),
            ({"publisher": "not confirmed"}, "team_id"),
            ({"publisher_source": "https://example.com"}, "team_id"),
            ({"publisher_note": "a note"}, "team_id"),
            ({"team_id": "ABCDE12345", "publisher": "not confirmed", "publisher_note": "x" * 301}, "publisher_note"),
            ({"ocsf_type_id": 2}, "ocsf"),
            ({"ocsf_type_id": True}, "ocsf"),
            ({"ocsf_type_id": 1.0}, "ocsf"),
            ({"ocsf_type_id": "1"}, "ocsf"),
            ({"tier": "ai_app", "ocsf_type_id": 1}, "ocsf"),
            ({"default_bind": ((0, "this-machine-only"),)}, "port"),
            ({"default_bind": ((65536, "this-machine-only"),)}, "port"),
            ({"default_bind": ((True, "this-machine-only"),)}, "port"),
            ({"default_bind": ((80.5, "this-machine-only"),)}, "port"),
            ({"default_bind": ((80.0, "this-machine-only"),)}, "port"),
            ({"default_bind": (("80", "this-machine-only"),)}, "port"),
            ({"default_bind": ((80, "localhost"),)}, "bind"),
            ({"install_kind": "browser-extension"}, "extension"),
            ({"remote_relay": "maybe", "remote_relay_claims": ("RL1",)}, "remote_relay"),
            ({"remote_relay": "unknown", "remote_relay_claims": ("RL1",)}, "remote_relay"),
            ({"remote_relay": "yes"}, "remote_relay_claims"),
            ({"remote_relay": "no"}, "remote_relay_claims"),
            ({"remote_relay_claims": ("RL1",)}, "remote_relay_claims"),
            ({"remote_relay": "yes", "remote_relay_claims": ("rl1",)}, "claim"),
            ({"remote_relay": "yes", "remote_relay_claims": ("RL1", "RL1")}, "claim"),
            ({"remote_relay": "yes", "remote_relay_claims": "RL1"}, "claim"),
            ({"tier": "ai_app", "remote_relay": "yes", "remote_relay_claims": ("RL1",)}, "agent"),
            ({"remote_relay": "yes", "remote_relay_claims": ("RL1",), "remote_relay_strength": "verified"}, "strength"),
            ({"remote_relay": "yes", "remote_relay_claims": ("RL1",), "remote_relay_strength": "unknown"}, "strength"),
            ({"remote_relay_strength": "likely"}, "strength"),
            ({"bundle_ids": ()}, "anchor"),
            ({"tier_basis": "install-observation", "tier_reason": 'Says "hello".'}, "quote"),
            ({"tier_basis": "install-observation", "tier_reason": "Says “hello”."}, "quote"),
            ({"extra_aliases": ("Grok Build",)}, "alias"),
        ],
    )
    def test_registry_entry_refuses_invalid_data(self, changes, message):
        with pytest.raises(ValueError, match=message):
            make(**changes)


class TestAliases:
    @pytest.mark.happy
    def test_aliases_are_derived_ids_then_extra_aliases(self):
        entry = make(launchd_labels=("com.example.agent",), extra_aliases=("example-renamed",))
        assert entry.aliases == ("app:com.example.agent", "launchd:com.example.agent", "example-renamed")

    @pytest.mark.unhappy
    def test_aliases_never_include_the_slug_or_paths(self):
        entry = make(paths=("{home}/.example/*",), bundle_ids=())
        assert entry.aliases == ()
        assert entry.slug not in make().aliases


@pytest.mark.happy
def test_registry_entry_cites_a_claim_with_a_two_letter_prefix():
    """Claims sections with two-letter ids, such as Antigravity's AG rows, can be cited."""
    assert make(tier_claims=("AG3", "AG10")).tier_claims == ("AG3", "AG10")


@pytest.mark.happy
def test_registry_entry_lists_the_server_names_its_app_bundles():
    """Owner, 2026-12-04: a name that ships inside a registry vendor's app passes under default disclosure."""
    assert make(bundled_servers=("example-repl", "example.computer_use")).bundled_servers == (
        "example-repl",
        "example.computer_use",
    )


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "names",
    [("Example-Repl",), ("",), ("x" * 65,), ("a b",), ("example-repl", "example-repl"), "example-repl", (7,)],
    ids=["capitals", "empty", "too-long", "space", "repeat", "text", "number"],
)
def test_registry_entry_refuses_a_bundled_server_name_that_is_not_a_plain_name(names):
    with pytest.raises(ValueError, match="bundled_servers"):
        make(bundled_servers=names)


@pytest.mark.happy
def test_registry_entry_accepts_helper_paths_as_the_only_anchor() -> None:
    """An entry whose program path no claims row names may anchor on evidence of use alone (a config file as a helper
    path): discovery then says installed unknown, never installed."""
    from vigil.registry.entry import RegistryEntry

    entry = RegistryEntry(
        slug="example-cli",
        name="Example CLI",
        install_kind="native-program",
        tier="agent",
        tier_reason="Example.",
        tier_basis="install-observation",
        tier_provisional=True,
        tier_provisional_reason="example",
        helper_paths=("{home}/.example/config.toml",),
    )
    assert entry.paths == () and entry.helper_paths

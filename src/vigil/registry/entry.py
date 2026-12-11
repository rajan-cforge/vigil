"""One known agent or AI-enabled app, and the rules its data must meet."""

from __future__ import annotations

import re
from dataclasses import dataclass

from vigil.registry.vocab import (
    BASIS_VENDOR,
    BIND_VALUES,
    FEATURES,
    FLAGS,
    INSTALL_KINDS,
    OCSF_TYPE_IDS,
    OCSF_UNKNOWN,
    PUBLISHER_VERIFIED,
    PUBLISHERS,
    TIER_AGENT,
    TIER_AI_APP,
    TIER_BASES,
    TIERS,
)

_ID = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
_CLAIM = re.compile(r"[A-Z]{1,2}[0-9]{1,2}")
_RULING = re.compile(r"[a-z_ ]{5,60}, \d{4}-\d{2}-\d{2}")
_TEAM_ID = re.compile(r"[A-Z0-9]{10}")
_SERVER_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_HTTPS_URL = re.compile(r"https://[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(/\S*)?")
_QUOTES = ('"', "“", "”")
_RELAY_VALUES = ("", "yes", "no")
_RELAY_STRENGTHS = ("exact", "likely")


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _closed_list(values: tuple[str, ...], allowed: tuple[str, ...], name: str) -> None:
    _require(set(values) <= set(allowed), f"{name} must come from {allowed}")
    _require(len(values) == len(set(values)), f"{name} must not repeat a value")


@dataclass(frozen=True)
class RegistryEntry:
    """A known product: its tier and what that rests on, its anchors, flags and features."""

    slug: str
    """The registry id. Fixed for good: a vendor rename changes ``name`` and adds an alias."""
    name: str
    install_kind: str
    tier: str
    tier_reason: str
    tier_basis: str
    tier_claims: tuple[str, ...] = ()
    """Row ids in docs/claims.md that the tier rests on."""
    tier_provisional: bool = False
    """True when no row is cited, or a cited row is weak. A ruling never clears it."""
    tier_provisional_reason: str = ""
    tier_ruling: str = ""
    """A ruling on the tier, as a short phrase and a date."""
    flags: tuple[str, ...] = ()
    features: tuple[str, ...] = ()
    """Registry feature keys: which optional record fields this product has."""
    bundle_ids: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    """Glob templates over {home}, {apps} and {brew}. A match means installed, and is a process anchor."""
    helper_paths: tuple[str, ...] = ()
    """Glob templates for helper executables outside the main install."""
    bundle_helpers: tuple[str, ...] = ()
    """Globs relative to the app bundle for helpers worth naming."""
    launchd_labels: tuple[str, ...] = ()
    extension_ids: tuple[str, ...] = ()
    extra_aliases: tuple[str, ...] = ()
    bundled_servers: tuple[str, ...] = ()
    """Tool-server names shipped inside this vendor's app; real names by default (owner, 2026-12-04)."""
    interpreter_hosted: bool = False
    """The product is a script run by a generic interpreter such as node, not its own executable."""
    team_id: str = ""
    """Apple Team ID, read from a validly signed install. Never typed from memory."""
    publisher: str = ""
    """``verified`` or ``not confirmed`` when ``team_id`` is set; empty otherwise."""
    publisher_source: str = ""
    """For ``verified``: the vendor's own page that states the Team ID; a repository file at a commit."""
    publisher_note: str = ""
    ocsf_type_id: int = OCSF_UNKNOWN
    """OCSF ``ai_agent.type_id``: 1 Native, 0 Unknown, 99 a known framework OCSF does not list."""
    default_bind: tuple[tuple[int, str], ...] = ()
    """(port, bind) the vendor documents as the default, for products that listen."""
    remote_relay: str = ""
    """``yes`` or ``no`` where the vendor's own documentation says whether a vendor cloud relay carries messages
    between this agent and a client off the Mac; empty where no vendor page says either way."""
    remote_relay_claims: tuple[str, ...] = ()
    """Row ids in docs/claims.md that ``remote_relay`` rests on."""
    remote_relay_strength: str = "exact"
    """``likely`` where a cited row infers part of the statement, such as who runs the relay; ``exact`` otherwise."""

    def __post_init__(self) -> None:
        _require(bool(_ID.fullmatch(self.slug)), "slug must be a registry id")
        _require(0 < len(self.name) <= 120, "name must be 1 to 120 characters")
        _require(self.install_kind in INSTALL_KINDS, f"install_kind must be one of {INSTALL_KINDS}")
        _require(all(_ID.fullmatch(a) for a in self.extra_aliases), "an extra alias must be a registry id")
        # Helper paths count too: an entry whose program path no claims row names may anchor on evidence of use
        # alone, which discovery reports as installed unknown, never installed.
        anchors = self.bundle_ids or self.paths or self.extension_ids or self.launchd_labels or self.helper_paths
        _require(bool(anchors), "an entry needs at least one anchor")
        if self.install_kind == "browser-extension":
            _require(bool(self.extension_ids), "a browser-extension entry needs an extension id")
        self._check_tier()
        servers = self.bundled_servers
        plain = isinstance(servers, tuple) and all(isinstance(n, str) and _SERVER_NAME.fullmatch(n) for n in servers)
        _require(plain and len(servers) == len(set(servers)), "bundled_servers must be plain names without repeats")
        _closed_list(self.flags, FLAGS, "flags")
        _closed_list(self.features, FEATURES, "features")
        self._check_publisher()
        _require(_is_int(self.ocsf_type_id), "ocsf_type_id must be an integer")
        _require(self.ocsf_type_id in OCSF_TYPE_IDS, f"ocsf_type_id must be one of {OCSF_TYPE_IDS}")
        if self.tier == TIER_AI_APP:
            _require(self.ocsf_type_id == OCSF_UNKNOWN, "an ai_app has ocsf_type_id 0")
        for port, bound in self.default_bind:
            _require(_is_int(port), "port must be an integer")
            _require(0 < port < 65536, "port must be 1 to 65535")
            _require(bound in BIND_VALUES, f"bind must be one of {BIND_VALUES}")
        self._check_relay()

    def _check_tier(self) -> None:
        _require(self.tier in TIERS, f"tier must be one of {TIERS}")
        _require(0 < len(self.tier_reason.strip()) <= 200, "tier_reason must be 1 to 200 characters")
        _require(self.tier_basis in TIER_BASES, f"tier_basis must be one of {TIER_BASES}")
        if self.tier_basis != BASIS_VENDOR:
            _require(not any(q in self.tier_reason for q in _QUOTES), "only vendor documentation may be in quotes")
        claims = self.tier_claims
        _require(isinstance(claims, tuple), "tier_claims must be a tuple of claim ids")
        _require(
            all(_CLAIM.fullmatch(c) for c in claims), "a claim id is one or two capital letters and one or two digits"
        )
        _require(len(claims) == len(set(claims)), "a claim must not be cited twice")
        if not claims:
            _require(self.tier_provisional, "a tier that cites no claims row is provisional")
        if self.tier_provisional:
            _require(0 < len(self.tier_provisional_reason) <= 80, "a provisional tier says why in 1 to 80 characters")
        else:
            _require(not self.tier_provisional_reason, "only a provisional tier has a provisional reason")
        if self.tier_ruling:
            _require(bool(_RULING.fullmatch(self.tier_ruling)), "a tier ruling is a short phrase and a date")

    def _check_relay(self) -> None:
        _require(self.remote_relay in _RELAY_VALUES, f"remote_relay must be one of {_RELAY_VALUES}")
        claims = self.remote_relay_claims
        _require(isinstance(claims, tuple), "remote_relay_claims must be a tuple of claim ids")
        _require(all(_CLAIM.fullmatch(c) for c in claims), "a remote_relay claim id is a claims row id")
        _require(len(claims) == len(set(claims)), "a remote_relay claim must not be cited twice")
        _require(
            self.remote_relay_strength in _RELAY_STRENGTHS, f"remote_relay_strength must be one of {_RELAY_STRENGTHS}"
        )
        if not self.remote_relay:
            _require(not claims, "remote_relay_claims need a remote_relay statement")
            _require(self.remote_relay_strength == "exact", "remote_relay_strength needs a remote_relay statement")
            return
        _require(bool(claims), "a remote_relay statement needs remote_relay_claims")
        _require(self.tier == TIER_AGENT, "remote_relay is recorded only on an agent entry")

    def _check_publisher(self) -> None:
        if not self.team_id:
            unset = not (self.publisher or self.publisher_source or self.publisher_note)
            _require(unset, "publisher, its source and note need a team_id")
            return
        _require(bool(_TEAM_ID.fullmatch(self.team_id)), "team_id must be ten capital letters or digits")
        _require(self.publisher in PUBLISHERS, f"publisher must be one of {PUBLISHERS}")
        if self.publisher == PUBLISHER_VERIFIED:
            https = bool(_HTTPS_URL.fullmatch(self.publisher_source))
            _require(https, "a verified publisher needs a full https URL with a host as publisher_source")
        else:
            _require(not self.publisher_source, "only a verified publisher has a source")
        _require(len(self.publisher_note) <= 300, "publisher_note must be at most 300 characters")

    @property
    def aliases(self) -> tuple[str, ...]:
        """Ids this entry would have had before it was registered, then its extra aliases."""
        derived = [f"app:{b}" for b in self.bundle_ids] + [f"launchd:{label}" for label in self.launchd_labels]
        return (*derived, *self.extra_aliases)

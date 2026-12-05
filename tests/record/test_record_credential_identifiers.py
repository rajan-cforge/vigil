"""credentials.in_reach[].identifiers: which credential it is, never the secret (owner, 2026-12-04).

Per kind, a closed set of keys: profile and AWS access key ID, SSH fingerprint, account and host, cluster and
context, registry host and user. Every value has a fixed shape or is a short name with no secret in it. Fixture
identifiers are invented; the access key ID is assembled from a placeholder, not a real key.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from tests.record import spec
from tests.record.conftest import Product
from tests.record.test_record_write import _agent, _lines, _write

KEY_ID = "AKIA" + "EXAMPLE0" * 2  # built here so no key-shaped literal sits in the source
FINGERPRINT = "SHA256:" + "Ab3+" * 10 + "xyz"


def _line(entries: list[dict]) -> dict:
    line = spec.example(1)
    line["credentials"]["in_reach"]["value"] = entries
    return line


def _problems(product: Product, entries: list[dict]) -> list[str]:
    return product.function("validate_line")(json.dumps(_line(entries)))


GOOD = [
    {
        "kind": "aws-long-lived-key",
        "count": 2,
        "protection": "plain-file",
        "identifiers": [{"profile": "default", "access_key_id": KEY_ID}, {"profile": "example-deploy"}],
    },
    {
        "kind": "ssh-private-key",
        "count": 1,
        "protection": "no-passphrase",
        "identifiers": [{"fingerprint": FINGERPRINT, "file": "id_example_ed25519"}],
    },
    {
        "kind": "github-cli-login",
        "count": 1,
        "protection": "system-keychain",
        "identifiers": [{"account": "example-dev", "host": "github.com"}],
    },
    {
        "kind": "kube-context",
        "count": 1,
        "protection": "plain-file",
        "identifiers": [{"cluster": "example-staging", "context": "staging-admin"}],
    },
    {
        "kind": "package-registry-token",
        "count": 1,
        "protection": "plain-file",
        "identifiers": [{"host": "registry.example.org:8443", "account": "ci-bot"}],
    },
    {
        "kind": "gcloud-config",
        "count": 1,
        "protection": "plain-file",
        "identifiers": [{"account": "dev@example.com", "project": "example-project-123456"}],
    },
]


@pytest.mark.happy
def test_validate_line_accepts_credential_identifiers_of_each_kind(product: Product) -> None:
    """Identifiers of the documented keys and shapes, no more than the count, pass."""
    assert _problems(product, copy.deepcopy(GOOD)) == []


def _with(index: int, identifiers: object) -> list[dict]:
    entries = copy.deepcopy(GOOD)
    entries[index]["identifiers"] = identifiers
    return entries


BAD = [
    ("a key the kind does not take", _with(1, [{"profile": "default"}])),
    ("a secret access key in the key ID", _with(0, [{"access_key_id": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}])),
    ("a fingerprint of the wrong shape", _with(1, [{"fingerprint": "MD5:aa:bb"}])),
    ("a token as an account", _with(2, [{"account": "ghp_" + "a1B2" * 9, "host": "github.com"}])),
    ("a long opaque string as a profile", _with(0, [{"profile": "Q2hlY2tPdXRUaGlzVmVyeUxvbmdTZWNyZXRUb2tlbg=="}])),
    ("a lower-case hex key as a profile", _with(0, [{"profile": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"}])),
    ("an upper-case base32 key as a cluster", _with(3, [{"cluster": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"}])),
    ("a uuid as an account", _with(2, [{"account": "3f6c1d0e-1a2b-4c3d-8e4f-5a6b7c8d9e0f", "host": "github.com"}])),
    ("a host with a space", _with(2, [{"account": "example-dev", "host": "git hub.com"}])),
    (
        "an opaque string as a host",
        _with(2, [{"account": "example-dev", "host": "Q2hlY2tPdXRUaGlzVmVyeUxvbmdTZWNyZXQ"}]),
    ),
    ("a host label over 63 characters", _with(2, [{"account": "example-dev", "host": "a-" * 32 + "b.example.com"}])),
    ("more identifiers than the count", _with(1, [{"fingerprint": FINGERPRINT}, {"fingerprint": FINGERPRINT}])),
    ("identifiers that are not a list", _with(1, {"fingerprint": FINGERPRINT})),
    ("an identifier that is not a map", _with(1, ["SHA256"])),
    ("a value that is not text", _with(3, [{"cluster": 7}])),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("label", "entries"), BAD, ids=[label for label, _entries in BAD])
def test_validate_line_rejects_credential_identifiers_off_the_documented_shapes(
    product: Product, label: str, entries: list[dict]
) -> None:
    """Each bad identifier is a problem, and no problem repeats the value."""
    problems = _problems(product, entries)
    assert any(".identifiers" in problem for problem in problems), (label, problems)
    assert not any("ghp_" in problem or "wJalr" in problem or "Q2hl" in problem for problem in problems)


def _agent_with_identifiers() -> tuple[str, dict, dict]:
    uid, entry, fields = _agent(1)
    fields["credentials.in_reach"] = dict(fields["credentials.in_reach"], value=copy.deepcopy(GOOD))
    return uid, entry, fields


@pytest.mark.happy
def test_write_record_writes_credential_identifiers_by_default(product: Product, tmp_path: Path) -> None:
    """Identifiers are on by default."""
    lines = _lines(_write(product, tmp_path, [_agent_with_identifiers()]))
    assert lines[1]["credentials"]["in_reach"]["value"][0]["identifiers"][0]["access_key_id"] == KEY_ID


@pytest.mark.unhappy
@pytest.mark.parametrize("name", ["credential-identifiers", "profile-names", "account-names"])
def test_write_record_leaves_out_credential_identifiers_when_omitted(
    product: Product, tmp_path: Path, name: str
) -> None:
    """credential-identifiers leaves every identifier list out; so do profile-names and account-names, whose
    names the lists carry."""
    lines = _lines(_write(product, tmp_path, [_agent_with_identifiers()], omit=[name]))
    for entry in lines[1]["credentials"]["in_reach"]["value"]:
        assert "identifiers" not in entry
    assert name in lines[1]["disclosure"]["omitted"]


@pytest.mark.happy
def test_identifier_problems_finds_none_in_a_well_formed_entry() -> None:
    """Called directly: an entry with no identifiers, and one with good ones, have no problems."""
    from vigil.record.identifiers import identifier_problems

    assert identifier_problems({"kind": "netrc-entry", "count": 1}) == []
    assert identifier_problems(copy.deepcopy(GOOD[0])) == []


@pytest.mark.unhappy
def test_identifier_problems_names_the_key_never_the_value() -> None:
    """A key outside the kind's set is shown by name when it is a format key, and as * otherwise."""
    from vigil.record.identifiers import identifier_problems

    entry = {"kind": "docker-login", "count": 1, "identifiers": [{"zq-secret-key": "x", "fingerprint": "y"}]}
    assert identifier_problems(entry) == [
        "credentials.in_reach.value[].identifiers[].*: a key the entry's kind does not take",
        "credentials.in_reach.value[].identifiers[].fingerprint: a key the entry's kind does not take",
    ]


# --- The reviewer's P2s on dae5034: real long names pass; only a mixed-alphabet run is secret-shaped.
@pytest.mark.happy
def test_validate_line_accepts_a_gke_style_kube_context(product: Product) -> None:
    """GKE contexts are gke_<project>_<zone>_<cluster>: long runs of lower case, digits, _ and -, and real names."""
    gke = "gke_example-project-123456_us-central1-a_example-production-cluster-01"
    entry = {
        "kind": "kube-context",
        "count": 1,
        "protection": "plain-file",
        "identifiers": [{"cluster": gke, "context": gke}],
    }
    assert _problems(product, [entry]) == []


@pytest.mark.unhappy
def test_validate_line_rejects_an_ssh_key_file_that_is_a_path_or_a_gcloud_key_of_another_kind(
    product: Product,
) -> None:
    """The key file is a file name, not a path; gcloud takes account and project only."""
    problems = _problems(product, _with(1, [{"fingerprint": FINGERPRINT, "file": "~/.ssh/id_example"}]))
    assert any(".identifiers[].file" in problem for problem in problems), problems
    entries = copy.deepcopy(GOOD)
    entries[-1]["identifiers"] = [{"account": "dev@example.com", "host": "example.com"}]
    assert any(".identifiers[].host" in problem for problem in _problems(product, entries))

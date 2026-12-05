"""Fixture-only credential identifier selection and disclosure tests."""

from __future__ import annotations

import json

import pytest


@pytest.mark.happy
def test_aws_identifiers_select_only_profiles_and_well_formed_key_ids():
    from vigil.readers.credentials._identifiers import _aws

    first = "AKIA" + "A" * 16
    second = "ASIA" + "Z" * 16
    secrets = ("invented-static-secret", "invented-session-token", "invented-sso-token")
    source = f"""
[default]
aws_access_key_id={first}
aws_secret_access_key={secrets[0]}

[profile assumed]
aws_access_key_id={second}
aws_session_token={secrets[1]}

[profile interactive]
sso_session=fixture
sso_account_id=123456789012
sso_role_name=FixtureRole

[sso-session fixture]
sso_start_url=https://fixture.invalid
sso_access_token={secrets[2]}

[profile region-only]
region=us-east-2
"""
    entries, malformed = _aws(source, config=True)
    assert not malformed
    assert entries == [
        {"profile": "default", "access_key_id": first},
        {"profile": "assumed", "access_key_id": second},
        {"profile": "interactive"},
    ]
    payload = json.dumps(entries)
    assert all(secret not in payload for secret in secrets)


@pytest.mark.unhappy
@pytest.mark.parametrize("bad", ["invented-wrong-prefix", "AKIA123", "AKIA" + "a" * 16, "AKIA" + "X" * 17])
def test_aws_identifiers_omit_invalid_key_ids_and_keep_a_sibling(bad):
    from vigil.readers.credentials._identifiers import _aws

    valid = "ASIA" + "B" * 16
    entries, malformed = _aws(f"[bad]\naws_access_key_id={bad}\n[good]\naws_access_key_id={valid}", config=False)
    assert malformed
    assert entries == [{"profile": "good", "access_key_id": valid}]
    assert bad not in json.dumps(entries)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "source",
    ["invalid first line", "[bad]\na=1\na=2", "[DEFAULT]\nkey=invented", "[bad profile]\naws_access_key_id=wrong"],
)
def test_aws_identifiers_reject_malformed_input_without_repeating_payload(source):
    from vigil.readers.credentials._identifiers import _aws

    assert _aws(source, config=False) == ([], True)


@pytest.mark.happy
def test_gcloud_identifiers_select_only_email_and_project():
    from vigil.readers.credentials._identifiers import _gcloud

    secrets = ("invented-access-token", "invented-refresh-token", "invented-client-secret")
    source = f"""
[core]
account = fixture-user@example.invalid
project = fixture-project

[auth]
access_token = {secrets[0]}
refresh_token = {secrets[1]}
client_secret = {secrets[2]}
"""
    entries, malformed = _gcloud(source)
    assert not malformed
    assert entries == [{"account": "fixture-user@example.invalid", "project": "fixture-project"}]
    assert all(secret not in json.dumps(entries) for secret in secrets)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("not an ini file", ([], True)),
        ("[core]\naccount=not-an-email", ([], True)),
        ("[core]\nproject=fixture", ([], False)),
        ("[core]\naccount=a@fixture.invalid", ([{"account": "a@fixture.invalid"}], False)),
        ("[core]\naccount=a@fixture.invalid\nproject=bad/secret", ([{"account": "a@fixture.invalid"}], True)),
    ],
)
def test_gcloud_identifiers_report_missing_or_malformed_config(source, expected):
    from vigil.readers.credentials._identifiers import _gcloud

    assert _gcloud(source) == expected


@pytest.mark.happy
def test_registry_identifiers_omit_auth_tokens_userinfo_passwords_and_paths():
    from base64 import b64encode

    from vigil.readers.credentials._identifiers import _docker, _npm, _pypi

    secrets = ("fixture-docker-secret", "fixture-npm-token", "fixture-pypi-password", "fixture-url-password")
    auth = b64encode(f"fixture-user:{secrets[0]}".encode()).decode()
    docker = json.dumps({"auths": {"https://docker.example.invalid/v1": {"auth": auth}}})
    npm = (
        f"//npm.example.invalid/private/:_authToken={secrets[1]}\n//npm.example.invalid/private/:username=fixture-user"
    )
    pypi = (
        "[publish]\n"
        f"repository=https://fixture:{secrets[3]}@pypi.example.invalid/hidden\n"
        f"username=fixture-user\npassword={secrets[2]}\n"
    )
    for reader, source, host in (
        (_docker, docker, "docker.example.invalid"),
        (_npm, npm, "npm.example.invalid"),
        (_pypi, pypi, "pypi.example.invalid"),
    ):
        entries, gaps = reader(source)
        assert entries == [{"host": host, "user": "fixture-user"}]
        assert not gaps
        record_projection = json.dumps(entries)
        assert auth not in record_projection
        assert all(secret not in record_projection for secret in secrets)


@pytest.mark.unhappy
def test_docker_identifiers_treat_external_store_and_wrong_types_as_gaps():
    from vigil.readers.credentials._identifiers import _docker

    entries, malformed = _docker(
        json.dumps(
            {
                "credsStore": "fixture",
                "auths": {
                    "good.example.invalid": {"username": "fixture-user"},
                    "bad.example.invalid": {"auth": "invented"},
                    "helper.example.invalid": {},
                    "wrong.example.invalid": [],
                },
            }
        )
    )
    assert entries == [{"host": "good.example.invalid", "user": "fixture-user"}]
    assert malformed
    for wrong in ('{"auths":false}', "[]", "{invalid", "[" * 1500 + "]" * 1500):
        assert _docker(wrong) == ([], True)


@pytest.mark.unhappy
def test_registry_identifiers_keep_only_hosts_when_account_is_unavailable():
    from vigil.readers.credentials._identifiers import _npm, _pypi

    assert _npm("//registry.npmjs.org/:_authToken=fixture-token") == ([{"host": "registry.npmjs.org"}], True)
    assert _pypi("[pypi]\nusername=__token__\npassword=fixture-token") == ([{"host": "upload.pypi.org"}], True)
    assert _npm("not a valid setting") == ([], True)
    assert _pypi("[testing]\nusername=fixture-user\nrepository=bad host") == ([], True)


@pytest.mark.happy
def test_ssh_identifier_fingerprints_only_the_embedded_public_key():
    from base64 import b64encode
    from hashlib import sha256

    from vigil.readers.credentials._identifiers import _openssh

    def field(value):
        return len(value).to_bytes(4, "big") + value

    secret = b"invented-private-fixture"
    public = field(b"ssh-ed25519") + field(bytes(range(32)))
    raw = (
        b"openssh-key-v1\x00"
        + field(b"none")
        + field(b"none")
        + field(b"")
        + (1).to_bytes(4, "big")
        + field(public)
        + field(secret)
    )
    source = "\n".join(
        ("-----BEGIN OPENSSH PRIVATE KEY-----", b64encode(raw).decode(), "-----END OPENSSH PRIVATE KEY-----")
    )
    fingerprint = b64encode(sha256(public).digest()).decode().rstrip("=")
    entries, malformed = _openssh(source, "id_fixture")
    assert entries == [{"file_name": "id_fixture", "fingerprint": "SHA256:" + fingerprint}]
    assert not malformed
    assert secret.decode() not in json.dumps(entries)
    assert b64encode(raw).decode() not in json.dumps(entries)


@pytest.mark.unhappy
@pytest.mark.parametrize("source", ["", "invalid", "-----BEGIN OPENSSH PRIVATE KEY-----\n%%%%"])
def test_ssh_identifier_rejects_malformed_or_unsupported_envelopes(source):
    from vigil.readers.credentials._identifiers import _openssh

    assert _openssh(source, "id_fixture") == ([], True)


@pytest.mark.happy
def test_github_identifiers_select_host_and_current_and_saved_logins():
    from vigil.readers.credentials._identifiers import _github

    secrets = ("fixture-current-token", "fixture-saved-token")
    source = f"""
github.com:
    user: fixture-main
    oauth_token: {secrets[0]}
    users:
        fixture-main:
            oauth_token: {secrets[0]}
        'fixture-other':
            oauth_token: {secrets[1]}
"""
    entries, malformed = _github(source)
    assert not malformed
    assert entries == [
        {"host": "github.com", "login": "fixture-main"},
        {"host": "github.com", "login": "fixture-other"},
    ]
    assert all(secret not in json.dumps(entries) for secret in secrets)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "source",
    [
        "github.com: false",
        "github.com:\n  user: [fixture-login]",
        "github.com:\n  user: &not-supported fixture-login",
        "github.com:\n  users:\n    false: {}",
        "github.com:\n  user: fixture-a\n  user: fixture-b",
    ],
)
def test_github_identifiers_reject_wrong_shapes(source):
    from vigil.readers.credentials._identifiers import _github

    assert _github(source) == ([], True)


@pytest.mark.happy
@pytest.mark.parametrize("indent", [0, 2])
def test_kube_identifiers_read_cluster_and_context_without_auth_fields(indent):
    from vigil.readers.credentials._identifiers import _kube

    body = [
        "- context:",
        '    cluster: "fixture-cluster"',
        "    user: fixture-user",
        "  name: fixture-context",
    ]
    contexts = "\n".join(" " * indent + line for line in body)
    marker = "fixture-kube-token"
    source = f"apiVersion: v1\ncontexts:\n{contexts}\nusers:\n- name: fixture-user\n  user:\n    token: {marker}\n"
    entries, malformed = _kube(source)
    assert not malformed
    assert entries == [{"cluster": "fixture-cluster", "context": "fixture-context"}]
    assert marker not in json.dumps(entries)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "source",
    [
        "contexts: false",
        "contexts:\n- name: fixture\n  context:\n    cluster: null",
        "contexts:\n- name: fixture\n  context: {cluster: fixture}",
        "contexts:\n- name: fixture\n  context:\n    cluster: fixture\n    cluster: duplicate",
    ],
)
def test_kube_identifiers_reject_malformed_contexts(source):
    from vigil.readers.credentials._identifiers import _kube

    assert _kube(source) == ([], True)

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
        ("[core]\naccount=a@fixture.invalid\nproject=bad/secret", ([{"account": "a@fixture.invalid"}], True)),
    ],
)
def test_gcloud_identifiers_report_missing_or_malformed_config(source, expected):
    from vigil.readers.credentials._identifiers import _gcloud

    assert _gcloud(source) == expected

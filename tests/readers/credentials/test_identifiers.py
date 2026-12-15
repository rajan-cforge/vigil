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


def _plant_credential_sources(home):
    from base64 import b64encode

    markers = {
        kind: f"fixture-value-{kind}"
        for kind in (
            "aws-secret",
            "aws-malplaced",
            "aws-session",
            "gcloud-refresh",
            "github-oauth",
            "kube-token",
            "docker-password",
            "npm-token",
            "pypi-password",
            "ssh-private",
        )
    }
    markers["aws-malplaced"] = "ghp_" + "fixture-as-a-profile"
    key_id = "AKIA" + "C" * 16
    docker_auth = b64encode(f"fixture-user:{markers['docker-password']}".encode()).decode()

    def field(data):
        return len(data).to_bytes(4, "big") + data

    public = field(b"ssh-ed25519") + field(bytes(range(32)))
    private = (
        b"openssh-key-v1\x00"
        + field(b"none")
        + field(b"none")
        + field(b"")
        + (1).to_bytes(4, "big")
        + field(public)
        + field(markers["ssh-private"].encode())
    )
    private_armor = b64encode(private).decode()
    fixtures = {
        ".aws/credentials": f"[fixture]\naws_access_key_id={key_id}\naws_secret_access_key={markers['aws-secret']}"
        f"\naws_session_token={markers['aws-session']}\n",
        ".aws/config": "[profile fixture-sso]\nsso_session=fixture\nsso_account_id=111111111111\n"
        f"[profile {markers['aws-malplaced']}]\nsso_session=fixture\n",
        ".config/gcloud/configurations/config_default": "[core]\naccount=fixture@example.invalid\n"
        f"project=fixture-project\n[auth]\nrefresh_token={markers['gcloud-refresh']}\n",
        ".config/gh/hosts.yml": f"github.com:\n  user: fixture-user\n  oauth_token: {markers['github-oauth']}\n",
        ".kube/config": "contexts:\n- context:\n    cluster: fixture-cluster\n  name: fixture-context\n"
        f"users:\n- name: fixture-user\n  user:\n    token: {markers['kube-token']}\n",
        ".docker/config.json": json.dumps({"auths": {"docker.example.invalid": {"auth": docker_auth}}}),
        ".npmrc": "//npm.example.invalid/:username=fixture-user\n"
        f"//npm.example.invalid/:_authToken={markers['npm-token']}\n",
        ".pypirc": "[fixture]\nrepository=https://pypi.example.invalid/path\nusername=fixture-user\n"
        f"password={markers['pypi-password']}\n",
        ".ssh/id_fixture": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{private_armor}\n-----END OPENSSH PRIVATE KEY-----\n",
    }
    for relative, source in fixtures.items():
        path = home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        path.chmod(0o600)
    return (*markers.values(), docker_auth, private_armor)


@pytest.mark.happy
def test_read_identified_credentials_in_reach_projects_and_writes_only_identifiers(tmp_path):
    from tests.record.test_record_write import _agent, _machine, _scan_fields
    from vigil.readers.credentials.identifiers import read_identified_credentials_in_reach
    from vigil.record import write_record

    forbidden = _plant_credential_sources(tmp_path)
    answers = read_identified_credentials_in_reach(tmp_path, ssh_paths=(tmp_path / ".ssh/id_fixture",))
    projected = json.dumps(answers)
    assert all(secret not in projected for secret in forbidden)
    answer = answers["credentials.in_reach"]
    by_kind = {entry["kind"]: entry for entry in answer["value"]}
    assert set(by_kind) == {
        "aws-long-lived-key",
        "aws-sso-profile",
        "gcloud-config",
        "github-cli-login",
        "kube-context",
        "docker-login",
        "package-registry-token",
        "ssh-private-key",
    }
    assert by_kind["package-registry-token"]["count"] == 2
    assert by_kind["github-cli-login"]["identifiers"] == [{"host": "github.com", "account": "fixture-user"}]
    ssh = by_kind["ssh-private-key"]["identifiers"][0]
    assert ssh["fingerprint"].startswith("SHA256:")
    assert ssh["file"] == "id_fixture"
    assert by_kind["gcloud-config"]["identifiers"] == [
        {"account": "fixture@example.invalid", "project": "fixture-project"},
    ]
    uid, _, fields = agent = _agent(1)
    fields.update(answers)
    record = write_record(_machine(agent), _scan_fields(), {uid: fields}, tmp_path)
    output = record.read_text(encoding="utf-8")
    assert all(secret not in output for secret in forbidden)
    rows = [json.loads(line) for line in output.splitlines()]
    assert any(row.get("credentials", {}).get("in_reach", {}).get("value") == answer["value"] for row in rows)


@pytest.mark.unhappy
def test_read_identified_credentials_in_reach_reports_listing_read_and_parse_gaps(tmp_path, monkeypatch):
    from vigil.readers.credentials import identifiers

    marker = "fixture-invalid-value"
    target = tmp_path / "outside"
    target.mkdir()
    (target / "credentials").write_text(marker)
    (tmp_path / ".aws").symlink_to(target, target_is_directory=True)
    (tmp_path / ".kube").mkdir()
    (tmp_path / ".kube/config").write_text("contexts: " + marker)
    (tmp_path / ".docker").mkdir()
    (tmp_path / ".docker/config.json").write_bytes(b"x" * 512)
    monkeypatch.setattr(identifiers, "_MAX_BYTES", 128)
    found = identifiers.read_identified_credentials_in_reach(tmp_path)["credentials.in_reach"]
    assert found["coverage"] == "partial"
    assert set(found["missing"]) >= {"unreadable", "not-looked-at"}
    assert marker not in repr(found)
    assert identifiers.read_identified_credentials_in_reach(None)["credentials.in_reach"]["reason"] == "not-looked-at"


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("selector", "source"),
    [
        ("docker", '{"auths": {}, "auths": []}'),
        ("npm", "[unexpected]\noption=value"),
        ("npm", "//bad host/:username=fixture"),
        ("pypi", "unexpected"),
        ("github", "\tgithub.com:"),
        ("github", "github.com:\n    user: fixture\n  user: other"),
        ("github", "github.com:\n  unexpected"),
        ("github", "invalid/host:\n  user: fixture"),
        ("github", "github.com:\n  user:\n    text: fixture"),
        ("github", "github.com:\n  oauth_token: fixture"),
        ("github", "github.com:\n  user: invalid user"),
        ("kube", "- unexpected"),
        ("kube", "contexts:\n  invalid"),
        ("kube", "contexts: []\n- name: fixture"),
        ("kube", "contexts:\n- name:\n    unexpected: value\n  context:\n    cluster: fixture"),
        ("kube", '{"contexts":false}'),
        ("kube", '{"contexts":[false]}'),
        ("kube", '{"contexts":[{"context":{"cluster":"fixture"},"name":null}]}'),
        ("kube", '{"contexts":[{"context":{"cluster":"invalid cluster"},"name":"fixture"}]}'),
    ],
)
def test_identifier_selectors_treat_wrong_structures_as_unreadable(selector, source):
    from vigil.readers.credentials import _identifiers

    choices = {
        "docker": _identifiers._docker,
        "npm": _identifiers._npm,
        "pypi": _identifiers._pypi,
        "github": _identifiers._github,
        "kube": _identifiers._kube,
    }
    assert choices[selector](source) == ([], True)


@pytest.mark.happy
def test_identifier_selectors_cover_valid_empty_and_optional_shapes():
    from vigil.readers.credentials._identifiers import _basic_user, _docker, _github, _kube, _npm, _pypi, _yaml_lines

    assert _basic_user("%%%%") is None
    assert _basic_user("Zml4dHVyZQ==") is None
    assert _docker('{"auths":{"docker.example.invalid:8443":{"identitytoken":"fixture"}}}') == (
        [{"host": "docker.example.invalid:8443"}],
        True,
    )
    assert _npm("registry=https://example.invalid/") == ([], False)
    assert _pypi("[distutils]\nindex-servers=fixture\n[fixture]\nrepository=https://example.invalid") == ([], False)
    assert _github("github.com: {}") == ([], False)
    assert _github("") == ([], False)
    assert _kube("contexts: []") == ([], False)
    assert _kube('{"contexts":[{"context":{"cluster":"fixture"},"name":"fixture"}]}') == (
        [{"cluster": "fixture", "context": "fixture"}],
        False,
    )
    assert _yaml_lines("#comment\n---\ncontexts: []\n") == [(0, "contexts: []")]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "case",
    [
        "bad-name",
        "bad-magic",
        "short-field",
        "field-length",
        "no-keys",
        "bad-algorithm",
        "only-algorithm",
        "missing-private",
        "wrong-private-length",
    ],
)
def test_ssh_identifier_rejects_invalid_parts_of_a_key_header(case):
    from base64 import b64encode

    from vigil.readers.credentials._identifiers import _openssh

    def field(data):
        return len(data).to_bytes(4, "big") + data

    prefix = b"openssh-key-v1\0" + field(b"none") + field(b"none") + field(b"")
    count = (1).to_bytes(4, "big")
    public = field(b"ssh-ed25519") + field(bytes(range(32)))
    suffix = field(b"fixture")
    filename = "id_fixture"
    if case == "bad-name":
        filename = "../id_fixture"
    elif case == "bad-magic":
        prefix = b"not an OpenSSH key"
    elif case == "short-field":
        public, suffix = b"", b""
    elif case == "field-length":
        public = b"\xff\xff\xff\xff"
    elif case == "no-keys":
        count = bytes(4)
    elif case == "bad-algorithm":
        public = field(b"invalid") + field(bytes(range(32)))
    elif case == "only-algorithm":
        public = field(b"ssh-ed25519")
    elif case == "missing-private":
        suffix = b""
    else:
        suffix += b"unexpected"
    source = "\n".join(
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            b64encode(prefix + count + field(public) + suffix).decode(),
            "-----END OPENSSH PRIVATE KEY-----",
        )
    )
    assert _openssh(source, filename) == ([], True)


@pytest.mark.unhappy
def test_read_identified_credentials_in_reach_has_bounded_safe_file_handling(tmp_path, monkeypatch):
    import os
    from pathlib import Path
    from types import SimpleNamespace

    from vigil.readers.credentials import identifiers

    home = tmp_path / "home"
    home.mkdir()
    bad_home = home / "absent"
    field = "credentials.in_reach"
    assert identifiers.read_identified_credentials_in_reach(Path("relative"))[field]["reason"] == "unreadable"
    assert identifiers.read_identified_credentials_in_reach(bad_home)[field]["value"] == []
    ssh = home / ".ssh"
    ssh.mkdir()
    unsupported = ssh / "other-fixture"
    unsupported.write_text("invalid")
    (ssh / "config").touch()
    link = ssh / "linked"
    link.symlink_to(unsupported)
    (home / ".netrc").touch()
    fixed = home / ".aws"
    fixed.mkdir()
    key_id = "ASIA" + "C" * 16
    repeated = f"[fixture]\naws_access_key_id={key_id}"
    (fixed / "credentials").write_text(repeated)
    (fixed / "config").write_text(
        f"[profile fixture]\naws_access_key_id={key_id}\n[profile ghp_fixture]\nsso_session=f"
    )
    answer = identifiers.read_identified_credentials_in_reach(
        home,
        ssh_paths=(unsupported, ssh / "config", ssh / "absent", link, bad_home),
    )[field]
    assert {entry["kind"]: entry["count"] for entry in answer["value"]} == {
        "aws-long-lived-key": 1,
        "aws-sso-profile": 1,
        "netrc-entry": 1,
    }
    assert "ghp_fixture" not in repr(answer)
    assert answer["missing"] == ["not-looked-at", "unreadable"]

    with monkeypatch.context() as patch:
        original = os.fstat
        patch.setattr(os, "fstat", lambda fd: SimpleNamespace(st_size=0, st_mode=original(fd).st_mode))
        patch.setattr(identifiers, "_MAX_BYTES", 1)
        assert identifiers._read_text(home, Path(".aws/config")) == (None, None, "unreadable")
    unsupported.write_bytes(b"\xff")
    assert identifiers._read_text(home, Path(".ssh/other-fixture")) == (None, None, "unreadable")


@pytest.mark.unhappy
def test_read_identified_credentials_in_reach_records_gcloud_listing_and_netrc_gaps(tmp_path, monkeypatch):
    from pathlib import Path

    from vigil.readers.credentials import identifiers

    root = tmp_path / ".config/gcloud/configurations"
    root.mkdir(parents=True)
    for name in ("config_first", "config_second", "other"):
        (root / name).touch()
    paths, reason = identifiers._gcloud_paths(tmp_path)
    assert len(paths) == 2 and reason is None
    with monkeypatch.context() as patch:
        patch.setattr(identifiers, "_MAX_FILES", 1)
        assert identifiers._gcloud_paths(tmp_path)[1] == "not-looked-at"
    (tmp_path / ".netrc").symlink_to(root / "config_first")
    root.rename(root.with_name("moved"))
    root.write_text("invalid folder")
    assert identifiers.read_identified_credentials_in_reach(tmp_path)["credentials.in_reach"]["missing"] == [
        "not-looked-at",
        "unreadable",
    ]
    assert identifiers._gcloud_paths(Path("/invented\x00fixture")) == ((), "unreadable")


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "unsafe", ["[::1]", "glpat-fixture.example.invalid", "a" * 64 + ".example.invalid", "-a.invalid"]
)
def test_read_identified_credentials_in_reach_drops_unsafe_registry_hosts(unsafe):
    from vigil.readers.credentials.identifiers import _safe

    assert _safe({"host": unsafe, "user": "fixture-user"}) == {"account": "fixture-user"}


@pytest.mark.happy
def test_read_identified_credentials_in_reach_keeps_long_gke_context_and_uses_schema_file():
    from vigil.readers.credentials.identifiers import _safe

    context = "gke_fixture-project_us-central1_fixture-development-cluster"
    assert _safe({"context": context, "file_name": "id_fixture"}) == {
        "context": context,
        "file": "id_fixture",
    }


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("account", "ghp_fixture"),
        ("context", "Aa1" * 11),
        ("project", "abcdef1234" * 4),
        ("profile", "A35KZ" * 7),
        ("file_name", "91cb5c47-0f5b-4c1c-9dc6-cfa7eec227e1"),
        ("fingerprint", "not-a-public-fingerprint"),
        ("access_key_id", "wrong-shape"),
    ],
)
def test_read_identified_credentials_in_reach_filters_before_record_validation(field, value):
    from vigil.readers.credentials.identifiers import _safe

    assert _safe({field: value}) == {}


@pytest.mark.unhappy
@pytest.mark.parametrize("parsed", ["npm", "pypi"])
def test_read_identified_credentials_in_reach_keeps_unparsed_registry_sibling(tmp_path, parsed):
    from vigil.readers.credentials.identifiers import read_identified_credentials_in_reach

    fixtures = {
        "npm": (".npmrc", "//npm.example.invalid/:username=fixture-user\n"),
        "pypi": (".pypirc", "[fixture]\nrepository=https://pypi.example.invalid\nusername=fixture-user\n"),
    }
    for name, (filename, content) in fixtures.items():
        path = tmp_path / filename
        path.write_text(content if name == parsed else "invented invalid input")
        path.chmod(0o600)

    answer = read_identified_credentials_in_reach(tmp_path, ssh_paths=())["credentials.in_reach"]
    assert answer["value"] == [
        {
            "kind": "package-registry-token",
            "count": 2,
            "protection": "owner-only-file",
            "identifiers": [{"host": f"{parsed}.example.invalid", "account": "fixture-user"}],
        }
    ]
    assert "unreadable" in answer["missing"]
    assert str(tmp_path) not in repr(answer)
    assert "invented invalid input" not in repr(answer)


@pytest.mark.unhappy
def test_read_identified_credentials_in_reach_keeps_unparsed_gcloud_configuration(tmp_path):
    from vigil.readers.credentials.identifiers import read_identified_credentials_in_reach

    configs = tmp_path / ".config/gcloud/configurations"
    configs.mkdir(parents=True)
    (configs / "config_first").write_text("[core]\naccount=fixture@example.invalid\n")
    (configs / "config_second").write_text("invented invalid input")

    answer = read_identified_credentials_in_reach(tmp_path, ssh_paths=())["credentials.in_reach"]
    assert len(answer["value"]) == 1
    (entry,) = answer["value"]
    assert entry["kind"] == "gcloud-config" and entry["count"] == 2
    assert entry["identifiers"] == [{"account": "fixture@example.invalid"}]
    assert "unreadable" in answer["missing"]


@pytest.mark.happy
def test_read_identified_credentials_in_reach_does_not_double_count_a_file_alias(tmp_path):
    from vigil.readers.credentials.identifiers import read_identified_credentials_in_reach

    parsed = tmp_path / ".npmrc"
    parsed.write_text("//npm.example.invalid/:username=fixture-user\n")
    (tmp_path / ".pypirc").hardlink_to(parsed)
    answer = read_identified_credentials_in_reach(tmp_path, ssh_paths=())["credentials.in_reach"]
    assert len(answer["value"]) == 1
    assert answer["value"][0]["count"] == 1


@pytest.mark.unhappy
def test_npm_identifiers_raise_no_exception_that_names_a_setting():
    """Found by the no-repeat harness: reading the settings through the section view made the standard library
    raise, and catch, a KeyError whose text was the setting's key, which holds the registry's host (check 3)."""
    from tests.robustness.harness import Raised
    from vigil.readers.credentials._identifiers import _npm

    source = (
        "//npm.example.invalid/private/:username=fixture-user\n@fixture-scope:registry=https://npm.example.invalid/\n"
    )
    with Raised() as raised:
        assert _npm(source) == ([{"host": "npm.example.invalid", "user": "fixture-user"}], False)
    assert [text for text, _where in raised.texts if "example.invalid" in text or "fixture" in text] == []

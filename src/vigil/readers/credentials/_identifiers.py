"""Select only documented identifiers from developer credential files."""

from __future__ import annotations

import base64
import configparser
import hashlib
import json
import re

_Selection = tuple[list[dict[str, str]], bool]
_AWS_KEY_ID = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}")
_PROFILE = re.compile(r"[A-Za-z0-9_-]{1,128}")
_EMAIL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+%-]{0,126}@[A-Za-z0-9.-]{1,125}\.[A-Za-z]{2,24}")
_PROJECT = re.compile(r"[a-z0-9][a-z0-9.-]{0,62}(?::[a-z0-9][a-z0-9-]{0,62})?")


def _ini(source: str) -> configparser.ConfigParser | None:
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(source)
    except (configparser.Error, ValueError):
        return None
    # The default INI section would otherwise inject values into unrelated profiles.
    return None if parser.defaults() else parser


def _aws(source: str, *, config: bool) -> _Selection:
    """Read AWS static key IDs and IAM Identity Center profiles."""
    ini = _ini(source)
    if ini is None:
        return [], True
    entries = []
    malformed = False
    for section in ini.sections():
        if config and section != "default" and not section.startswith("profile "):
            continue
        profile = section.removeprefix("profile ") if config else section
        if _PROFILE.fullmatch(profile) is None:
            malformed = True
            continue
        settings = ini[section]
        key_id = settings.get("aws_access_key_id")
        if key_id is not None:
            if _AWS_KEY_ID.fullmatch(key_id) is None:
                malformed = True
                continue
            entries.append({"profile": profile, "access_key_id": key_id})
        elif config and (settings.get("sso_session") or settings.get("sso_start_url")):
            entries.append({"profile": profile})
    return entries, malformed


def _gcloud(source: str) -> _Selection:
    """Read gcloud's configured account and project without exposing other properties."""
    ini = _ini(source)
    if ini is None:
        return [], True
    if "core" not in ini or "account" not in ini["core"]:
        return [], False
    account = ini["core"]["account"]
    if _EMAIL.fullmatch(account) is None:
        return [], True
    fields = {"account": account}
    project = ini["core"].get("project")
    if project is None:
        return [fields], False
    if _PROJECT.fullmatch(project) is None:
        return [fields], True
    fields["project"] = project
    return [fields], False


_REGISTRY_URL = re.compile(
    r"(?:https?://|//)?(?:[^/?#\s]+@)?(?P<host>[a-z0-9][a-z0-9.-]{0,252}|\[[0-9a-f:]+\])"
    r"(?::[0-9]{1,5})?(?:[/?#][^\r\n]*)?",
    re.ASCII | re.IGNORECASE,
)
_USER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+%-]{0,127}")
_NPM_SETTING = re.compile(r"(//.+):(_authToken|_auth|username|_password|certfile|keyfile)")
_PYPI_HOSTS = {"pypi": "upload.pypi.org", "testpypi": "test.pypi.org"}
_SSH_ARMOR = ("-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----")
_SSH_MAGIC = b"openssh-key-v1\0"
_SSH_ALGORITHM = re.compile(rb"(?:ssh-|ecdsa-|sk-)[a-zA-Z0-9@._-]{2,100}")


def _host(value: str) -> str | None:
    match = _REGISTRY_URL.fullmatch(value)
    return match["host"].lower() if match else None


def _user(value: object) -> str | None:
    return value if isinstance(value, str) and _USER.fullmatch(value) else None


def _basic_user(encoded: object) -> str | None:
    if not isinstance(encoded, str):
        return None
    try:
        decoded = base64.b64decode(encoded, validate=True)
        user, separator, _secret = decoded.partition(b":")
        return _user(user.decode("utf-8")) if separator else None
    except ValueError:
        return None


def _unique_map(pairs: list[tuple[str, object]]) -> dict[str, object]:
    mapping = dict(pairs)
    if len(mapping) != len(pairs):
        raise ValueError("duplicate JSON field")
    return mapping


def _docker(source: str) -> _Selection:
    try:
        document = json.loads(source, object_pairs_hook=_unique_map)
    except (ValueError, RecursionError):
        return [], True
    if not isinstance(document, dict) or not isinstance(auths := document.get("auths", {}), dict):
        return [], True
    gaps = bool(document.get("credsStore") or document.get("credHelpers"))
    entries = []
    for url, credential in auths.items():
        host = _host(url)
        if host is None or not isinstance(credential, dict):
            gaps = True
            continue
        user = _user(credential.get("username")) or _basic_user(credential.get("auth"))
        if user is not None:
            entries.append({"host": host, "user": user})
        else:
            gaps = True
            if isinstance(credential.get("identitytoken"), str) and credential["identitytoken"]:
                entries.append({"host": host})
    return entries, gaps


def _npm(source: str) -> _Selection:
    parser = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    parser.optionxform = str
    try:
        parser.read_string("[npm]\n" + source)
    except (configparser.Error, ValueError):
        return [], True
    if parser.sections() != ["npm"] or parser.defaults():
        return [], True
    scopes: dict[str, dict[str, str]] = {}
    for key, value in parser["npm"].items():
        match = _NPM_SETTING.fullmatch(key)
        if match:
            scope, field = match.groups()
            scopes.setdefault(scope, {})[field] = value.strip("\"'")
    entries = []
    gaps = False
    for scope, credential in scopes.items():
        host = _host(scope)
        if host is None:
            gaps = True
            continue
        user = _user(credential.get("username")) or _basic_user(credential.get("_auth"))
        if user:
            entries.append({"host": host, "user": user})
        else:
            entries.append({"host": host})
            gaps = True
    return entries, gaps


def _pypi(source: str) -> _Selection:
    ini = _ini(source)
    if ini is None:
        return [], True
    entries = []
    gaps = False
    for section in ini.sections():
        credential = ini[section]
        if section == "distutils" or not ("password" in credential or "username" in credential):
            continue
        host = _host(credential.get("repository", _PYPI_HOSTS.get(section, "")))
        if host is None:
            gaps = True
            continue
        user = _user(credential.get("username"))
        if user:
            entries.append({"host": host, "user": user})
        else:
            entries.append({"host": host})
            gaps = True
    return entries, gaps


def _ssh_field(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise ValueError("truncated SSH field")
    size = int.from_bytes(data[offset : offset + 4], "big")
    start = offset + 4
    end = start + size
    if end > len(data):
        raise ValueError("truncated SSH field")
    return data[start:end], end


def _openssh(source: str, file_name: str) -> _Selection:
    if not file_name.isprintable() or len(file_name) > 255 or "/" in file_name or "\\" in file_name:
        return [], True
    lines = source.splitlines()
    if len(lines) < 3 or (lines[0], lines[-1]) != _SSH_ARMOR:
        return [], True
    try:
        data = base64.b64decode("".join(lines[1:-1]), validate=True)
        if not data.startswith(_SSH_MAGIC):
            return [], True
        offset = len(_SSH_MAGIC)
        for _ in range(3):  # cipher, KDF name and KDF options
            _, offset = _ssh_field(data, offset)
        count = int.from_bytes(data[offset : offset + 4], "big")
        if not 1 <= count <= 16:
            return [], True
        offset += 4
        entries = []
        for _ in range(count):
            public, offset = _ssh_field(data, offset)
            algorithm, body = _ssh_field(public, 0)
            if _SSH_ALGORITHM.fullmatch(algorithm) is None or body == len(public):
                return [], True
            fingerprint = base64.b64encode(hashlib.sha256(public).digest()).decode("ascii").rstrip("=")
            entries.append({"file_name": file_name, "fingerprint": "SHA256:" + fingerprint})
        return entries, False
    except ValueError:
        return [], True

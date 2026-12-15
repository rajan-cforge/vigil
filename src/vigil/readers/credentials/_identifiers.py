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
    r"(?P<port>:[0-9]{1,5})?(?:[/?#][^\r\n]*)?",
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
    return (match["host"].lower() + (match["port"] or "")) if match else None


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
    # The section view looks each key up again, and a failed lookup inside it raises an error that names the key.
    for key, value in parser.items("npm", raw=True):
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
        if offset + 4 >= len(data):
            return [], True
        private_size = int.from_bytes(data[offset : offset + 4], "big")
        if offset + 4 + private_size != len(data):
            return [], True
        return entries, False
    except ValueError:
        return [], True


_YamlLines = list[tuple[int, str]]
_YamlMap = dict[str, tuple[str, _YamlLines]]
_YAML_DELIMITER = re.compile(r":(?:[ ]+|$)")
_YAML_TYPED = re.compile(r"(?:true|false|yes|no|on|off|null|~|[-+]?\d+(?:\.\d+)?)", re.IGNORECASE)
_LOGIN = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,126}[a-zA-Z0-9])?")
_KUBE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9:._/@+-]{0,252}")


def _yaml_lines(source: str) -> _YamlLines:
    # GitHub CLI and kubectl emit block YAML. The selectors below reject flow
    # nodes, aliases and tags in identifier fields rather than interpreting them.
    lines = []
    for line in source.splitlines():
        text = line.lstrip(" ").rstrip()
        if not text or text.startswith("#") or (text == "---" and not lines):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if text.startswith("\t") or indent > 64 or len(lines) >= 8192:
            raise ValueError("unsupported YAML layout")
        lines.append((indent, text))
    return lines


def _yaml_atom(text: str) -> str:
    if text.startswith('"') and text.endswith('"'):
        return json.loads(text)
    if text.startswith("'") and text.endswith("'") and len(text) >= 2:
        return text[1:-1].replace("''", "'")
    atom = text.partition(" #")[0].rstrip()
    if not atom or atom[0] in "&*!{}[]|>\"'" or _YAML_TYPED.fullmatch(atom):
        raise ValueError("unsupported YAML identifier")
    return atom


def _yaml_map(lines: _YamlLines, *, indentless_lists: bool = False) -> _YamlMap:
    result: _YamlMap = {}
    if not lines:
        return result
    level = lines[0][0]
    section: _YamlLines = []
    for indent, text in lines:
        if indent > level or (indentless_lists and indent == level and text.startswith("- ")):
            if not result:
                raise ValueError("missing YAML mapping entry")
            section.append((indent, text))
            continue
        if indent != level:
            raise ValueError("inconsistent YAML indentation")
        parts = _YAML_DELIMITER.split(text, maxsplit=1)
        if len(parts) != 2:
            raise ValueError("invalid YAML mapping entry")
        name, value = _yaml_atom(parts[0]), parts[1]
        if name in result:
            raise ValueError("duplicate YAML mapping entry")
        section = []
        result[name] = (value, section)
    return result


def _yaml_item_maps(lines: _YamlLines) -> list[_YamlMap]:
    items: list[_YamlLines] = []
    if not lines:
        return []
    level = lines[0][0]
    for indent, text in lines:
        if indent == level and text.startswith("- "):
            items.append([(level + 2, text[2:])])
        elif indent > level and items:
            items[-1].append((indent, text))
        else:
            raise ValueError("invalid YAML list item")
    return [_yaml_map(item) for item in items]


def _yaml_mapping_field(value: str, lines: _YamlLines) -> _YamlMap:
    if not value or (value == "{}" and not lines):
        return _yaml_map(lines)
    raise ValueError("unsupported YAML mapping")


def _github(source: str) -> _Selection:
    entries: list[dict[str, str]] = []
    try:
        for host, (raw, block) in _yaml_map(_yaml_lines(source)).items():
            if _host(host) != host.lower():
                raise ValueError("invalid GitHub host")
            fields = _yaml_mapping_field(raw, block)
            logins: list[str] = []
            if "user" in fields:
                login, nested = fields["user"]
                if nested:
                    raise ValueError("invalid GitHub login")
                logins.append(_yaml_atom(login))
            if "users" in fields:
                logins.extend(_yaml_mapping_field(*fields["users"]))
            if not logins and "oauth_token" in fields:
                raise ValueError("GitHub login unavailable")
            for login in dict.fromkeys(logins):
                if _LOGIN.fullmatch(login) is None:
                    raise ValueError("invalid GitHub login")
                entries.append({"host": host.lower(), "login": login})
    except (ValueError, RecursionError):
        return entries, True
    return entries, False


def _context(entries: list[dict[str, str]], name: object, cluster: object) -> None:
    if not isinstance(name, str) or not isinstance(cluster, str):
        raise ValueError("invalid kubeconfig context")
    if _KUBE_NAME.fullmatch(name) is None or _KUBE_NAME.fullmatch(cluster) is None:
        raise ValueError("invalid kubeconfig name")
    entries.append({"cluster": cluster, "context": name})


def _kube(source: str) -> _Selection:
    entries: list[dict[str, str]] = []
    try:
        if source.lstrip().startswith("{"):
            config = json.loads(source, object_pairs_hook=_unique_map)
            if not isinstance(config, dict) or not isinstance(contexts := config.get("contexts", []), list):
                return [], True
            for item in contexts:
                if not isinstance(item, dict) or not isinstance(fields := item.get("context"), dict):
                    return entries, True
                _context(entries, item.get("name"), fields.get("cluster"))
        else:
            config_yaml = _yaml_map(_yaml_lines(source), indentless_lists=True)
            raw, block = config_yaml.get("contexts", ("", []))
            if raw and (raw != "[]" or block):
                return [], True
            for item in _yaml_item_maps(block):
                name, children = item.get("name", ("", []))
                cluster, grandchildren = _yaml_mapping_field(*item.get("context", ("", []))).get("cluster", ("", []))
                if children or grandchildren:
                    return entries, True
                _context(entries, _yaml_atom(name), _yaml_atom(cluster))
    except (ValueError, RecursionError):
        return entries, True
    return entries, False

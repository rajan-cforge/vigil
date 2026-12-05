"""Select only documented identifiers from developer credential files."""

from __future__ import annotations

import configparser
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

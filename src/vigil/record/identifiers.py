"""credentials.in_reach[].identifiers: which credential an entry counts, never its secret (owner, 2026-12-04).

Each kind takes a closed set of keys. The two IDs have fixed shapes; every other value is a short name with no
space, and a name shaped like a token or a long opaque string is refused, so a secret written in the wrong place
fails the line. A problem never repeats a value.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

IDENTIFIER_KEYS: Mapping[str, frozenset[str]] = {
    "aws-long-lived-key": frozenset({"profile", "access_key_id"}),
    "aws-sso-profile": frozenset({"profile"}),
    "ssh-private-key": frozenset({"fingerprint", "file"}),
    "gcloud-config": frozenset({"account", "project"}),
    "github-cli-login": frozenset({"account", "host"}),
    "netrc-entry": frozenset({"account", "host"}),
    "kube-context": frozenset({"cluster", "context"}),
    "docker-login": frozenset({"account", "host"}),
    "package-registry-token": frozenset({"account", "host"}),
}
"""The identifier keys each credential kind takes; a kind not listed takes none."""

_SHAPES = {
    "access_key_id": re.compile(r"(AKIA|ASIA)[A-Z0-9]{16}"),
    "fingerprint": re.compile(r"SHA256:[A-Za-z0-9+/]{43}"),
    "file": re.compile(r"[^/\s]{1,120}"),
    "host": re.compile(r"(?=[^:]{1,253}(?::|$))[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*(?::[0-9]{1,5})?"),
}
_NAME = re.compile(r"[^\s]{1,120}")
_SECRET_PREFIX = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:gh[pousr]_|github_pat_|glpat-|npm_|xox[abprs]-|sk-|AIza|AKIA|ASIA)|-----BEGIN"
)
_LONG_RUN = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
_OPAQUE = re.compile(r"(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{32,}")
"""A run of 32 or more letters and digits with no separator and a digit in it: hex, base32 and the like."""
_UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")


def _secret_like(value: str) -> bool:
    """A known token prefix, a key block or a uuid; a run of 32 or more letters and digits with no separator and a
    digit in it; or a longer run that mixes upper case, lower case and digits, as tokens and base64 do. Long names
    made of short words joined by _ or -, such as GKE contexts, are not secret-shaped."""
    if _SECRET_PREFIX.search(value) or _UUID.search(value) or _OPAQUE.search(value):
        return True
    return any(
        re.search(r"[A-Z]", run) and re.search(r"[a-z]", run) and re.search(r"[0-9]", run)
        for run in _LONG_RUN.findall(value)
    )


_P = "credentials.in_reach.value[].identifiers"
_KEYS = frozenset().union(*IDENTIFIER_KEYS.values())


def identifier_problems(entry: Mapping) -> list[str]:
    """The problems in one credentials.in_reach entry's identifiers."""
    if "identifiers" not in entry:
        return []
    found = entry["identifiers"]
    if not isinstance(found, list) or not all(isinstance(each, dict) for each in found):
        return [f"{_P}: a list of maps"]
    problems: list[str] = []
    count = entry.get("count")
    if type(count) is int and len(found) > count:
        problems.append(f"{_P}: more identifiers than the entry's count")
    allowed = IDENTIFIER_KEYS.get(str(entry.get("kind")), frozenset())
    for each in found:
        for key, value in each.items():
            shown = key if key in _KEYS else "*"
            if key not in allowed:
                problems.append(f"{_P}[].{shown}: a key the entry's kind does not take")
            elif not isinstance(value, str):
                problems.append(f"{_P}[].{shown}: not text")
            elif key in _SHAPES:
                # A host is a name too, so it is also held to the secret test; the two IDs have fixed shapes.
                if not _SHAPES[key].fullmatch(value) or (key in ("host", "file") and _secret_like(value)):
                    problems.append(f"{_P}[].{shown}: not of the documented shape")
            elif not _NAME.fullmatch(value) or _secret_like(value):
                problems.append(f"{_P}[].{shown}: not a name, or shaped like a secret")
    return problems

"""Read developer credential identities without returning credential values."""

from __future__ import annotations

import errno
import os
import re
import stat
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from io import BytesIO
from pathlib import Path

from vigil.readers._common import _MAX_CREDENTIAL_BYTES as _MAX_BYTES
from vigil.readers._common import _unknown
from vigil.readers.credentials import _DEVELOPER_LOCATIONS, _answer, _file_protection, _location, _metadata
from vigil.readers.credentials._identifiers import _aws, _docker, _gcloud, _github, _kube, _npm, _openssh, _pypi
from vigil.readers.credentials.ssh import _NON_KEYS, _protection

_MAX_FILES = 128
_FIELD = "credentials.in_reach"
_GCLOUD_ROOT = Path(".config/gcloud")
_GCLOUD_CONFIGS = _GCLOUD_ROOT / "configurations"
_SETTINGS = (
    (".aws/credentials", "aws-long-lived-key", lambda source: _aws(source, config=False)),
    (".aws/config", "aws-sso-profile", lambda source: _aws(source, config=True)),
    (".config/gh/hosts.yml", "github-cli-login", _github),
    (".kube/config", "kube-context", _kube),
    (".docker/config.json", "docker-login", _docker),
    (".npmrc", "package-registry-token", _npm),
    (".pypirc", "package-registry-token", _pypi),
)
_SECRET_PREFIX = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:gh[pousr]_|github_pat_|glpat-|npm_|xox[abprs]-|sk-|AIza|AKIA|ASIA)|-----BEGIN"
)
_LONG_RUN = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
_OPAQUE = re.compile(r"(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{32,}")
_UUID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::[0-9]{1,5})?")
_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_NAME = re.compile(r"[^\s]{1,120}")
_FIXED = {
    "access_key_id": re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}"),
    "fingerprint": re.compile(r"SHA256:[A-Za-z0-9+/]{43}"),
}
_ALIAS = {"login": "account", "user": "account", "file_name": "file"}
_Identity = dict[str, str]
_Select = Callable[[str], tuple[list[_Identity], bool]]
_Observation = tuple[str, str | None, _Identity]


@contextmanager
def _directory(home: Path, relative: Path) -> Iterator[int]:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as opened:
        fd = os.open(home, flags)
        opened.callback(os.close, fd)
        for part in relative.parts:
            fd = os.open(part, flags, dir_fd=fd)
            opened.callback(os.close, fd)
        yield fd


def _failure(error: OSError) -> str:
    return "not-looked-at" if error.errno == errno.ELOOP else "unreadable"


def _read_text(home: Path, relative: Path) -> tuple[str | None, str | None, str | None]:
    try:
        with _directory(home, relative.parent) as parent:
            fd = os.open(relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb", buffering=0) as source:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_BYTES:
                    return None, None, "unreadable"
                data = source.read(_MAX_BYTES + 1)
                if len(data) > _MAX_BYTES:
                    return None, None, "unreadable"
        return data.decode("utf-8"), _file_protection(info), None
    except FileNotFoundError:
        return None, None, None
    except OSError as error:
        return None, None, _failure(error)
    except ValueError:
        return None, None, "unreadable"


def _gcloud_paths(home: Path) -> tuple[tuple[Path, ...], str | None]:
    try:
        with _directory(home, _GCLOUD_CONFIGS) as fd, os.scandir(fd) as entries:
            found = []
            for index, entry in enumerate(entries):
                if index >= _MAX_FILES:
                    return tuple(sorted(found)), "not-looked-at"
                if entry.name.startswith("config_"):
                    found.append(_GCLOUD_CONFIGS / entry.name)
        return tuple(sorted(found)), None
    except FileNotFoundError:
        return (), None
    except OSError as error:
        return (), _failure(error)
    except ValueError:
        return (), "unreadable"


def _file_observations(
    home: Path, location: Path, kind: str, select: _Select, gaps: set[str], represented: set[Path]
) -> Iterator[_Observation]:
    source, protection, gap = _read_text(home, location)
    if gap:
        gaps.add(gap)
    if source is None:
        return
    entries, malformed = select(source)
    if entries or not malformed:
        represented.add(location)
    if malformed:
        gaps.add("unreadable")
    for entry in entries:
        if kind == "aws-sso-profile" and "access_key_id" in entry:
            yield "aws-long-lived-key", protection, entry
        else:
            yield kind, protection, entry


def _unrepresented_locations(
    home: Path, represented: set[Path], configs: tuple[Path, ...], gaps: set[str]
) -> Counter[tuple[str, str | None]]:
    locations = [(Path(relative), kind) for relative, kind in _DEVELOPER_LOCATIONS]
    if configs:
        locations = [(path, kind) for path, kind in locations if path != _GCLOUD_ROOT]
        locations.extend((path, "gcloud-config") for path in configs)

    identified_files: set[tuple[int, int]] = set()
    candidates: dict[tuple[str, tuple[int, int]], str | None] = {}
    for path, kind in locations:
        metadata, gap = _location(home, str(path), directory=path == _GCLOUD_ROOT)
        if gap:
            gaps.add(gap)
        if metadata is None:
            continue
        identity = (metadata.st_dev, metadata.st_ino)
        if path in represented:
            identified_files.add(identity)
        else:
            protection = None if kind == "gcloud-config" else _file_protection(metadata)
            candidates[kind, identity] = protection

    return Counter(
        (kind, protection) for (kind, identity), protection in candidates.items() if identity not in identified_files
    )


def _ssh_observations(home: Path, paths: Sequence[Path] | None, gaps: set[str]) -> Iterator[_Observation]:
    if paths is None:
        gaps.add("not-looked-at")
        return
    for path in paths:
        if path.name in _NON_KEYS or path.suffix.lower() == ".pub":
            continue
        if not path.is_relative_to(home / ".ssh") or ".." in path.parts:
            gaps.add("not-looked-at")
            continue
        source, _, gap = _read_text(home, path.relative_to(home))
        if gap:
            gaps.add(gap)
        if source is None:
            continue
        entries, malformed = _openssh(source, path.name)
        if malformed:
            gaps.add("unreadable")
        try:
            protection = _protection(BytesIO(source.encode("utf-8")))
        except ValueError:
            gaps.add("unreadable")
            protection = None
        for entry in entries:
            yield "ssh-private-key", protection, entry


def _secret_like(value: str) -> bool:
    # Keep the filter in step with the record validator so a bad name never refuses an agent line.
    return bool(
        _SECRET_PREFIX.search(value)
        or _UUID.search(value)
        or _OPAQUE.search(value)
        or any(
            re.search(r"[A-Z]", run) and re.search(r"[a-z]", run) and re.search(r"[0-9]", run)
            for run in _LONG_RUN.findall(value)
        )
    )


def _safe_host(value: str) -> bool:
    return bool(
        _HOST.fullmatch(value)
        and not _secret_like(value)
        and all(_HOST_LABEL.fullmatch(label) for label in value.split(":", 1)[0].split("."))
    )


def _safe(entry: _Identity) -> _Identity:
    safe = {}
    for key, value in entry.items():
        if pattern := _FIXED.get(key):
            if pattern.fullmatch(value):
                safe[key] = value
        elif key == "host":
            if _safe_host(value):
                safe[key] = value
        elif _NAME.fullmatch(value) and value.isprintable() and not _secret_like(value):
            safe[_ALIAS.get(key, key)] = value
    return safe


def read_identified_credentials_in_reach(
    home: Path | None, *, ssh_paths: Sequence[Path] | None = None
) -> dict[str, dict[str, object]]:
    """Return credential identifiers and metadata for files they did not account for."""
    if home is None:
        return {_FIELD: _unknown("not-looked-at")}
    metadata, problem = _metadata(home, directory=True)
    if problem:
        return {_FIELD: _unknown(problem)}
    if metadata is None:
        return _answer([], "exact", set())

    gaps: set[str] = set()
    represented: set[Path] = set()
    observations = [
        record
        for relative, kind, select in _SETTINGS
        for record in _file_observations(home, Path(relative), kind, select, gaps, represented)
    ]
    locations, gap = _gcloud_paths(home)
    if gap:
        gaps.add(gap)
    for location in locations:
        observations.extend(_file_observations(home, location, "gcloud-config", _gcloud, gaps, represented))
    fallback = _unrepresented_locations(home, represented, locations, gaps)
    observations.extend(_ssh_observations(home, ssh_paths, gaps))

    grouped: dict[tuple[str, str | None], dict[tuple[tuple[str, str], ...], _Identity]] = {}
    for kind, protection, raw in observations:
        if kind in ("aws-sso-profile", "gcloud-config"):
            protection = None
        entry = _safe(raw)
        if entry.keys() != {_ALIAS.get(key, key) for key in raw}:
            gaps.add("unreadable")
        group = grouped.setdefault((kind, protection), {})
        group.setdefault(tuple(sorted(raw.items())), entry)

    entries = []
    for kind, protection in dict.fromkeys((*grouped, *fallback)):
        identifiers = grouped.get((kind, protection), {})
        found: dict[str, object] = {
            "kind": kind,
            "count": len(identifiers) + fallback[kind, protection],
            "protection": protection or _unknown("cannot-be-known-from-disk"),
        }
        if names := [name for name in identifiers.values() if name]:
            found["identifiers"] = names
        if kind == "ssh-private-key":
            found["loaded_in_agent"] = _unknown("cannot-be-known-from-disk")
        entries.append(found)
    return _answer(entries, "likely" if entries else "exact", gaps)

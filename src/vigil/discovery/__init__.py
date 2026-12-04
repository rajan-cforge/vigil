"""Find registry installs from filesystem metadata."""

from __future__ import annotations

import glob
import os
import plistlib
import re
import stat
from collections import defaultdict
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from vigil.discovery._launchd import _metadata, _MetadataNotRead
from vigil.registry import JOIN_EXACT, Agent, Component, RegistryEntry, Tri, TriValue

_PATH_KINDS = {"native-program": stat.S_ISREG, "package": stat.S_ISDIR}
_SUPPORTED_KINDS = {"app", *_PATH_KINDS}
_APP_SEARCH_DEPTH = 2  # The application folder itself is at depth zero.


@dataclass(frozen=True)
class Roots:
    """The absolute home, application, Homebrew and system LaunchAgents locations."""

    home: Path
    applications: tuple[Path, ...]
    brew: Path
    system_launch_agents: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.applications, tuple) or not isinstance(self.system_launch_agents, tuple):
            raise ValueError("application and LaunchAgents folders must be tuples")
        if not all(
            path.is_absolute() for path in (self.home, *self.applications, self.brew, *self.system_launch_agents)
        ):
            raise ValueError("discovery roots must be absolute paths")


@dataclass
class _Search:
    unreadable: bool = False
    unsearched: bool = False

    def children(self, directory: Path) -> tuple[Path, ...]:
        try:
            return tuple(sorted(directory.iterdir()))
        except (FileNotFoundError, NotADirectoryError):
            return ()
        except OSError:
            self.unreadable = True
            return ()

    def location(self, path: Path) -> tuple[Path, int] | None:
        try:
            resolved = path.resolve(strict=True)
            return resolved, resolved.stat().st_mode
        except (FileNotFoundError, NotADirectoryError):
            return None
        except (OSError, RuntimeError):
            self.unreadable = True
            return None

    def expand(self, directory: Path, parts: tuple[str, ...]) -> Iterator[tuple[Path, int]]:
        # The standard globbers can silently suppress directory read errors.
        # Walk the pattern a component at a time so those errors remain evidence.
        if not parts:
            location = self.location(directory)
            if location is not None:
                yield location
            return
        part, *remaining = parts
        tail = tuple(remaining)
        if part == "**":
            yield from self.recursive(directory, tail)
        elif glob.escape(part) == part:
            yield from self.expand(directory / part, tail)
        else:
            for child in self.children(directory):
                if (part.startswith(".") or not child.name.startswith(".")) and fnmatchcase(child.name, part):
                    yield from self.expand(child, tail)

    def recursive(self, directory: Path, tail: tuple[str, ...]) -> Iterator[tuple[Path, int]]:
        location = self.location(directory)
        if location is None or not stat.S_ISDIR(location[1]):
            return
        yield from self.expand(directory, tail)
        for child in self.children(directory):
            if child.name.startswith("."):
                continue
            try:
                mode = child.lstat().st_mode
            except FileNotFoundError:
                continue
            except OSError:
                self.unreadable = True
                continue
            if stat.S_ISDIR(mode):
                yield from self.recursive(child, tail)
            elif not tail:
                yield from self.expand(child, ())


@dataclass(frozen=True)
class _Bundle:
    path: Path
    identifier: str
    version: str | None


@contextmanager
def _directory_fd(path: str | Path, parent: int | None = None) -> Iterator[int]:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _read_bundle(path: Path) -> _Bundle | None:
    try:
        with _directory_fd(path) as bundle_fd, _directory_fd("Contents", bundle_fd) as contents_fd:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open("Info.plist", flags, dir_fd=contents_fd), "rb") as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    return None
                try:
                    info = plistlib.load(source)
                except Exception:  # XML and binary plist parsers can raise different format errors.
                    return None
    except OSError:
        return None
    if not isinstance(info, dict):
        return None
    identifier = info.get("CFBundleIdentifier")
    if not isinstance(identifier, str) or not identifier.strip():
        return None
    raw_version = info.get("CFBundleShortVersionString")
    version = raw_version.strip() if isinstance(raw_version, str) else ""
    return _Bundle(path, identifier, version or None)


@dataclass
class _LaunchJobs:
    programs: dict[str, tuple[Path, Path]] = field(default_factory=dict)
    unreadable: set[str] = field(default_factory=set)
    unsearched: set[str] = field(default_factory=set)
    ambiguous: set[str] = field(default_factory=set)


def _read_job(folder: Path, parent: int, name: str, labels: set[str], jobs: _LaunchJobs) -> None:
    # A filename is useful when reporting uncertainty, never as proof of the label.
    candidates = labels & {Path(name).stem} or labels
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=parent)
        with os.fdopen(fd, "rb", buffering=0) as source:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("launchd property list must be a regular file")
            label, program = _metadata(source, labels)
    except _MetadataNotRead:
        jobs.unsearched.update(candidates)
        return
    except (OSError, ValueError):
        jobs.unreadable.update(candidates)
        return
    if label not in labels:
        return
    if program is None or not Path(program).is_absolute():
        jobs.unsearched.add(label)
        return
    search = _Search()
    try:
        location = search.location(Path(program))
    except ValueError:
        jobs.unreadable.add(label)
        return
    if search.unreadable:
        jobs.unreadable.add(label)
    elif location is None or not stat.S_ISREG(location[1]):
        jobs.unsearched.add(label)
    else:
        path = location[0]
        previous = jobs.programs.setdefault(label, (folder / name, path))
        if previous[1] != path:
            jobs.ambiguous.add(label)


def _scan_launchd(roots: Roots, labels: set[str]) -> _LaunchJobs:
    jobs = _LaunchJobs()
    for folder in (roots.home / "Library" / "LaunchAgents", *roots.system_launch_agents):
        try:
            with _directory_fd(folder) as fd:
                for name in sorted(os.listdir(fd)):
                    if name.endswith(".plist"):
                        _read_job(folder, fd, name, labels, jobs)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            jobs.unreadable.update(labels)
    return jobs


def _inside_bundle(path: Path) -> bool:
    return any(part.lower().endswith(".app") for part in path.parts)


def _bundle_candidates(roots: Roots, search: _Search) -> Iterator[Path]:
    pending: list[tuple[Path, int]] = []
    for folder in roots.applications:
        location = search.location(folder)
        if location is None or not stat.S_ISDIR(location[1]):
            continue
        resolved = location[0]
        if _inside_bundle(resolved):
            search.unsearched = True
        else:
            pending.append((resolved, 0))
    pending.reverse()
    while pending:
        folder, depth = pending.pop()
        for candidate in search.children(folder):
            if candidate.name.lower().endswith(".app"):
                yield candidate
                continue
            try:
                mode = candidate.lstat().st_mode
            except FileNotFoundError:
                continue
            except OSError:
                search.unreadable = True
                continue
            if stat.S_ISLNK(mode):
                # A directory link outside a bundle leaves its target unsearched.
                location = search.location(candidate)
                if location is not None and stat.S_ISDIR(location[1]) and not _inside_bundle(location[0]):
                    search.unsearched = True
                continue
            if not stat.S_ISDIR(mode):
                continue
            if depth == _APP_SEARCH_DEPTH:
                search.unsearched = True
            else:
                pending.append((candidate, depth + 1))


def _scan_bundles(roots: Roots, search: _Search) -> dict[str, list[_Bundle]]:
    indexed: dict[str, list[_Bundle]] = defaultdict(list)
    seen: set[Path] = set()
    for candidate in _bundle_candidates(roots, search):
        location = search.location(candidate)
        if location is None:
            continue
        path, mode = location
        if not stat.S_ISDIR(mode) or path in seen:
            continue
        if not path.name.lower().endswith(".app"):
            search.unsearched = True
            continue
        if _inside_bundle(path.parent):
            continue
        seen.add(path)
        bundle = _read_bundle(path)
        if bundle is None:
            search.unreadable = True
        else:
            indexed[bundle.identifier].append(bundle)
    return indexed


def _template_paths(templates: tuple[str, ...], roots: Roots, search: _Search) -> Iterator[tuple[Path, int]]:
    named = {"{home}": (roots.home,), "{apps}": roots.applications, "{brew}": (roots.brew,)}
    for template in templates:
        parts = Path(template).parts
        if not parts or ".." in parts or (parts[0] not in named and not Path(template).is_absolute()):
            raise ValueError("registry paths must be absolute or start at a named root")
        root, tail = parts[0], parts[1:]
        directories = named.get(root, (Path(root),))
        if not directories:
            search.unsearched = True
        for directory in directories:
            yield from search.expand(directory, tail)


def _version_key(version: str) -> tuple[tuple[int, int, str], ...]:
    ranked = []
    for part in re.split(r"[.+-]", version):
        if part.isascii() and part.isdecimal():
            number = part.lstrip("0")
            ranked.append((2, len(number), number))
        else:
            ranked.append((0, 0, part))
    return (*ranked, (1, 0, ""))


def _component(entry: RegistryEntry, path: Path, kind: str, source: str) -> Component:
    name = path.name if kind in ("app", "helper") else entry.name
    return Component(kind, name, str(path), JOIN_EXACT, source)


def _installed(found: bool, helpers: bool, searched: bool, search: _Search) -> TriValue:
    if found:
        return TriValue(Tri.YES)
    if search.unreadable:
        return TriValue(Tri.UNKNOWN, "unreadable", "An install location or property list could not be read.")
    if not searched or search.unsearched:
        return TriValue(Tri.UNKNOWN, "not-looked-at", "Some install locations are outside discovery's current scope.")
    if helpers:
        return TriValue(Tri.UNKNOWN, "cannot-be-known-from-disk", "A helper was found without its primary install.")
    return TriValue(Tri.NO)


def _discover_entry(
    entry: RegistryEntry, roots: Roots, bundles: dict[str, list[_Bundle]], app_search: _Search, jobs: _LaunchJobs
) -> Agent:
    search = _Search(unsearched=bool(entry.extension_ids))
    anchors: dict[Path, None] = {}
    components: dict[tuple[str, Path], Component] = {}
    versions: list[str] = []
    searched = found = False

    if entry.install_kind == "app" and entry.bundle_ids:
        searched = bool(roots.applications)
        search.unreadable = app_search.unreadable
        search.unsearched |= app_search.unsearched or bool(entry.paths)
        for identifier in entry.bundle_ids:
            for bundle in bundles.get(identifier, ()):
                found = True
                anchors[bundle.path] = None
                components["app", bundle.path] = _component(entry, bundle.path, "app", "Info.plist")
                if bundle.version is not None:
                    versions.append(bundle.version)
                for pattern in entry.bundle_helpers:
                    relative = Path(pattern)
                    if relative.is_absolute() or ".." in relative.parts:
                        raise ValueError("bundle helpers must be inside the bundle")
                    for path, mode in search.expand(bundle.path, relative.parts):
                        if stat.S_ISREG(mode) and path.is_relative_to(bundle.path):
                            components["helper", path] = _component(entry, path, "helper", "app bundle")
    elif entry.install_kind in _PATH_KINDS:
        searched = bool(entry.paths)
        search.unsearched |= bool(entry.bundle_ids)
        is_install = _PATH_KINDS[entry.install_kind]
        for path, mode in _template_paths(entry.paths, roots, search):
            if is_install(mode):
                found = True
                anchors[path] = None
                components[entry.install_kind, path] = _component(entry, path, entry.install_kind, "install path")

    if entry.install_kind in _SUPPORTED_KINDS:
        for path, mode in _template_paths(entry.helper_paths, roots, search):
            if stat.S_ISREG(mode):
                anchors[path] = None
                components.setdefault(("helper", path), _component(entry, path, "helper", "helper path"))

    programs = {}
    if entry.launchd_labels:
        searched = True
        search.unsearched |= not roots.system_launch_agents
        for label in entry.launchd_labels:
            if label in jobs.programs and label not in jobs.ambiguous:
                plist, program = jobs.programs[label]
                programs[label] = str(program)
                components["launch_agent", plist] = Component(
                    "launch_agent", label, str(plist), JOIN_EXACT, "LaunchAgent Label"
                )
                found = True
            elif label in jobs.unreadable:
                search.unreadable = True
            elif label in jobs.unsearched or label in jobs.ambiguous:
                search.unsearched = True

    return Agent(
        id=entry.slug,
        name=entry.name,
        known=True,
        installed=_installed(found, bool(components), searched, search),
        aliases=entry.aliases,
        version=max(versions, key=_version_key, default=None),
        components=tuple(components.values()),
        anchors=tuple(str(path) for path in anchors),
        launchd_programs=programs,
        interpreter_hosted=entry.interpreter_hosted,
    )


def discover(entries: Iterable[RegistryEntry], roots: Roots) -> tuple[Agent, ...]:
    """Return installation evidence for each registry entry in input order."""
    entries = tuple(entries)
    app_search = _Search()
    bundles = (
        _scan_bundles(roots, app_search)
        if any(entry.install_kind == "app" and entry.bundle_ids for entry in entries)
        else {}
    )
    labels = {label for entry in entries for label in entry.launchd_labels}
    jobs = _scan_launchd(roots, labels) if labels else _LaunchJobs()
    return tuple(_discover_entry(entry, roots, bundles, app_search, jobs) for entry in entries)

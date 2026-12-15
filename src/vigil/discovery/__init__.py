"""Find registry installs from filesystem metadata."""

from __future__ import annotations

import glob
import os
import plistlib
import re
import stat
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal

from vigil.discovery._launchd import _metadata, _MetadataNotRead
from vigil.discovery._manifest import _manifest_fields
from vigil.registry import JOIN_EXACT, Agent, Component, RegistryEntry, Tri, TriValue

_PATH_KINDS = {"native-program": stat.S_ISREG, "package": stat.S_ISDIR}
_SUPPORTED_KINDS = {"app", *_PATH_KINDS}
_APP_SEARCH_DEPTH = 2  # The application folder itself is at depth zero.
CHROMIUM_STORES = ("Google/Chrome", "Chromium", "Microsoft Edge", "BraveSoftware/Brave-Browser")
_EDITOR_STORES = (".vscode/extensions", ".vscode-insiders/extensions")
_CHROMIUM_ID = re.compile(r"[a-p]{32}")
_EDITOR_ID = re.compile(r"[a-z0-9-]+\.[a-z0-9-]+", re.ASCII | re.IGNORECASE)
_VERSION = re.compile(r"[0-9][A-Za-z0-9._+-]{0,63}")
_BUNDLE_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
_BUNDLE_PLIST_LIMIT = 1024 * 1024
_CHROME_STORE_UPDATE = "https://clients2.google.com/service/update2/crx"
_PROGRAM_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+ -]{0,254}")
_CLAUDE_NATIVE_PATH = "{home}/.local/share/claude/versions/*"
_CLAUDE_NATIVE_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9][A-Za-z0-9.+-]*)?")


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
class InstallFacts:
    """The highest observed install's metadata and coverage across distinct copies."""

    copies: int = 0
    versions: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    versions_missing: tuple[str, ...] = ()
    selection_missing: tuple[str, ...] = ()
    identifier: str | None = None
    state: str | None = None
    source: str | None = None
    state_reason: str = "cannot-be-known-from-disk"
    source_reason: str = "cannot-be-known-from-disk"
    basis: str = "file-metadata"


@dataclass(frozen=True)
class _DiscoveredAgent(Agent):
    """A registry agent with the installation facts discovered for this machine."""

    install: InstallFacts = field(default_factory=InstallFacts)
    version_anchors: tuple[tuple[str, str | None], ...] = field(default=(), repr=False)
    launchd_missing: tuple[str, ...] = ()
    """Why a registered LaunchAgent label has no program here: its file was unreadable or not looked at."""


@dataclass(frozen=True)
class _Copy:
    path: Path
    version: str | None = None
    identifier: str | None = None
    state: str | None = None
    source: str | None = None
    state_reason: str = "cannot-be-known-from-disk"
    source_reason: str = "cannot-be-known-from-disk"
    version_reason: str = "cannot-be-known-from-disk"
    basis: str = "file-metadata"
    install_root: Path | None = None
    other_versions: tuple[str, ...] = ()


@contextmanager
def _directory_fd(path: str | Path, parent: int | None = None) -> Iterator[int]:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _program_state(mode: int) -> str:
    return "ok" if stat.S_ISREG(mode) and mode & 0o111 else "cannot-start"


def _bundle_program(contents_fd: int, program: object) -> tuple[str | None, str]:
    if program is None:
        return "incomplete", "cannot-be-known-from-disk"
    if not isinstance(program, str) or not _PROGRAM_NAME.fullmatch(program):
        return None, "unreadable"
    try:
        with _directory_fd("MacOS", contents_fd) as programs_fd:
            mode = os.stat(program, dir_fd=programs_fd, follow_symlinks=False).st_mode
    except FileNotFoundError:
        return "cannot-start", "cannot-be-known-from-disk"
    except OSError:
        return None, "unreadable"
    if stat.S_ISLNK(mode):
        return None, "not-looked-at"
    return _program_state(mode), "cannot-be-known-from-disk"


def _bundle_source(contents_fd: int) -> tuple[str | None, str]:
    try:
        with _directory_fd("_MASReceipt", contents_fd) as receipts_fd:
            mode = os.stat("receipt", dir_fd=receipts_fd, follow_symlinks=False).st_mode
    except FileNotFoundError:
        return None, "cannot-be-known-from-disk"
    except OSError:
        return None, "unreadable"
    if not stat.S_ISREG(mode):
        return None, "unreadable"
    return "app-store", "cannot-be-known-from-disk"


def _read_bundle(path: Path) -> _Copy | None:
    try:
        with _directory_fd(path) as bundle_fd, _directory_fd("Contents", bundle_fd) as contents_fd:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open("Info.plist", flags, dir_fd=contents_fd), "rb") as source:
                meta = os.fstat(source.fileno())
                if not stat.S_ISREG(meta.st_mode) or meta.st_size > _BUNDLE_PLIST_LIMIT:
                    return None
                data = source.read(_BUNDLE_PLIST_LIMIT + 1)
            if len(data) > _BUNDLE_PLIST_LIMIT:
                return None
            try:
                info = plistlib.loads(data)
            except Exception:  # XML and binary plist parsers can raise different format errors.
                return None
            if not isinstance(info, dict):
                return None
            identifier = info.get("CFBundleIdentifier")
            if not isinstance(identifier, str) or not identifier.strip():
                return None
            version = info.get("CFBundleShortVersionString")
            if isinstance(version, str):
                version = version.strip()
            has_version = isinstance(version, str) and _BUNDLE_VERSION.fullmatch(version) is not None
            version_reason = "unreadable" if "CFBundleShortVersionString" in info else "cannot-be-known-from-disk"
            program = info.get("CFBundleExecutable")
            state, state_reason = (
                (None, "unreadable")
                if program is None and "CFBundleExecutable" in info
                else _bundle_program(contents_fd, program)
            )
            distribution, source_reason = _bundle_source(contents_fd)
            return _Copy(
                path,
                version if has_version else None,
                identifier,
                state,
                distribution,
                state_reason,
                source_reason,
                version_reason,
                "app-declarations",
            )
    except OSError:
        return None


@dataclass
class _LaunchJobs:
    programs: dict[str, tuple[Path, Path]] = field(default_factory=dict)
    unreadable: set[str] = field(default_factory=set)
    unsearched: set[str] = field(default_factory=set)
    ambiguous: set[str] = field(default_factory=set)


def _job_fields(parent: int, name: str, labels: set[str] | None) -> tuple[str, str | None]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags, dir_fd=parent)
    with os.fdopen(fd, "rb", buffering=0) as source:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("launchd property list must be a regular file")
        return _metadata(source, labels)


def _read_job(folder: Path, parent: int, name: str, labels: set[str], jobs: _LaunchJobs) -> None:
    # A filename is useful when reporting uncertainty, never as proof of the label.
    candidates = labels & {Path(name).stem} or labels
    try:
        label, program = _job_fields(parent, name, labels)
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


def _scan_bundles(roots: Roots, search: _Search) -> dict[str, list[_Copy]]:
    indexed: dict[str, list[_Copy]] = defaultdict(list)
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


def _fields(
    path: Path, keys: set[str], search: _Search, *, command: str | None = None, optional: str | None = None
) -> dict[str, str] | None:
    try:
        return _manifest_fields(path, keys, command=command, optional=optional)
    except (OSError, ValueError):
        search.unreadable = True
        return None


def _version_field(value: str, search: _Search) -> str | None:
    if _VERSION.fullmatch(value):
        return value
    search.unreadable = True
    return None


def _extension_dir(directory: Path, search: _Search) -> bool:
    try:
        mode = directory.lstat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        search.unreadable = True
        return False
    if stat.S_ISLNK(mode):
        search.unsearched = True
        return False
    if not stat.S_ISDIR(mode):
        search.unreadable = True  # Something else stands where the folder belongs: what it held is not known.
        return False
    return True


def _extension_children(directory: Path, search: _Search) -> Iterator[Path]:
    if _extension_dir(directory, search):
        for child in search.children(directory):
            if _extension_dir(child, search):
                yield child


def _extensions(entry: RegistryEntry, roots: Roots, search: _Search) -> Iterator[_Copy]:
    if entry.install_kind == "browser-extension":
        ids = {identifier for identifier in entry.extension_ids if _CHROMIUM_ID.fullmatch(identifier)}
        search.unsearched |= len(ids) != len(set(entry.extension_ids))
        if not ids:
            return
        for store in CHROMIUM_STORES:
            for profile in _extension_children(roots.home / "Library/Application Support" / store, search):
                extensions = profile / "Extensions"
                if not _extension_dir(extensions, search):
                    continue
                for identifier in sorted(ids):
                    for version_dir in _extension_children(extensions / identifier, search):
                        fields = _fields(
                            version_dir / "manifest.json",
                            {"id", "version", "update_url"},
                            search,
                            optional="update_url",
                        )
                        if fields is not None and fields.get("id", identifier) == identifier:
                            version = _version_field(fields.get("version", ""), search)
                            if version is not None:
                                update = fields.get("update_url")
                                source = "browser-store" if update == _CHROME_STORE_UPDATE else None
                                reason = "unreadable" if update == "" else "cannot-be-known-from-disk"
                                yield _Copy(
                                    version_dir,
                                    version,
                                    identifier,
                                    "ok",
                                    source,
                                    source_reason=reason,
                                    basis="browser-profile",
                                    install_root=version_dir.parent,
                                )
        return

    ids = {identifier.lower() for identifier in entry.extension_ids if _EDITOR_ID.fullmatch(identifier)}
    search.unsearched |= any(not _EDITOR_ID.fullmatch(identifier) for identifier in entry.extension_ids)
    if not ids:
        return
    for store in _EDITOR_STORES:
        for directory in _extension_children(roots.home / store, search):
            fields = _fields(directory / "package.json", {"publisher", "name", "version"}, search)
            if fields is None:
                continue
            identifier = f"{fields.get('publisher', '')}.{fields.get('name', '')}"
            if not _EDITOR_ID.fullmatch(identifier):
                search.unreadable = True
            elif identifier.lower() in ids:
                version = _version_field(fields.get("version", ""), search)
                if version is not None:
                    yield _Copy(
                        directory,
                        version,
                        identifier.lower(),
                        "ok",
                        basis="package-metadata",
                        install_root=directory.parent / identifier.lower(),
                    )


def _package_program(path: Path, program: str | None, *, declared: bool = False) -> tuple[str | None, str]:
    if program is None:
        return None, "cannot-be-known-from-disk"
    relative = Path(program)
    if not relative.parts or relative.is_absolute() or ".." in relative.parts or "\x00" in program:
        return None, "unreadable"
    try:
        target = (path / relative).resolve(strict=True)
        if not target.is_relative_to(path):
            return None, "not-looked-at"
        return _program_state(target.stat().st_mode), "cannot-be-known-from-disk"
    except (FileNotFoundError, NotADirectoryError):
        return ("cannot-start" if declared else None), "cannot-be-known-from-disk"
    except (OSError, RuntimeError):
        return None, "unreadable"


def _package_copy(path: Path, template: str, search: _Search) -> _Copy | None:
    parts = Path(template).parts
    if "node_modules" in parts:
        package = parts[parts.index("node_modules") + 1 :]
        expected = "/".join(package) if package else path.name
        command = expected.rsplit("/", 1)[-1]
        fields = _fields(path / "package.json", {"name", "version", "bin"}, search, command=command)
        if fields is None:
            return None
        name = fields.get("name", "")
        if not re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", name):
            search.unreadable = True
            return None
        if not fnmatchcase(name, expected):
            return None
        version = _version_field(fields.get("version", ""), search)
        if version is None:
            return None
        state, reason = _package_program(path, fields.get("bin"), declared=True)
        return _Copy(path, version, name, state, "package-manager", state_reason=reason, basis="package-metadata")
    if "Cellar" in parts:
        version = _version_field(path.name, search)
        if version is None:
            return None
        formula = parts[parts.index("Cellar") + 1 : -1]
        identifier = formula[0] if len(formula) == 1 and glob.escape(formula[0]) == formula[0] else None
        state, reason = _package_program(path, f"bin/{identifier}" if identifier is not None else None)
        return _Copy(
            path,
            version,
            identifier,
            state,
            "package-manager",
            state_reason=reason,
            basis="package-metadata",
            install_root=path.parent,
        )
    if "pipx" in parts and "venvs" in parts:
        versions = []
        for metadata, mode in search.expand(path, ("lib", "python*", "site-packages", "*.dist-info")):
            if not stat.S_ISDIR(mode):
                continue
            name, _, value = metadata.name.removesuffix(".dist-info").partition("-")
            if re.sub(r"[-_.]+", "-", name.lower()) == re.sub(r"[-_.]+", "-", path.name.lower()):
                version = _version_field(value, search)
                if version:
                    versions.append(version)
        if not versions:
            return None
        version = max(versions, key=_version_key)
        name = parts[-1]
        identifier = name if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", name) else None
        state, reason = _package_program(path, f"bin/{identifier}" if identifier is not None else None)
        return _Copy(
            path,
            version,
            identifier,
            state,
            "package-manager",
            state_reason=reason,
            basis="package-metadata",
            other_versions=tuple(versions),
        )
    return _Copy(path)


def _install_facts(copies: dict[Path, _Copy], searched: bool, search: _Search) -> InstallFacts:
    missing = set()
    if search.unreadable:
        missing.add("unreadable")
    if not searched or search.unsearched:
        missing.add("not-looked-at")
    versions_missing = missing | {copy.version_reason for copy in copies.values() if copy.version is None}
    versions = {copy.version for copy in copies.values() if copy.version is not None}
    versions.update(version for copy in copies.values() for version in copy.other_versions)
    highest = max(
        copies.values(),
        key=lambda copy: (_version_key(copy.version) if copy.version else (), copy.version or "", copy.path),
        default=None,
    )
    return InstallFacts(
        copies=len({copy.install_root or copy.path for copy in copies.values()}),
        versions=tuple(sorted(versions, key=lambda version: (_version_key(version), version))),
        missing=tuple(sorted(missing)),
        versions_missing=tuple(sorted(versions_missing)),
        selection_missing=tuple(sorted(versions_missing if len(copies) > 1 else missing)),
        identifier=highest.identifier if highest else None,
        state=highest.state if highest else None,
        source=highest.source if highest else None,
        state_reason=highest.state_reason if highest else "cannot-be-known-from-disk",
        source_reason=highest.source_reason if highest else "cannot-be-known-from-disk",
        basis=highest.basis if highest else "file-metadata",
    )


def _discover_entry(
    entry: RegistryEntry, roots: Roots, bundles: dict[str, list[_Copy]], app_search: _Search, jobs: _LaunchJobs
) -> _DiscoveredAgent:
    extension = entry.install_kind in ("browser-extension", "editor-extension")
    search = _Search(unsearched=bool(entry.extension_ids) and not extension)
    anchors: dict[Path, None] = {}
    components: dict[tuple[str, Path], Component] = {}
    copies: dict[Path, _Copy] = {}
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
                brew_cask = roots.brew / "Caskroom"
                if bundle.source is None and bundle.source_reason != "unreadable" and brew_cask in bundle.path.parents:
                    bundle = replace(bundle, source="package-manager")
                copies[bundle.path] = bundle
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
        for template in entry.paths:
            native_claude = entry.slug == "claude-code" and template == _CLAUDE_NATIVE_PATH
            for path, mode in _template_paths((template,), roots, search):
                version_name = path.name
                version_store = path.parent if native_claude else None
                if native_claude and stat.S_ISDIR(mode):
                    program = search.location(path / "claude")
                    if program is None:
                        continue
                    if not program[0].is_relative_to(path):
                        search.unsearched = True
                        continue
                    path, mode = program
                if not is_install(mode):
                    continue
                if entry.install_kind == "package":
                    copy = _package_copy(path, template, search)
                    if copy is None:
                        continue
                else:
                    version = (
                        version_name
                        if native_claude
                        and _VERSION.fullmatch(version_name)
                        and _CLAUDE_NATIVE_VERSION.fullmatch(version_name)
                        else None
                    )
                    basename = Path(template).name
                    identifier = "claude" if native_claude else basename if glob.escape(basename) == basename else None
                    # K26 and AG1 identify the vendor installers' default layouts.
                    vendor_layout = native_claude or (
                        entry.slug == "antigravity-cli"
                        and template == "{home}/.local/bin/agy"
                        and path == roots.home / ".local/bin/agy"
                    )
                    copy = _Copy(
                        path,
                        version,
                        identifier,
                        _program_state(mode),
                        "vendor-download" if vendor_layout else None,
                        install_root=version_store,
                    )
                copies.setdefault(path, copy)
                found = True
                anchors[path] = None
                components[entry.install_kind, path] = _component(entry, path, entry.install_kind, "install path")
    elif extension and entry.extension_ids:
        searched = True
        for copy in _extensions(entry, roots, search):
            found = True
            copies[copy.path] = copy
            components[entry.install_kind, copy.path] = _component(
                entry, copy.path, entry.install_kind, "extension manifest"
            )
    install = _install_facts(copies, searched, search)

    if entry.install_kind in _SUPPORTED_KINDS:
        for path, mode in _template_paths(entry.helper_paths, roots, search):
            if stat.S_ISREG(mode):
                anchors[path] = None
                components.setdefault(("helper", path), _component(entry, path, "helper", "helper path"))

    programs = {}
    launchd_missing: set[str] = set()
    if entry.launchd_labels:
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
                launchd_missing.add("unreadable")
            elif label in jobs.unsearched or label in jobs.ambiguous:
                search.unsearched = True
                launchd_missing.add("not-looked-at")

    if found and not copies and not install.versions_missing:
        install = replace(install, versions_missing=("cannot-be-known-from-disk",))

    return _DiscoveredAgent(
        id=entry.slug,
        name=entry.name,
        known=True,
        installed=_installed(found, bool(components), searched, search),
        aliases=entry.aliases,
        version=install.versions[-1] if install.versions else None,
        install=install,
        version_anchors=tuple(
            (str(path), copies[path].version if path in copies else None)
            for path in sorted(anchors, key=lambda path: (-len(str(path)), path))
        ),
        components=tuple(components.values()),
        anchors=tuple(str(path) for path in anchors),
        launchd_programs=programs,
        interpreter_hosted=entry.interpreter_hosted,
        launchd_missing=tuple(sorted(launchd_missing)),
    )


def discover(entries: Iterable[RegistryEntry], roots: Roots) -> tuple[_DiscoveredAgent, ...]:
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


_Signal = Literal["tool-server-config", "known-vendor-signature", "background-service"]
_MCP_FILENAMES = {"mcp.json", "mcp_config.json"}
_SWEEP_CACHE_FOLDERS = frozenset({".npm", ".cache", ".cargo", ".rustup", ".gradle", ".m2", ".Trash"})
_MAX_SWEEP_ENTRIES = 4096
_MAX_CONFIG_DEPTH = 2
_CONFIG_ALIASES = {
    "claude-code": "claude",
    "codex-cli": "codex",
    "gemini-cli": "gemini",
    "antigravity-cli": "gemini",
}


@dataclass(frozen=True, order=True)
class PossibleTool:
    """An unassessed candidate for the scan caller to handle."""

    name: str
    signal: _Signal
    assessment: Literal["possible AI tool, not assessed"] = field(default="possible AI tool, not assessed", init=False)


@dataclass(frozen=True)
class UnlistedSweep:
    """Unassessed candidates and reasons for gaps in the sweep."""

    hits: tuple[PossibleTool, ...]
    missing: tuple[str, ...]


def _possible(name: str, signal: _Signal) -> PossibleTool:
    # Findings are text. Suppress control characters and bound the display name.
    display = "".join(char for char in name if char.isprintable()).strip()[:120]
    return PossibleTool(display or "Unnamed tool", signal)


def _config_signals(home: Path, known: set[Path], search: _Search) -> Iterator[PossibleTool]:
    remaining = _MAX_SWEEP_ENTRIES

    def scan(fd: int, depth: int, label: str = "", *, use_child_name: bool = False) -> Iterator[PossibleTool]:
        nonlocal remaining
        with os.scandir(fd) as entries:
            for entry in entries:
                if depth < 0:
                    if not entry.name.startswith(".") or home / entry.name in known:
                        continue
                    if entry.name in _SWEEP_CACHE_FOLDERS:
                        search.unsearched = True
                        continue
                    remaining = _MAX_SWEEP_ENTRIES
                    child_label = entry.name.removeprefix(".")
                else:
                    if use_child_name and home / ".config" / entry.name in known:
                        continue
                    if remaining == 0:
                        search.unsearched = True
                        return
                    remaining -= 1
                    child_label = entry.name if use_child_name else label
                    if entry.name in _MCP_FILENAMES and entry.is_file(follow_symlinks=False):
                        yield _possible(label, "tool-server-config")
                if entry.is_symlink():
                    search.unsearched = True
                elif entry.is_dir(follow_symlinks=False):
                    if depth == _MAX_CONFIG_DEPTH:
                        search.unsearched = True
                    else:
                        try:
                            with _directory_fd(entry.name, fd) as child:
                                yield from scan(
                                    child, depth + 1, child_label, use_child_name=depth < 0 and entry.name == ".config"
                                )
                        except FileNotFoundError:
                            continue
                        except OSError:
                            search.unreadable = True

    try:
        with _directory_fd(home) as fd:
            yield from scan(fd, -1)
    except FileNotFoundError:
        return
    except OSError:
        search.unreadable = True


def _signed_signals(
    entries: tuple[RegistryEntry, ...],
    roots: Roots,
    signed_apps: Mapping[Path, str | None] | None,
    search: _Search,
) -> set[Path]:
    if signed_apps is None or not roots.applications:
        search.unsearched = True
        return set()
    teams = {entry.team_id for entry in entries if entry.team_id}
    listed = {identifier.casefold() for entry in entries for identifier in entry.bundle_ids}
    apps = set()
    for identifier, bundles in _scan_bundles(roots, search).items():
        if identifier.casefold() in listed:
            continue
        for bundle in bundles:
            if bundle.path not in signed_apps:
                search.unsearched = True
            elif signed_apps[bundle.path] in teams:
                apps.add(bundle.path)
    return apps


def _service_signals(
    entries: tuple[RegistryEntry, ...], roots: Roots, apps: set[Path], search: _Search
) -> Iterator[PossibleTool]:
    if not roots.system_launch_agents:
        search.unsearched = True
    listed = {label for entry in entries for label in entry.launchd_labels}
    for folder in (roots.home / "Library" / "LaunchAgents", *roots.system_launch_agents):
        try:
            if folder.is_symlink():
                search.unsearched = True
                continue
            with _directory_fd(folder) as fd:
                for name in sorted(os.listdir(fd)):
                    if not name.endswith(".plist"):
                        continue
                    try:
                        label, program = _job_fields(fd, name, None)
                        if label in listed:
                            continue
                        if program is None or not Path(program).is_absolute():
                            search.unsearched = True
                            continue
                        location = search.location(Path(program))
                        if location is not None and stat.S_ISREG(location[1]):
                            if any(location[0].is_relative_to(app) for app in apps):
                                yield _possible(label, "background-service")
                    except _MetadataNotRead:
                        search.unsearched = True
                    except (OSError, ValueError):
                        search.unreadable = True
        except FileNotFoundError:
            continue
        except OSError:
            search.unreadable = True


def sweep_unlisted(
    entries: Iterable[RegistryEntry],
    roots: Roots,
    *,
    signed_apps: Mapping[Path, str | None] | None = None,
    known_config_dirs: Iterable[Path] = (),
) -> UnlistedSweep:
    """Find unassessed tool signals using filenames and caller-verified app signatures."""
    entries = tuple(entries)
    search = _Search()
    names = {name for entry in entries for name in (entry.slug, *entry.extra_aliases)}
    names.update(_CONFIG_ALIASES[slug] for slug in names & _CONFIG_ALIASES.keys())
    known = set(known_config_dirs)
    for name in names:
        known.update((roots.home / f".{name}", roots.home / ".config" / name))
    hits = set(_config_signals(roots.home, known, search))
    apps = _signed_signals(entries, roots, signed_apps, search)
    hits.update(_possible(app.stem, "known-vendor-signature") for app in apps)
    hits.update(_service_signals(entries, roots, apps, search))
    missing = []
    if search.unsearched:
        missing.append("not-looked-at")
    if search.unreadable:
        missing.append("unreadable")
    return UnlistedSweep(tuple(sorted(hits)), tuple(missing))

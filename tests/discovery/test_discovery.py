from __future__ import annotations

import json
import plistlib
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from vigil.discovery import Roots, discover
from vigil.registry import RegistryEntry, Tri, TriValue
from vigil.runstate import ProcessInfo, compute_run_states

_BUNDLE = "example.agent"
_REASON = "Offers a fixture agent."


@pytest.fixture
def roots(tmp_path: Path) -> Roots:
    home = tmp_path / "home[fixture]"
    applications = (tmp_path / "Applications", home / "Applications")
    brew = tmp_path / "brew"
    for directory in (*applications, brew):
        directory.mkdir(parents=True)
    return Roots(home=home, applications=applications, brew=brew)


def _entry(slug: str = "example-agent", **options: object) -> RegistryEntry:
    values = {
        "slug": slug,
        "name": "Example Agent",
        "install_kind": "app",
        "tier": "agent",
        "tier_reason": _REASON,
        "tier_basis": "vendor-documentation",
        "tier_claims": ("D1",),
        **options,
    }
    return RegistryEntry(**values)


def _app(folder: Path, name: str, bundle_id: str, version: object, fmt: plistlib.PlistFormat) -> Path:
    app = folder / name
    contents = app / "Contents"
    contents.mkdir(parents=True)
    info = {"CFBundleIdentifier": bundle_id}
    if version is not None:
        info["CFBundleShortVersionString"] = version
    (contents / "Info.plist").write_bytes(plistlib.dumps(info, fmt=fmt))
    return app


@pytest.mark.happy
def test_roots_is_a_frozen_value(roots: Roots) -> None:
    assert roots.home.is_absolute()
    assert isinstance(roots.applications, tuple)
    with pytest.raises(FrozenInstanceError):
        roots.home = roots.brew  # type: ignore[misc]


@pytest.mark.unhappy
def test_roots_rejects_relative_roots(roots: Roots) -> None:
    with pytest.raises(ValueError, match="absolute"):
        Roots(home=Path("fixture"), applications=roots.applications, brew=roots.brew)
    with pytest.raises(ValueError, match="tuple"):
        Roots(home=roots.home, applications=list(roots.applications), brew=roots.brew)  # type: ignore[arg-type]


@pytest.mark.happy
def test_discover_reads_bundle_ids_and_versions_in_xml_and_binary(roots: Roots) -> None:
    first = _app(roots.applications[0], "Renamed.app", _BUNDLE, "2.9", plistlib.FMT_XML)
    second = _app(roots.applications[1], ".Another Name.app", _BUNDLE, "2.10", plistlib.FMT_BINARY)
    _app(roots.applications[0], "Example Agent.app", "example.unrelated", "9", plistlib.FMT_XML)

    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)

    assert (agent.id, agent.name, agent.known) == ("example-agent", "Example Agent", True)
    assert agent.aliases == (f"app:{_BUNDLE}",)
    assert agent.installed == TriValue(Tri.YES)
    assert agent.version == "2.10"
    assert set(agent.anchors) == {str(first.resolve()), str(second.resolve())}
    assert {(c.kind, c.path, c.join, c.source) for c in agent.components} == {
        ("app", str(first.resolve()), "exact", "Info.plist"),
        ("app", str(second.resolve()), "exact", "Info.plist"),
    }

    path = second / "Contents" / "MacOS" / "Example"
    state = compute_run_states((agent,), [ProcessInfo(45, 1, 501, str(path.resolve()))], {}, uid=501, self_pid=99)
    assert state[agent.id].state == "running"
    assert state[agent.id].processes[0].via == "exe"


@pytest.mark.happy
def test_discover_version_prefers_release_over_text_suffix(roots: Roots) -> None:
    _app(roots.applications[0], "Preview.app", _BUNDLE, "3.1-rc2", plistlib.FMT_BINARY)
    _app(roots.applications[1], "Release.app", _BUNDLE, "3.1", plistlib.FMT_XML)
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)
    assert agent.version == "3.1"


@pytest.mark.happy
def test_discover_installed_bundle_with_no_usable_version(roots: Roots) -> None:
    app = _app(roots.applications[0], "Fixture.app", _BUNDLE, 10, plistlib.FMT_XML)
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)
    assert agent.installed.state == Tri.YES
    assert agent.version is None
    assert agent.anchors == (str(app.resolve()),)


@pytest.mark.happy
@pytest.mark.parametrize("folders", [("Utilities",), ("Vendor", "Tools")])
def test_discover_finds_apps_in_subfolders(roots: Roots, folders: tuple[str, ...]) -> None:
    app = _app(roots.applications[0].joinpath(*folders), "Fixture.app", _BUNDLE, "1", plistlib.FMT_BINARY)

    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)

    assert agent.installed == TriValue(Tri.YES)
    assert agent.anchors == (str(app.resolve()),)


@pytest.mark.unhappy
def test_discover_unsearched_subfolder_beyond_depth_limit_is_unknown(
    roots: Roots, monkeypatch: pytest.MonkeyPatch
) -> None:
    boundary = roots.applications[0] / "Vendor" / "Tools" / "Extras"
    _app(boundary, "Fixture.app", _BUNDLE, "1", plistlib.FMT_XML)
    original = Path.iterdir

    def iterdir(path: Path):
        if path == boundary:
            pytest.fail("Discovery opened a folder beyond the depth limit")
        return original(path)

    monkeypatch.setattr(Path, "iterdir", iterdir)
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)

    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "not-looked-at"
    assert agent.anchors == ()


@pytest.mark.unhappy
def test_discover_does_not_search_inside_bundles_or_follow_subfolder_symlinks(roots: Roots) -> None:
    outer = _app(roots.applications[0], "Host.app", "example.host", "1", plistlib.FMT_XML)
    nested = outer / "Contents" / "Resources"
    nested_app = _app(nested, "Fixture.app", _BUNDLE, "1", plistlib.FMT_BINARY)
    (roots.applications[0] / "Resources").symlink_to(nested, target_is_directory=True)
    (roots.applications[0] / "Nested Alias.app").symlink_to(nested_app, target_is_directory=True)

    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)

    assert agent.installed == TriValue(Tri.NO)
    assert agent.anchors == ()


@pytest.mark.happy
@pytest.mark.parametrize("link_name", ["VendorLink", "VendorLink.app"])
def test_discover_known_app_stays_installed_despite_unsearched_symlink(roots: Roots, link_name: str) -> None:
    external = roots.home / "VendorApps"
    external.mkdir()
    (roots.applications[0] / link_name).symlink_to(external, target_is_directory=True)
    app = _app(roots.applications[1], "Fixture.app", _BUNDLE, "1", plistlib.FMT_XML)

    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)

    assert agent.installed == TriValue(Tri.YES)
    assert agent.anchors == (str(app.resolve()),)


@pytest.mark.unhappy
@pytest.mark.parametrize("link_name", ["VendorLink", "VendorLink.app"])
def test_discover_symlinked_app_folders_leave_absence_unknown(
    roots: Roots, monkeypatch: pytest.MonkeyPatch, link_name: str
) -> None:
    external = roots.home / "VendorApps"
    _app(external, "Fixture.app", _BUNDLE, "1", plistlib.FMT_XML)
    (roots.applications[0] / link_name).symlink_to(external, target_is_directory=True)
    original = Path.iterdir

    def iterdir(path: Path):
        if path.resolve() == external.resolve():
            pytest.fail("Discovery followed a directory symlink")
        return original(path)

    monkeypatch.setattr(Path, "iterdir", iterdir)
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)

    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "not-looked-at"
    assert agent.anchors == ()


@pytest.mark.happy
def test_discover_expands_native_and_package_paths_and_resolves_symlinks(roots: Roots) -> None:
    program = roots.home / "native program"
    program.touch()
    binary = roots.home / "binary"
    binary.symlink_to(program)
    package = roots.brew / "lib" / "node_modules" / "fixture-agent"
    package.mkdir(parents=True)
    (package / "package.json").write_text(json.dumps({"name": "fixture-agent", "version": "1.0"}), encoding="utf-8")
    hidden = package.parent / ".leftover"
    hidden.mkdir()
    entries = (
        _entry("cli-program", install_kind="native-program", paths=("{home}/binary",)),
        _entry(
            "cli-package",
            install_kind="package",
            interpreter_hosted=True,
            paths=("{brew}/lib/node_modules/*", "{brew}/lib/node_modules/fixture-agent"),
        ),
    )

    native, packaged = discover(entries, roots)

    assert [agent.id for agent in (native, packaged)] == [entry.slug for entry in entries]
    assert all(agent.installed == TriValue(Tri.YES) for agent in (native, packaged))
    assert native.anchors == (str(program.resolve()),)
    assert packaged.anchors == (str(package.resolve()),)
    assert packaged.interpreter_hosted is True
    assert [(c.kind, c.path, c.join) for c in native.components] == [
        ("native-program", str(program.resolve()), "exact")
    ]
    assert [(c.kind, c.path, c.join) for c in packaged.components] == [("package", str(package.resolve()), "exact")]


@pytest.mark.happy
def test_discover_glob_checks_readable_locations_for_a_match(roots: Roots) -> None:
    package = roots.home / "versions" / "node18" / "lib" / "fixture"
    package.mkdir(parents=True)
    (agent,) = discover((_entry(install_kind="package", paths=("{home}/versions/node[12]?/**/fixture",)),), roots)
    assert agent.installed.state == Tri.YES
    assert agent.anchors == (str(package.resolve()),)


@pytest.mark.happy
def test_discover_adds_bundled_and_external_helpers_without_counting_them_as_installs(roots: Roots) -> None:
    app = _app(roots.applications[0], "Fixture.app", _BUNDLE, "1.0", plistlib.FMT_XML)
    helper = app / "Contents" / "helper"
    helper.touch()
    outside = roots.home / "external-helper"
    outside.touch()

    (agent,) = discover(
        (_entry(bundle_ids=(_BUNDLE,), bundle_helpers=("Contents/helper",), helper_paths=("{home}/external-*",)),),
        roots,
    )

    assert agent.installed.state == Tri.YES
    assert set(agent.anchors) == {str(app.resolve()), str(outside.resolve())}
    assert {c.path for c in agent.components if c.kind == "helper"} == {str(helper.resolve()), str(outside.resolve())}


@pytest.mark.unhappy
def test_discover_can_match_a_helper_without_asserting_the_host_is_installed(roots: Roots) -> None:
    helper = roots.home / "helper"
    helper.touch()
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,), helper_paths=("{home}/helper",)),), roots)
    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "cannot-be-known-from-disk"
    assert agent.anchors == (str(helper.resolve()),)


@pytest.mark.unhappy
def test_discover_reports_no_after_readable_locations_are_checked(roots: Roots) -> None:
    _app(roots.applications[0] / "Vendor" / "Tools", "Unrelated.app", "example.unrelated", "1", plistlib.FMT_XML)
    entries = (
        _entry(bundle_ids=(_BUNDLE,)),
        _entry("cli-package", install_kind="package", paths=("{brew}/missing", "{home}/versions/*/agent")),
    )
    agents = discover(entries, roots)
    assert all(agent.installed == TriValue(Tri.NO) and agent.anchors == () for agent in agents)


@pytest.mark.happy
def test_discover_consumes_entry_iterables_once(roots: Roots) -> None:
    app = _app(roots.applications[0], "Fixture.app", _BUNDLE, "1", plistlib.FMT_XML)
    entries = (_entry(bundle_ids=(_BUNDLE,)) for _ in range(1))
    (agent,) = discover(entries, roots)
    assert agent.anchors == (str(app.resolve()),)


@pytest.mark.unhappy
def test_discover_unconfigured_application_folders_are_unknown(roots: Roots) -> None:
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), Roots(roots.home, (), roots.brew))
    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "not-looked-at"


@pytest.mark.unhappy
def test_discover_does_not_use_app_path_as_bundle_identity(roots: Roots) -> None:
    unrelated = _app(roots.applications[1], "Unrelated.app", "example.unrelated", "1", plistlib.FMT_XML)
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,), paths=(str(unrelated),)),), roots)
    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "not-looked-at"
    assert not agent.anchors


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "failure", ["application directory", "application subfolder", "path glob", "literal path", "nested glob"]
)
def test_discover_unreadable_locations_are_unknown(roots: Roots, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    denied = (roots.applications[0] if failure == "application subfolder" else roots.home) / "denied"
    denied.mkdir()
    original_iterdir = Path.iterdir
    original_resolve = Path.resolve

    def iterdir(path: Path):
        if path == (roots.applications[1] if failure == "application directory" else denied):
            raise PermissionError
        return original_iterdir(path)

    def resolve(path: Path, strict: bool = False):
        if failure == "literal path" and path == denied:
            raise PermissionError
        return original_resolve(path, strict=strict)

    monkeypatch.setattr(Path, "iterdir", iterdir)
    monkeypatch.setattr(Path, "resolve", resolve)
    if failure.startswith("application"):
        entry = _entry(bundle_ids=(_BUNDLE,))
    else:
        patterns = {
            "path glob": "{home}/denied/*",
            "literal path": "{home}/denied",
            "nested glob": "{home}/**/agent",
        }
        entry = _entry(install_kind="package", paths=(patterns[failure],))

    (agent,) = discover((entry,), roots)
    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "unreadable"


@pytest.mark.unhappy
@pytest.mark.parametrize("contents", [None, b"<?xml version='1.0'?><plist><dict>", b"not a plist"])
def test_discover_unreadable_bundle_does_not_turn_into_absence(roots: Roots, contents: bytes | None) -> None:
    app = roots.applications[0] / "Fixture.app" / "Contents"
    app.mkdir(parents=True)
    if contents is not None:
        (app / "Info.plist").write_bytes(contents)
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)
    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "unreadable"


@pytest.mark.unhappy
@pytest.mark.parametrize("link", ["Contents", "Contents/Info.plist"])
def test_discover_does_not_follow_bundle_metadata_symlinks(roots: Roots, link: str) -> None:
    candidate = _app(roots.applications[0], "Fixture.app", _BUNDLE, "1", plistlib.FMT_XML)
    metadata = candidate / link
    other = roots.home / metadata.name
    metadata.rename(other)
    metadata.symlink_to(other)

    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)

    assert agent.installed.reason == "unreadable"
    assert agent.anchors == ()


@pytest.mark.happy
def test_discover_found_install_stays_yes_with_an_unreadable_candidate(roots: Roots) -> None:
    (roots.applications[0] / "Broken.app").mkdir()
    app = _app(roots.applications[1], "Fixture.app", _BUNDLE, "1", plistlib.FMT_BINARY)
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,), launchd_labels=("example.job",)),), roots)
    assert agent.installed == TriValue(Tri.YES)
    assert agent.anchors == (str(app.resolve()),)
    assert not agent.launchd_programs


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "options",
    [
        {"install_kind": "browser-extension", "extension_ids": ("example-extension",)},
        {"install_kind": "editor-extension", "extension_ids": ("example-editor",)},
        {"install_kind": "built-in-feature", "bundle_ids": (_BUNDLE,)},
        {"install_kind": "package", "launchd_labels": ("example.job",)},
        {"install_kind": "package", "paths": ("{brew}/missing",), "launchd_labels": ("example.job",)},
    ],
)
def test_discover_preserves_scope_gaps(roots: Roots, options: dict) -> None:
    _app(roots.applications[0], "Fixture.app", _BUNDLE, "1", plistlib.FMT_BINARY)
    (agent,) = discover((_entry(**options),), roots)
    assert agent.installed.state == Tri.UNKNOWN
    assert agent.installed.reason == "not-looked-at"
    assert agent.anchors == ()
    assert agent.components == ()
    assert not agent.launchd_programs


@pytest.mark.happy
def test_discover_uses_newest_native_claude_version_without_running_programs(roots, monkeypatch):
    from vigil.registry import KNOWN_AGENTS

    entry = next(entry for entry in KNOWN_AGENTS if entry.slug == "claude-code")
    versions = roots.home / ".local/share/claude/versions"
    newest = versions / "2.10.0/claude"
    newest.parent.mkdir(parents=True)
    newest.touch()
    older = versions / "2.9.9"
    older.touch()
    (versions / "2.10.0-preview.1").touch()
    (versions / "2.11.0").mkdir()  # An empty staging folder is not a native install.

    def blocked(*args, **kwargs):
        pytest.fail("native version discovery opened a file")

    monkeypatch.setattr(Path, "open", blocked)
    (found,) = discover((entry,), roots)
    assert found.installed == TriValue(Tri.YES)
    assert found.version == "2.10.0"
    assert str(newest.resolve()) in found.anchors
    assert str(older.resolve()) in found.anchors


@pytest.mark.unhappy
def test_discover_leaves_native_claude_version_unknown_for_an_invalid_name(roots):
    from vigil.registry import KNOWN_AGENTS

    entry = next(entry for entry in KNOWN_AGENTS if entry.slug == "claude-code")
    candidate = roots.home / ".local/share/claude/versions/2.invented-marker"
    candidate.parent.mkdir(parents=True)
    candidate.touch()
    (found,) = discover((entry,), roots)
    assert found.installed == TriValue(Tri.YES)
    assert found.version is None


@pytest.mark.happy
def test_discover_install_facts_choose_the_highest_distinct_bundle(roots: Roots) -> None:
    """An alias does not create a copy, and state and source come from the highest version."""
    first = _app(roots.applications[0], "First.app", _BUNDLE, "2.9", plistlib.FMT_XML)
    highest = _app(roots.applications[1], "Highest.app", "example.second", "2.10", plistlib.FMT_BINARY)
    (roots.applications[0] / "Alias.app").symlink_to(highest, target_is_directory=True)
    for app in (first, highest):
        info = app / "Contents/Info.plist"
        fields = plistlib.loads(info.read_bytes())
        fields["CFBundleExecutable"] = "fixture"
        info.write_bytes(plistlib.dumps(fields, fmt=plistlib.FMT_BINARY))
    executable = first / "Contents/MacOS/fixture"
    executable.parent.mkdir()
    executable.touch()
    executable.chmod(0o700)
    receipt = highest / "Contents/_MASReceipt/receipt"
    receipt.parent.mkdir()
    receipt.touch()
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE, "example.second")),), roots)
    facts = agent.install
    assert facts.copies == 2 and facts.versions == ("2.9", "2.10")
    assert facts.identifier == "example.second"
    assert facts.state == "cannot-start" and facts.source == "app-store"
    assert not facts.missing and not facts.versions_missing


@pytest.mark.unhappy
def test_discover_install_facts_do_not_repeat_malformed_metadata(roots: Roots) -> None:
    """Unreadable metadata leaves gaps, with no traversal or raw values in the install facts."""
    app = _app(roots.applications[0], "Example.app", _BUNDLE, {"fixture-marker": 1}, plistlib.FMT_XML)
    info = app / "Contents/Info.plist"
    fields = plistlib.loads(info.read_bytes())
    fields["CFBundleExecutable"] = "../fixture-marker"
    info.write_bytes(plistlib.dumps(fields))
    broken = _app(roots.applications[1], "Broken.app", _BUNDLE, "1.0", plistlib.FMT_XML)
    (broken / "Contents/Info.plist").write_bytes(b"x" * (1024 * 1024 + 1))

    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), roots)
    facts = agent.install
    assert agent.installed.state is Tri.YES
    assert facts.copies == 1 and facts.missing == ("unreadable",)
    assert facts.state is None and facts.state_reason == "unreadable"
    assert facts.versions == () and facts.versions_missing == ("unreadable",)
    assert "fixture-marker" not in repr(facts) and str(app) not in repr(facts)


@pytest.mark.unhappy
def test_discover_install_facts_report_unsearched_locations(roots: Roots) -> None:
    """Without application folders, zero copies and no versions would be false."""
    (agent,) = discover((_entry(bundle_ids=(_BUNDLE,)),), Roots(roots.home, (), roots.brew))
    assert agent.install.missing == ("not-looked-at",)
    assert agent.install.versions_missing == ("not-looked-at",)
    assert agent.install.identifier is None


@pytest.mark.happy
def test_chromium_stores_is_public_with_the_four_browser_data_folders() -> None:
    from vigil.discovery import CHROMIUM_STORES

    assert CHROMIUM_STORES == ("Google/Chrome", "Chromium", "Microsoft Edge", "BraveSoftware/Brave-Browser")


@pytest.mark.unhappy
def test_discovery_keeps_no_private_alias_for_the_chromium_stores() -> None:
    import vigil.discovery

    assert not hasattr(vigil.discovery, "_CHROMIUM_STORES")


@pytest.mark.unhappy
def test_discover_reports_a_file_in_place_of_a_browser_folder_as_unreadable(tmp_path: Path) -> None:
    """Found by the bad-input harness (check 2): a file where a browser's profile store belongs was read as no
    browser at all, so the extension was reported as not installed, a checked fact."""
    from vigil.discovery import Roots, discover
    from vigil.registry import KNOWN_AGENTS, Tri

    home = tmp_path / "home"
    store = home / "Library" / "Application Support" / "Google"
    store.mkdir(parents=True)
    (store / "Chrome").write_text("not a folder", encoding="utf-8")
    entry = next(e for e in KNOWN_AGENTS if e.slug == "claude-in-chrome")
    (found,) = discover([entry], Roots(home=home, applications=(), brew=tmp_path / "brew"))
    assert found.installed.state is Tri.UNKNOWN and found.installed.reason == "unreadable"

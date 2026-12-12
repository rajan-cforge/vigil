from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from vigil import discovery
from vigil.discovery import Roots, discover
from vigil.registry import RegistryEntry, Tri

_CHROME_ID = "abcdefghijklmnopabcdefghijklmnop"


@pytest.fixture
def manifest_roots(tmp_path):
    home = tmp_path / "home"
    brew = tmp_path / "brew"
    home.mkdir()
    brew.mkdir()
    return Roots(home, (), brew)


def _entry(kind, *, paths=(), ids=()):
    return RegistryEntry(
        slug="fixture-agent",
        name="Fixture Agent",
        install_kind=kind,
        tier="agent",
        tier_reason="Offers a fixture agent.",
        tier_basis="vendor-documentation",
        tier_claims=("D1",),
        paths=paths,
        extension_ids=ids,
    )


def _chrome(roots: Roots, extension_id: str = _CHROME_ID) -> Path:
    return (
        roots.home
        / "Library/Application Support/Google/Chrome/Default/Extensions"
        / extension_id
        / "1.0.0_0/manifest.json"
    )


def _write(path: Path, fields: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(fields), encoding="utf-8")


@pytest.mark.happy
@pytest.mark.parametrize("store", ["Google/Chrome", "Chromium", "Microsoft Edge", "BraveSoftware/Brave-Browser"])
def test_discover_uses_the_public_chromium_store_list(manifest_roots: Roots, store: str) -> None:
    """Each supported browser root is public and is searched by extension discovery."""
    assert store in discovery.CHROMIUM_STORES
    profile = manifest_roots.home / "Library/Application Support" / store / "Default"
    _write(profile / "Extensions" / _CHROME_ID / "1.0_0/manifest.json", {"version": "1.0"})
    (agent,) = discover((_entry("browser-extension", ids=(_CHROME_ID,)),), manifest_roots)
    assert agent.installed.state is Tri.YES


@pytest.mark.happy
@pytest.mark.parametrize("install_kind", ["browser-extension", "editor-extension"])
def test_discover_reports_manifest_id_and_version(manifest_roots, monkeypatch, install_kind):
    if install_kind == "browser-extension":
        manifest = _chrome(manifest_roots)
        fields = {
            "manifest_version": 3,
            "version": "2.4.1",
            "update_url": "https://clients2.google.com/service/update2/crx",
        }
        extension_id = _CHROME_ID
    else:
        manifest = manifest_roots.home / ".vscode/extensions/fixture-folder/package.json"
        fields = {"publisher": "Example", "name": "Fixture", "version": "2.4.1"}
        extension_id = "example.fixture"
    fields["contributes"] = {"configuration": {"version": "9.9", "default": "invented"}}
    _write(manifest, fields)
    settings = manifest.parent / "settings.json"
    _write(settings, {"version": "7.0"})
    opened_names = []
    original = os.open

    def tracked(file, *args, **kwargs):
        opened_names.append(Path(file).name)
        return original(file, *args, **kwargs)

    monkeypatch.setattr(os, "open", tracked)
    (result,) = discover((_entry(install_kind, ids=(extension_id,)),), manifest_roots)

    assert result.installed.state is Tri.YES
    assert result.version == "2.4.1"
    assert result.components[0].kind == install_kind
    assert not result.anchors
    assert "settings.json" not in opened_names
    assert result.install.identifier == extension_id
    assert result.install.state == "ok"
    assert result.install.source == ("browser-store" if install_kind == "browser-extension" else None)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "body", [b'{"version": false}', b'{"version": "1.0", "ignored": [1,]}', b"[" * 80, b"x" * 524289]
)
def test_discover_reports_unreadable_manifest_without_treating_it_as_absent(manifest_roots, body):
    manifest = _chrome(manifest_roots)
    manifest.parent.mkdir(parents=True)
    manifest.write_bytes(body)
    (result,) = discover((_entry("browser-extension", ids=(_CHROME_ID,)),), manifest_roots)
    assert result.installed.state is Tri.UNKNOWN
    assert result.installed.reason == "unreadable"


@pytest.mark.unhappy
@pytest.mark.parametrize("kind", ["browser-extension", "editor-extension"])
def test_discover_reports_absent_registry_extension_when_only_another_id_exists(manifest_roots, kind):
    if kind == "browser-extension":
        _write(_chrome(manifest_roots, "ponmlkjihgfedcbaponmlkjihgfedcba"), {"version": "1.0"})
        expected = _CHROME_ID
    else:
        _write(
            manifest_roots.home / ".vscode/extensions/example.fixture-1.0/package.json",
            {"publisher": "another", "name": "fixture", "version": "1.0"},
        )
        expected = "example.fixture"
    (result,) = discover((_entry(kind, ids=(expected,)),), manifest_roots)
    assert result.installed.state is Tri.NO


@pytest.mark.happy
@pytest.mark.parametrize("manager", ["npm", "pipx", "brew"])
def test_discover_reads_versions_from_registry_package_locations(manifest_roots, manager):
    home, brew = manifest_roots.home, manifest_roots.brew
    if manager == "npm":
        template = "{brew}/lib/node_modules/@example/fixture"
        install = brew / "lib/node_modules/@example/fixture"
        _write(install / "package.json", {"name": "@example/fixture", "version": "4.5.6", "private": True})
    elif manager == "pipx":
        template = "{home}/.local/pipx/venvs/fixture-tool"
        install = home / ".local/pipx/venvs/fixture-tool"
        (install / "lib/python3.12/site-packages/fixture_tool-4.5.6.dist-info").mkdir(parents=True)
    else:
        template = "{brew}/Cellar/fixture/*"
        install = brew / "Cellar/fixture/4.5.6"
        install.mkdir(parents=True)
        (install.parent / "3.0").mkdir()
    (result,) = discover((_entry("package", paths=(template,)),), manifest_roots)
    assert result.installed.state is Tri.YES
    assert result.version == "4.5.6"
    assert str(install.resolve()) in result.anchors
    assert result.install.source == "package-manager"
    assert result.install.identifier == {"npm": "@example/fixture", "pipx": "fixture-tool", "brew": "fixture"}[manager]
    assert result.install.copies == 1
    assert result.install.versions == (("3.0", "4.5.6") if manager == "brew" else ("4.5.6",))


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "template", ["{brew}/lib/node_modules/fixture", "{home}/.local/pipx/venvs/fixture", "{brew}/Cellar/fixture/*"]
)
def test_discover_reports_absent_registry_package_locations(manifest_roots, template):
    (result,) = discover((_entry("package", paths=(template,)),), manifest_roots)
    assert result.installed.state is Tri.NO


@pytest.mark.unhappy
def test_discover_does_not_attribute_an_npm_manifest_with_a_different_name(manifest_roots):
    manifest = manifest_roots.brew / "lib/node_modules/fixture/package.json"
    _write(manifest, {"name": "unrelated", "version": "4.5.6"})
    (result,) = discover((_entry("package", paths=("{brew}/lib/node_modules/fixture",)),), manifest_roots)
    assert result.installed.state is Tri.NO
    assert result.version is None


@pytest.mark.unhappy
def test_discover_skips_linked_chromium_extension_roots(manifest_roots, tmp_path, monkeypatch):
    manifest = _chrome(manifest_roots)
    extension_root = manifest.parents[2]
    storage = tmp_path / "invented-storage"
    _write(storage / _CHROME_ID / "1.0.0_0/manifest.json", {"version": "2.0"})
    extension_root.parent.mkdir(parents=True)
    extension_root.symlink_to(storage, target_is_directory=True)

    def cannot_open(*args, **kwargs):
        pytest.fail("discovery opened a manifest below a linked extension root")

    monkeypatch.setattr(os, "open", cannot_open)
    (result,) = discover((_entry("browser-extension", ids=(_CHROME_ID,)),), manifest_roots)
    assert result.installed.state is Tri.UNKNOWN
    assert result.installed.reason == "not-looked-at"


@pytest.mark.happy
def test_discover_selects_highest_version_from_multiple_chromium_profiles(manifest_roots):
    older = _chrome(manifest_roots)
    newer = older.parents[4] / "Profile 2/Extensions" / _CHROME_ID / "12.0.0_0/manifest.json"
    _write(older, {"version": "9.0.2", "ignored": [{"arbitrary": [1e20, -0.2, None, "あ"]}]})
    _write(newer, {"version": "12.0.0"})
    (result,) = discover((_entry("browser-extension", ids=(_CHROME_ID,)),), manifest_roots)
    assert result.installed.state is Tri.YES
    assert result.version == "12.0.0"
    assert len(result.components) == 2


@pytest.mark.happy
@pytest.mark.parametrize("bin_field", ["bin/fixture", {"fixture": "./bin/fixture", "unrelated": "another"}])
def test_discover_npm_install_state_checks_declared_program(manifest_roots, bin_field):
    """A declared command can be checked through executable metadata without running the command."""
    install = manifest_roots.brew / "lib/node_modules/fixture"
    _write(install / "package.json", {"name": "fixture", "version": "1.0", "bin": bin_field})
    program = install / "bin/fixture"
    program.parent.mkdir()
    program.touch()
    program.chmod(0o700)
    (result,) = discover((_entry("package", paths=("{brew}/lib/node_modules/fixture",)),), manifest_roots)
    assert result.install.state == "ok"
    program.unlink()
    (result,) = discover((_entry("package", paths=("{brew}/lib/node_modules/fixture",)),), manifest_roots)
    assert result.install.state == "cannot-start"


@pytest.mark.unhappy
@pytest.mark.parametrize("bin_field", ["../not-a-program", {"fixture": False}, {"fixture": "\x00"}])
def test_discover_npm_install_state_leaves_malformed_program_unknown(manifest_roots, bin_field):
    """An otherwise attributable copy can have unreadable or unsafe command metadata."""
    install = manifest_roots.brew / "lib/node_modules/fixture"
    _write(install / "package.json", {"name": "fixture", "version": "1.0", "bin": bin_field})
    (result,) = discover((_entry("package", paths=("{brew}/lib/node_modules/fixture",)),), manifest_roots)
    assert result.install.identifier == "fixture"
    assert result.install.state is None and result.install.state_reason == "unreadable"


@pytest.mark.unhappy
def test_discover_keeps_browser_install_when_only_source_is_malformed(manifest_roots):
    """Malformed optional provenance does not erase a confirmed extension or its version."""
    _write(_chrome(manifest_roots), {"version": "2.0", "update_url": {"fixture-marker": False}})
    (result,) = discover((_entry("browser-extension", ids=(_CHROME_ID,)),), manifest_roots)
    assert result.installed.state is Tri.YES
    assert result.install.versions == ("2.0",)
    assert result.install.source is None and result.install.source_reason == "unreadable"
    assert "fixture-marker" not in repr(result.install)

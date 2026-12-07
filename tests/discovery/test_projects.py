"""Tests for Claude Code project discovery without reading file contents."""

from __future__ import annotations

import re
from pathlib import Path

import pytest


@pytest.fixture
def projects():
    from vigil.discovery import projects

    return projects


def _record(store: Path, project: Path) -> Path:
    folder = store / re.sub(r"[^a-zA-Z0-9]", "-", str(project))
    folder.mkdir(parents=True)
    return folder


@pytest.mark.happy
def test_discover_claude_projects_resolves_punctuation_and_nested_projects(projects, tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    upper = root / "A-b"
    lower = root / ".x_y" / "child folder"
    for project in (upper, lower):
        project.mkdir(parents=True)
    store = tmp_path / "projects"
    log = _record(store, upper) / "fixture.jsonl"
    log.write_text("invented fixture text")
    _record(store, lower)
    (root / "unrecorded").mkdir()

    def forbid_open(*args, **kwargs):
        pytest.fail("project discovery opened a file")

    monkeypatch.setattr(Path, "open", forbid_open)
    result = projects.discover_claude_projects(store, root)
    assert result.project_dirs == (lower, upper)
    assert result.missing == ()


@pytest.mark.happy
def test_discover_claude_projects_absent_store_is_empty(projects, tmp_path):
    result = projects.discover_claude_projects(tmp_path / "absent", tmp_path)
    assert result.project_dirs == ()
    assert result.missing == ()


@pytest.mark.unhappy
def test_discover_claude_projects_ambiguous_outside_and_hashed_names_are_gaps(projects, tmp_path):
    root = tmp_path / "root"
    store = tmp_path / "projects"
    for path in (root / "A-b", root / "A" / "b", root / "good"):
        path.mkdir(parents=True)
    for path in (root / "A-b", root / "good", tmp_path / "outside"):
        _record(store, path)
    (store / ("-" + "a" * 199 + "-123")).mkdir()
    result = projects.discover_claude_projects(store, root)
    assert result.project_dirs == (root / "good",)
    assert result.missing == ("cannot-be-known-from-disk",)
    assert str(tmp_path) not in repr(result)
    assert "outside" not in repr(result)


@pytest.mark.unhappy
@pytest.mark.parametrize("which", ["store", "candidate", "record"])
def test_discover_claude_projects_unreadable_location_is_a_gap(projects, tmp_path, monkeypatch, which):
    root = tmp_path / "root"
    bad, good = root / "bad", root / "good"
    for path in (bad, good):
        path.mkdir(parents=True)
    store = tmp_path / "projects"
    bad_record = _record(store, bad)
    _record(store, good)
    hidden = {"store": store, "candidate": bad, "record": bad_record}[which]
    scandir = projects.os.scandir

    def inaccessible(path):
        if path == hidden:
            raise PermissionError("invented sensitive path")
        return scandir(path)

    monkeypatch.setattr(projects.os, "scandir", inaccessible)
    result = projects.discover_claude_projects(store, root)
    assert result.project_dirs == (() if which == "store" else (good,))
    assert result.missing == ("unreadable",)
    assert "invented" not in repr(result)


@pytest.mark.unhappy
def test_discover_claude_projects_refuses_links_and_malformed_store(projects, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    target = tmp_path / "target"
    target.mkdir()
    store = tmp_path / "projects"
    store.write_text("invented")
    assert projects.discover_claude_projects(store, root).missing == ("unreadable",)
    store.unlink()
    store.symlink_to(target, target_is_directory=True)
    assert projects.discover_claude_projects(store, root).missing == ("not-looked-at",)
    store.unlink()
    store.mkdir()
    link = root / "linked"
    link.symlink_to(target, target_is_directory=True)
    _record(store, link)
    (store / "linked-record").symlink_to(target, target_is_directory=True)
    result = projects.discover_claude_projects(store, root)
    assert result.project_dirs == ()
    assert result.missing == ("not-looked-at",)


@pytest.mark.unhappy
def test_discover_claude_projects_bounds_store_and_candidate_search(projects, tmp_path, monkeypatch):
    root = tmp_path / "root"
    recorded = root / "one"
    recorded.mkdir(parents=True)
    (root / "two").mkdir()
    store = tmp_path / "projects"
    _record(store, recorded)
    monkeypatch.setattr(projects, "_MAX_SEARCH_ENTRIES", 1)
    result = projects.discover_claude_projects(store, root)
    assert result.project_dirs == ()
    assert result.missing == ("not-looked-at",)
    _record(store, root / "two")
    monkeypatch.setattr(projects, "_MAX_RECORDS", 1)
    result = projects.discover_claude_projects(store, root)
    assert result.project_dirs == ()
    assert result.missing == ("not-looked-at",)

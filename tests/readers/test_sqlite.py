"""The one SQLite opener (owner, 2026-12-11): read-only and immutable, nothing written beside the database, named
columns only, and never a column named value. Databases are made here with invented rows."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from vigil.readers._sqlite import read_columns, unread_wal

MARKER = "INVENTED_VALUE_TEXT_5"


def _database(path: Path, rows: list[tuple[object, object, str]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE headers (createdAt, lastUpdatedAt, value)")
    connection.executemany("INSERT INTO headers VALUES (?, ?, ?)", rows)
    connection.commit()
    connection.close()
    return path


@pytest.mark.happy
def test_read_columns_returns_only_the_named_columns(tmp_path: Path) -> None:
    path = _database(tmp_path / "state.db", [(1, 2, MARKER), (3, None, MARKER)])
    status, rows = read_columns(path, "headers", ("createdAt", "lastUpdatedAt"))
    assert status == "ok"
    assert sorted(rows or [], key=repr) == [(1, 2), (3, None)]
    assert MARKER not in repr(rows)


@pytest.mark.happy
def test_read_columns_writes_nothing_beside_the_database(tmp_path: Path) -> None:
    """mode=ro and immutable: no lock, journal or WAL file is made, and the database's bytes and time stay put."""
    path = _database(tmp_path / "db" / "state.db", [(1, 2, MARKER)])
    os.utime(path, (1_700_000_000, 1_700_000_000))
    before = (sorted(os.listdir(path.parent)), path.read_bytes(), os.stat(path).st_mtime)
    assert read_columns(path, "headers", ("createdAt",))[0] == "ok"
    assert (sorted(os.listdir(path.parent)), path.read_bytes(), os.stat(path).st_mtime) == before


@pytest.mark.unhappy
@pytest.mark.parametrize("column", ["value", "VALUE", "Value"])
def test_read_columns_refuses_a_value_column(tmp_path: Path, column: str) -> None:
    path = _database(tmp_path / "state.db", [(1, 2, MARKER)])
    with pytest.raises(ValueError, match=r"^a value column is never read$"):
        read_columns(path, "headers", ("createdAt", column))


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("table", "columns"),
    [
        ("headers; DROP TABLE headers", ("createdAt",)),
        ("headers", ('createdAt" FROM headers --',)),
        ("headers", ("*",)),
        ("headers", ()),
        ("", ("createdAt",)),
    ],
)
def test_read_columns_refuses_a_name_that_is_not_a_plain_identifier(
    tmp_path: Path, table: str, columns: tuple[str, ...]
) -> None:
    path = _database(tmp_path / "state.db", [(1, 2, MARKER)])
    with pytest.raises(ValueError, match=r"^table and columns must be plain names$"):
        read_columns(path, table, columns)


@pytest.mark.unhappy
def test_read_columns_says_why_it_could_not_read(tmp_path: Path) -> None:
    """Absent is missing; a link is not followed; a folder, a file over the bound, a file that is not a database, a
    missing table or column, and more rows than the bound are unreadable."""
    good = _database(tmp_path / "good.db", [(1, 2, MARKER), (3, 4, MARKER)])
    assert read_columns(tmp_path / "absent.db", "headers", ("createdAt",)) == ("missing", None)
    (tmp_path / "linked.db").symlink_to(good)
    assert read_columns(tmp_path / "linked.db", "headers", ("createdAt",)) == ("not-looked-at", None)
    (tmp_path / "folder.db").mkdir()
    assert read_columns(tmp_path / "folder.db", "headers", ("createdAt",)) == ("unreadable", None)
    assert read_columns(good, "headers", ("createdAt",), max_bytes=10) == ("unreadable", None)
    (tmp_path / "text.db").write_text(MARKER * 200, encoding="utf-8")
    assert read_columns(tmp_path / "text.db", "headers", ("createdAt",)) == ("unreadable", None)
    assert read_columns(good, "absent", ("createdAt",)) == ("unreadable", None)
    assert read_columns(good, "headers", ("absent",)) == ("unreadable", None)
    assert read_columns(good, "headers", ("createdAt",), max_rows=1) == ("unreadable", None)


@pytest.mark.unhappy
def test_read_columns_refuses_a_path_that_is_not_a_path() -> None:
    with pytest.raises(TypeError, match=r"^path must be a Path$"):
        read_columns("state.db", "headers", ("createdAt",))  # type: ignore[arg-type]


@pytest.mark.happy
def test_unread_wal_names_a_write_ahead_log_the_immutable_read_skips(tmp_path: Path) -> None:
    """An immutable read does not see a WAL's pages: a non-empty WAL is not looked at; an empty or absent one is
    nothing; a WAL that cannot be probed or is not a file is unreadable."""
    path = tmp_path / "state.db"
    assert unread_wal(path) is None
    (tmp_path / "state.db-wal").write_bytes(b"")
    assert unread_wal(path) is None
    (tmp_path / "state.db-wal").write_bytes(b"INVENTED")
    assert unread_wal(path) == "not-looked-at"
    other = tmp_path / "other.db"
    (tmp_path / "other.db-wal").mkdir()
    assert unread_wal(other) == "unreadable"


@pytest.mark.unhappy
def test_unread_wal_records_a_probe_it_cannot_make(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_path: object) -> object:
        raise PermissionError("invented")

    monkeypatch.setattr(os, "lstat", refuse)
    assert unread_wal(tmp_path / "state.db") == "unreadable"


@pytest.mark.unhappy
def test_read_columns_records_a_database_it_cannot_probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _database(tmp_path / "state.db", [(1, 2, MARKER)])

    def refuse(_path: object) -> object:
        raise PermissionError("invented")

    monkeypatch.setattr(os, "lstat", refuse)
    assert read_columns(path, "headers", ("createdAt",)) == ("unreadable", None)


@pytest.mark.unhappy
def test_unread_wal_follows_no_link(tmp_path: Path) -> None:
    (tmp_path / "elsewhere").write_bytes(b"INVENTED")
    (tmp_path / "state.db-wal").symlink_to(tmp_path / "elsewhere")
    assert unread_wal(tmp_path / "state.db") == "not-looked-at"

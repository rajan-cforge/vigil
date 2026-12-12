"""The one SQLite opener (owner, 2026-12-11; tools/check_imports.py allows sqlite3 here only).

A database is opened read-only and immutable (`mode=ro&immutable=1`): SQLite takes no lock and writes no journal,
WAL or shared-memory file, and `query_only` refuses any write. Only named columns of one table are selected, and a
column named value is never selected: in the stores these readers open, value holds the conversation or the secret.
A link is not followed and a file over the byte bound is not opened. An immutable read does not see pages still in
a write-ahead log; `unread_wal` names that gap.
"""

from __future__ import annotations

import os
import re
import sqlite3
import stat
from collections.abc import Sequence
from pathlib import Path

MAX_SQLITE_BYTES = 1024 * 1024 * 1024
MAX_SQLITE_ROWS = 100_000
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def _probe(path: Path) -> str | None:
    """None for a regular file to open; otherwise the status that stops it."""
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unreadable"
    if stat.S_ISLNK(mode):
        return "not-looked-at"
    return None if stat.S_ISREG(mode) else "unreadable"


def read_columns(
    path: Path,
    table: str,
    columns: Sequence[str],
    *,
    max_bytes: int = MAX_SQLITE_BYTES,
    max_rows: int = MAX_SQLITE_ROWS,
) -> tuple[str, list[tuple[object, ...]] | None]:
    """Every row's named columns from one table, as (status, rows): ok, missing, not-looked-at or unreadable."""
    if not isinstance(path, Path):
        raise TypeError("path must be a Path")
    if not columns or not all(isinstance(name, str) and _NAME.fullmatch(name) for name in (table, *columns)):
        raise ValueError("table and columns must be plain names")
    if any(name.casefold() == "value" for name in columns):
        raise ValueError("a value column is never read")
    blocked = _probe(path)
    if blocked is not None:
        return (blocked, None)
    try:
        if os.stat(path, follow_symlinks=False).st_size > max_bytes:
            return ("unreadable", None)
        uri = path.absolute().as_uri() + "?mode=ro&immutable=1"
        connection = sqlite3.connect(uri, uri=True)
        try:
            connection.execute("PRAGMA query_only = ON")
            # Brackets, not double quotes: SQLite reads a double-quoted name that is no column as a text literal.
            selected = ", ".join(f"[{name}]" for name in columns)
            query = f"SELECT {selected} FROM [{table}] LIMIT ?"  # noqa: S608 - plain names only, checked above
            rows = connection.execute(query, (max_rows + 1,)).fetchall()
        finally:
            connection.close()
    except (OSError, sqlite3.Error):
        return ("unreadable", None)
    if len(rows) > max_rows:
        return ("unreadable", None)
    return ("ok", rows)


def unread_wal(path: Path) -> str | None:
    """The gap a write-ahead log beside path leaves in an immutable read: not-looked-at when it holds pages or is a
    link, unreadable when it cannot be probed or is not a file, None when there is none or it is empty."""
    wal = path.with_name(path.name + "-wal")
    try:
        info = os.lstat(wal)
    except FileNotFoundError:
        return None
    except OSError:
        return "unreadable"
    if stat.S_ISLNK(info.st_mode):
        return "not-looked-at"
    if not stat.S_ISREG(info.st_mode):
        return "unreadable"
    return "not-looked-at" if info.st_size else None

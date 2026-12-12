from __future__ import annotations

from pathlib import Path

import pytest

from tools.check_imports import check_file_imports, check_imports, main


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.happy
def test_check_file_imports_allows_allowlisted_stdlib_and_permitted_boundaries(tmp_path: Path) -> None:
    src = tmp_path / "src"
    reg = _write(
        src / "vigil" / "registry" / "data.py",
        "from __future__ import annotations\n"
        "from collections.abc import Mapping\n"
        "import logging\n"
        "from pathlib import Path\n"
        "from . import types\n"
        "from vigil.registry.types import Agent\n",
    )
    rec = _write(
        src / "vigil" / "record" / "writer.py",
        "from __future__ import annotations\nimport json\nimport os\nfrom .validator import validate\n",
    )
    run = _write(
        src / "vigil" / "runstate" / "snapshot.py",
        "from __future__ import annotations\n"
        "import ctypes\n"
        "import subprocess\n"
        "from vigil.registry import data\n"
        "from ..registry import types\n",
    )
    disc = _write(
        src / "vigil" / "discovery" / "macos.py",
        "from __future__ import annotations\n"
        "import plistlib\n"
        "from pathlib import Path\n"
        "from vigil.registry import KNOWN_AGENTS\n"
        "from . import helpers\n",
    )
    rdr = _write(
        src / "vigil" / "readers" / "claude_code.py",
        "from __future__ import annotations\n"
        "import json\n"
        "from vigil.registry import Agent\n"
        "from vigil.record.vocab import RULE_GROUP_PROGRAMS\n"
        "from vigil.record import vocab\n"
        "from .rules import group_rule\n",
    )
    scan = _write(
        src / "vigil" / "scan" / "runner.py",
        "from __future__ import annotations\nimport vigil.registry\nfrom vigil.readers import claude_code\n",
    )
    assert check_file_imports(reg, src, area="src") == []
    assert check_file_imports(rec, src, area="src") == []
    assert check_file_imports(run, src, area="src") == []
    assert check_file_imports(disc, src, area="src") == []
    assert check_file_imports(rdr, src, area="src") == []
    assert check_file_imports(scan, src, area="src") == []


@pytest.mark.unhappy
def test_check_file_imports_rejects_non_allowlisted_stdlib_and_third_party(tmp_path: Path) -> None:
    src = tmp_path / "src"
    bad = _write(
        src / "vigil" / "registry" / "bad.py",
        "from __future__ import annotations\n"
        "import requests\n"
        "import socket\n"
        "import http.client\n"
        "from urllib import request\n"
        "import ssl\n"
        "import pickle\n"
        "import ftplib\n"
        "import webbrowser\n"
        "import logging.handlers\n"
        "from logging.handlers import SocketHandler\n"
        "from logging import handlers\n"
        "import subprocess\n"
        "import ctypes\n"
        "import pty\n"
        "import tools\n"
        "import tests\n",
    )
    violations = check_file_imports(bad, src, area="src")
    joined = "\n".join(violations)
    for mod in (
        "requests",
        "socket",
        "http",
        "urllib",
        "ssl",
        "pickle",
        "ftplib",
        "webbrowser",
        "logging.handlers",
        "subprocess",
        "ctypes",
        "pty",
        "tools",
        "tests",
    ):
        assert mod in joined
    assert sum("logging.handlers" in v for v in violations) == 3


@pytest.mark.unhappy
def test_check_file_imports_rejects_dynamic_exec_import_and_os_process_calls(tmp_path: Path) -> None:
    src = tmp_path / "src"
    bad = _write(
        src / "vigil" / "record" / "dyn.py",
        "from __future__ import annotations\n"
        "import os\n"
        "import os as _os\n"
        "from os import system, popen, execl, spawnv, fork\n"
        "def f(x: str) -> None:\n"
        "    eval(x)\n"
        "    exec(x)\n"
        "    compile(x, '<f>', 'exec')\n"
        "    __import__(x)\n"
        "    importlib.import_module(x)\n"
        "    os.system(x)\n"
        "    os.popen(x)\n"
        "    os.execvp(x, [x])\n"
        "    os.spawnvp(0, x, [x])\n"
        "    os.posix_spawn(x, [x], {})\n"
        "    _os.fork()\n",
    )
    violations = check_file_imports(bad, src, area="src")
    joined = "\n".join(violations)
    for token in (
        "eval",
        "exec",
        "compile",
        "__import__",
        "importlib.import_module",
        "os.system",
        "os.popen",
        "os.execvp",
        "os.spawnvp",
        "os.posix_spawn",
        "os.fork",
    ):
        assert token in joined


@pytest.mark.unhappy
def test_check_file_imports_rejects_cross_package_and_unlisted_subpackages(tmp_path: Path) -> None:
    src = tmp_path / "src"
    reg = _write(
        src / "vigil" / "registry" / "leak.py",
        "from __future__ import annotations\nimport vigil\nfrom vigil import record\nfrom ..runstate import snap\n",
    )
    rec = _write(
        src / "vigil" / "record" / "leak.py",
        "from __future__ import annotations\nfrom vigil.registry import Agent\nfrom ..registry import Agent as A2\n",
    )
    run = _write(
        src / "vigil" / "runstate" / "leak.py",
        "from __future__ import annotations\nfrom vigil.record import writer\nfrom ..record import validator\n",
    )
    unlisted = _write(
        src / "vigil" / "mystery" / "mod.py",
        "from __future__ import annotations\nimport json\n",
    )
    assert len(check_file_imports(reg, src, area="src")) == 3
    assert len(check_file_imports(rec, src, area="src")) == 2
    assert len(check_file_imports(run, src, area="src")) == 2
    unlisted_violations = check_file_imports(unlisted, src, area="src")
    assert len(unlisted_violations) == 1
    assert "vigil.mystery" in unlisted_violations[0]


@pytest.mark.unhappy
def test_check_file_imports_enforces_discovery_and_readers_boundaries_and_no_env_or_argv(tmp_path: Path) -> None:
    src = tmp_path / "src"
    bad_disc = _write(
        src / "vigil" / "discovery" / "bad.py",
        "from __future__ import annotations\n"
        "import subprocess\n"
        "import ctypes\n"
        "import os\n"
        "import sys\n"
        "from os import getenv\n"
        "from sys import argv\n"
        "from vigil.record.vocab import VOCABULARIES\n"
        "from vigil.runstate import compute_run_states\n"
        "from vigil.readers import rules\n"
        "def f() -> object:\n"
        "    os.system('x')\n"
        "    return (os.environ, sys.argv, getenv, argv)\n",
    )
    disc_v = check_file_imports(bad_disc, src, area="src")
    disc_text = "\n".join(disc_v)
    for token in (
        "subprocess",
        "ctypes",
        "vigil.record.vocab",
        "vigil.runstate",
        "vigil.readers",
        "os.system",
        "os.environ",
        "os.getenv",
        "sys.argv",
    ):
        assert token in disc_text

    bad_rdr = _write(
        src / "vigil" / "readers" / "bad.py",
        "from __future__ import annotations\n"
        "import subprocess\n"
        "import ctypes\n"
        "import os as _os\n"
        "import sys as _sys\n"
        "import vigil.record\n"
        "from vigil.record import writer\n"
        "from vigil.record.writer import write\n"
        "from vigil.runstate import snapshot_processes\n"
        "from vigil.discovery import macos\n"
        "def g() -> object:\n"
        "    _os.execvp('x', ['x'])\n"
        "    _os.spawnvp(0, 'x', ['x'])\n"
        "    return (_os.environ, _os.getenv('K'), _sys.argv, _sys.orig_argv)\n",
    )
    rdr_v = check_file_imports(bad_rdr, src, area="src")
    rdr_text = "\n".join(rdr_v)
    for token in (
        "subprocess",
        "ctypes",
        "vigil.record",
        "vigil.record.writer",
        "vigil.runstate",
        "vigil.discovery",
        "os.execvp",
        "os.spawnvp",
        "os.environ",
        "os.getenv",
        "sys.argv",
        "sys.orig_argv",
    ):
        assert token in rdr_text


@pytest.mark.unhappy
def test_check_file_imports_refuses_plain_vigil_import_outside_scan(tmp_path: Path) -> None:
    src = tmp_path / "src"
    rdr = _write(
        src / "vigil" / "readers" / "plain.py",
        "from __future__ import annotations\n"
        "import vigil.record.vocab\n"
        "import vigil.registry as reg\n"
        "def f() -> object:\n"
        "    return (vigil.record.vocab, reg)\n",
    )
    disc = _write(
        src / "vigil" / "discovery" / "plain.py",
        "from __future__ import annotations\nimport vigil.registry\n",
    )
    rdr_v = check_file_imports(rdr, src, area="src")
    disc_v = check_file_imports(disc, src, area="src")
    assert len(rdr_v) == 2
    assert any("vigil.record.vocab" in v and "from ... import" in v for v in rdr_v)
    assert any("vigil.registry" in v and "from ... import" in v for v in rdr_v)
    assert len(disc_v) == 1
    assert "vigil.registry" in disc_v[0]


@pytest.mark.unhappy
def test_check_file_imports_refuses_expandvars_expanduser_exec_path_and_path_home(tmp_path: Path) -> None:
    src = tmp_path / "src"
    bad_disc = _write(
        src / "vigil" / "discovery" / "env_home.py",
        "from __future__ import annotations\n"
        "import os\n"
        "import os.path as op\n"
        "import pathlib\n"
        "import pathlib as pl\n"
        "import posixpath\n"
        "import posixpath as pp\n"
        "from os import get_exec_path, path as os_path\n"
        "from os.path import expanduser, expandvars\n"
        "from pathlib import Path, PosixPath\n"
        "from posixpath import expanduser as p_eu, expandvars as p_ev\n"
        "def f(p: Path) -> object:\n"
        "    return (\n"
        "        os.get_exec_path(),\n"
        "        os.path.expandvars('$A'),\n"
        "        os.path.expanduser('~'),\n"
        "        op.expandvars('$B'),\n"
        "        os_path.expanduser('~'),\n"
        "        posixpath.expandvars('$C'),\n"
        "        pp.expanduser('~'),\n"
        "        pathlib.Path.home(),\n"
        "        pl.PosixPath.home(),\n"
        "        Path.home(),\n"
        "        PosixPath.home(),\n"
        "        p.expanduser(),\n"
        "        get_exec_path,\n"
        "        expanduser,\n"
        "        expandvars,\n"
        "        p_eu,\n"
        "        p_ev,\n"
        "    )\n",
    )
    bad_rdr = _write(
        src / "vigil" / "readers" / "env_home.py",
        "from __future__ import annotations\n"
        "import os as _os\n"
        "from pathlib import Path as P\n"
        "def g() -> object:\n"
        "    return (_os.get_exec_path(), _os.path.expandvars('$X'), _os.path.expanduser('~'), P.home())\n",
    )
    disc_v = check_file_imports(bad_disc, src, area="src")
    disc_text = "\n".join(disc_v)
    assert len(disc_v) >= 16
    for token in ("os.get_exec_path", "expandvars", "expanduser", "Path.home", "PosixPath.home"):
        assert token in disc_text

    rdr_v = check_file_imports(bad_rdr, src, area="src")
    rdr_text = "\n".join(rdr_v)
    assert len(rdr_v) == 4
    for token in ("os.get_exec_path", "expandvars", "expanduser", "Path.home"):
        assert token in rdr_text

    # Regular packages (outside discovery/readers) may still use pathlib.Path.home() and os.path.expanduser.
    ok_rec = _write(
        src / "vigil" / "record" / "ok_home.py",
        "from __future__ import annotations\n"
        "import os\n"
        "from pathlib import Path\n"
        "def h() -> tuple[str, Path]:\n"
        "    return (os.path.expanduser('~'), Path.home())\n",
    )
    assert check_file_imports(ok_rec, src, area="src") == []


@pytest.mark.unhappy
def test_check_file_imports_rejects_tools_importing_src_or_third_party(tmp_path: Path) -> None:
    tools_dir = tmp_path / "tools"
    bad = _write(
        tools_dir / "bad_tool.py",
        "from __future__ import annotations\nimport vigil\nfrom src.vigil import registry\nimport yaml\n",
    )
    violations = check_file_imports(bad, tools_dir, area="tools")
    joined = "\n".join(violations)
    assert "vigil" in joined
    assert "src" in joined
    assert "yaml" in joined


@pytest.mark.unhappy
def test_check_file_imports_rejects_unknown_area(tmp_path: Path) -> None:
    path = _write(tmp_path / "a.py", "from __future__ import annotations\n")
    with pytest.raises(ValueError, match="area"):
        check_file_imports(path, tmp_path, area="other")


@pytest.mark.happy
def test_check_imports_passes_on_clean_src_and_tools(tmp_path: Path) -> None:
    src = tmp_path / "src"
    tools_dir = tmp_path / "tools"
    _write(src / "vigil" / "registry" / "mod.py", "from __future__ import annotations\nimport dataclasses\n")
    _write(tools_dir / "check.py", "from __future__ import annotations\nimport ast\n")
    assert check_imports(src, tools_dir) == []


@pytest.mark.happy
def test_check_imports_passes_when_src_missing(tmp_path: Path) -> None:
    tools_dir = tmp_path / "tools"
    _write(tools_dir / "check.py", "from __future__ import annotations\nimport pathlib\n")
    assert check_imports(tmp_path / "src", tools_dir) == []


@pytest.mark.unhappy
def test_check_imports_reports_syntax_error_and_violations(tmp_path: Path) -> None:
    src = tmp_path / "src"
    tools_dir = tmp_path / "tools"
    _write(src / "vigil" / "record" / "bad.py", "from __future__ import annotations\nimport subprocess\n")
    _write(tools_dir / "broken.py", "def broken(:\n")
    violations = check_imports(src, tools_dir)
    assert len(violations) == 2
    assert any("subprocess" in v for v in violations)
    assert any("syntax error" in v for v in violations)


@pytest.mark.happy
def test_main_returns_zero_when_clean(tmp_path: Path) -> None:
    tools_dir = tmp_path / "tools"
    _write(tools_dir / "ok.py", "from __future__ import annotations\nimport json\n")
    assert main(["--src", str(tmp_path / "src"), "--tools", str(tools_dir)]) == 0


@pytest.mark.unhappy
def test_main_returns_one_and_prints_violations(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "registry" / "bad.py", "from __future__ import annotations\nimport socket\n")
    rc = main(["--src", str(src), "--tools", str(tmp_path / "tools")])
    captured = capsys.readouterr()
    assert rc == 1
    assert "socket" in captured.out


@pytest.mark.happy
def test_check_file_imports_allows_sqlite3_only_in_the_shared_readers_opener(tmp_path: Path) -> None:
    src = tmp_path / "src"
    opener = _write(
        src / "vigil" / "readers" / "_sqlite.py",
        "from __future__ import annotations\nimport sqlite3\nfrom sqlite3 import Connection\n",
    )
    assert check_file_imports(opener, src, area="src") == []


@pytest.mark.unhappy
def test_check_file_imports_rejects_sqlite3_outside_the_shared_readers_opener(tmp_path: Path) -> None:
    src = tmp_path / "src"
    places = (
        src / "vigil" / "readers" / "grok_build_desktop.py",
        src / "vigil" / "readers" / "sub" / "_sqlite.py",
        src / "vigil" / "discovery" / "_sqlite.py",
        src / "vigil" / "scan" / "runner.py",
        src / "vigil" / "runstate" / "snapshot.py",
    )
    for place in places:
        path = _write(place, "from __future__ import annotations\nimport sqlite3\nfrom sqlite3 import dbapi2\n")
        violations = check_file_imports(path, src, area="src")
        assert len(violations) == 2, (place, violations)
        assert all("'sqlite3' is only allowed in vigil/readers/_sqlite.py" in v for v in violations)

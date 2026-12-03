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
    assert check_file_imports(reg, src, area="src") == []
    assert check_file_imports(rec, src, area="src") == []
    assert check_file_imports(run, src, area="src") == []
    assert check_file_imports(disc, src, area="src") == []
    assert check_file_imports(rdr, src, area="src") == []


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

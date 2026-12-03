from __future__ import annotations

from pathlib import Path

import pytest

from tools.check_imports import check_file_imports, check_imports, main


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.happy
def test_check_file_imports_allows_stdlib_and_permitted_boundaries(tmp_path: Path) -> None:
    src = tmp_path / "src"
    reg = _write(
        src / "vigil" / "registry" / "data.py",
        "from __future__ import annotations\n"
        "from pathlib import Path\n"
        "from . import types\n"
        "from vigil.registry.types import Agent\n",
    )
    rec = _write(
        src / "vigil" / "record" / "writer.py",
        "from __future__ import annotations\n"
        "import json\n"
        "from .validator import validate\n",
    )
    run = _write(
        src / "vigil" / "runstate" / "snapshot.py",
        "from __future__ import annotations\n"
        "import subprocess\n"
        "from vigil.registry import data\n"
        "from ..registry import types\n",
    )
    assert check_file_imports(reg, src, area="src") == []
    assert check_file_imports(rec, src, area="src") == []
    assert check_file_imports(run, src, area="src") == []


@pytest.mark.unhappy
def test_check_file_imports_rejects_third_party_and_forbidden_modules(tmp_path: Path) -> None:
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
        "import subprocess\n"
        "import tools\n"
        "import tests\n",
    )
    violations = check_file_imports(bad, src, area="src")
    joined = "\n".join(violations)
    for mod in ("requests", "socket", "http", "urllib", "ssl", "pickle", "subprocess", "tools", "tests"):
        assert mod in joined


@pytest.mark.unhappy
def test_check_file_imports_rejects_eval_and_exec_in_src(tmp_path: Path) -> None:
    src = tmp_path / "src"
    bad = _write(
        src / "vigil" / "record" / "dyn.py",
        "from __future__ import annotations\n"
        "import builtins\n"
        "def f(x: str) -> None:\n"
        "    eval(x)\n"
        "    exec(x)\n"
        "    builtins.eval(x)\n",
    )
    violations = check_file_imports(bad, src, area="src")
    assert len(violations) == 3
    assert any("eval" in v for v in violations)
    assert any("exec" in v for v in violations)


@pytest.mark.unhappy
def test_check_file_imports_rejects_cross_package_boundaries(tmp_path: Path) -> None:
    src = tmp_path / "src"
    reg = _write(
        src / "vigil" / "registry" / "leak.py",
        "from __future__ import annotations\n"
        "import vigil\n"
        "from vigil import record\n"
        "from ..runstate import snap\n",
    )
    rec = _write(
        src / "vigil" / "record" / "leak.py",
        "from __future__ import annotations\n"
        "from vigil.registry import Agent\n"
        "from ..registry import Agent as A2\n",
    )
    run = _write(
        src / "vigil" / "runstate" / "leak.py",
        "from __future__ import annotations\n"
        "from vigil.record import writer\n"
        "from ..record import validator\n",
    )
    assert len(check_file_imports(reg, src, area="src")) == 3
    assert len(check_file_imports(rec, src, area="src")) == 2
    assert len(check_file_imports(run, src, area="src")) == 2


@pytest.mark.unhappy
def test_check_file_imports_rejects_tools_importing_src_or_third_party(tmp_path: Path) -> None:
    tools_dir = tmp_path / "tools"
    bad = _write(
        tools_dir / "bad_tool.py",
        "from __future__ import annotations\n"
        "import vigil\n"
        "from src.vigil import registry\n"
        "import yaml\n",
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

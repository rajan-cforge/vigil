from __future__ import annotations

from pathlib import Path

import pytest

from tools.check_test_names import (
    check_test_names,
    find_public_symbols,
    find_test_cases,
    main,
)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.happy
def test_find_public_symbols_finds_functions_and_classes_and_skips_private(tmp_path: Path) -> None:
    src = tmp_path / "src"
    _write(
        src / "vigil" / "sample.py",
        "from __future__ import annotations\n\n"
        "def _private() -> None:\n    pass\n\n"
        "class _Internal:\n    def hidden_method(self) -> None:\n        pass\n\n"
        "def parse_line(text: str) -> str:\n    return text\n\n"
        "async def load_snapshot() -> int:\n    return 1\n\n"
        "class RunState:\n"
        "    def _priv_method(self) -> None:\n        pass\n"
        "    def method(self) -> None:\n        pass\n",
    )
    found = find_public_symbols(src)
    names = [name for _, _, name in found]
    assert names == ["parse_line", "load_snapshot", "RunState", "method"]


@pytest.mark.happy
def test_find_public_symbols_missing_src_returns_empty(tmp_path: Path) -> None:
    assert find_public_symbols(tmp_path / "missing") == []


@pytest.mark.unhappy
def test_find_public_symbols_syntax_error_raises(tmp_path: Path) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "broken.py", "def broken(:\n    pass\n")
    with pytest.raises(ValueError, match="syntax error"):
        find_public_symbols(src)


@pytest.mark.happy
def test_find_test_cases_reads_function_and_class_markers_only(tmp_path: Path) -> None:
    tests = tmp_path / "tests"
    _write(
        tests / "test_one.py",
        "from __future__ import annotations\n"
        "import pytest\n"
        "from pytest import mark\n\n"
        "@pytest.mark.happy\n"
        "def test_alpha_ok() -> None:\n    pass\n\n"
        "@mark.unhappy()\n"
        "async def test_alpha_bad() -> None:\n    pass\n\n"
        "@pytest.mark.happy\n"
        "class TestBeta:\n"
        "    def test_beta_ok(self) -> None:\n        pass\n\n"
        "@pytest.mark.parametrize(\n"
        "    'val',\n"
        "    [\n"
        "        pytest.param(1, marks=pytest.mark.happy),\n"
        "        pytest.param(0, marks=[pytest.mark.unhappy]),\n"
        "    ],\n"
        ")\n"
        "def test_param_marked(val: int) -> None:\n    pass\n",
    )
    cases = dict(find_test_cases(tests))
    assert cases["test_alpha_ok"] == frozenset({"happy"})
    assert cases["test_alpha_bad"] == frozenset({"unhappy"})
    assert cases["test_beta_ok"] == frozenset({"happy"})
    assert {"happy", "unhappy"} <= cases["test_param_marked"]


@pytest.mark.unhappy
def test_find_test_cases_ignores_module_level_pytestmark_and_raises_on_syntax_error(tmp_path: Path) -> None:
    tests = tmp_path / "tests"
    _write(
        tests / "test_modmark.py",
        "from __future__ import annotations\n"
        "import pytest\n\n"
        "pytestmark = [pytest.mark.happy, pytest.mark.unhappy]\n\n"
        "def test_gamma_case() -> None:\n    pass\n",
    )
    cases = dict(find_test_cases(tests))
    assert cases["test_gamma_case"] == frozenset()

    _write(tests / "test_broken.py", "def test_bad(:\n    pass\n")
    with pytest.raises(ValueError, match="syntax error"):
        find_test_cases(tests)


@pytest.mark.happy
def test_check_test_names_passes_for_public_functions_and_classes(tmp_path: Path) -> None:
    src = tmp_path / "src"
    tests = tmp_path / "tests"
    _write(
        src / "vigil" / "mod.py",
        "from __future__ import annotations\n\n"
        "class RegistryEntry:\n"
        "    @property\n"
        "    def aliases(self) -> tuple[str, ...]:\n        return ()\n\n"
        "def compute_state() -> int:\n    return 0\n",
    )
    _write(
        tests / "test_mod.py",
        "from __future__ import annotations\nimport pytest\n\n"
        "@pytest.mark.happy\ndef test_registry_entry_valid() -> None:\n    pass\n\n"
        "@pytest.mark.unhappy\ndef test_registry_entry_invalid() -> None:\n    pass\n\n"
        "@pytest.mark.parametrize(\n"
        "    'x',\n"
        "    [pytest.param(1, marks=pytest.mark.happy), pytest.param(2, marks=pytest.mark.unhappy)],\n"
        ")\ndef test_aliases_cases(x: int) -> None:\n    pass\n\n"
        "@pytest.mark.happy\ndef test_compute_state_valid() -> None:\n    pass\n\n"
        "@pytest.mark.unhappy\ndef test_compute_state_invalid() -> None:\n    pass\n",
    )
    assert check_test_names(src, tests) == []


@pytest.mark.happy
def test_check_test_names_passes_when_src_missing(tmp_path: Path) -> None:
    assert check_test_names(tmp_path / "src", tmp_path / "tests") == []


@pytest.mark.unhappy
def test_check_test_names_flags_missing_class_tests_and_ignores_module_pytestmark(tmp_path: Path) -> None:
    src = tmp_path / "src"
    tests = tmp_path / "tests"
    _write(
        src / "vigil" / "mod.py",
        "from __future__ import annotations\n\n"
        "class UntestedBox:\n    def untested_method(self) -> None:\n        pass\n\n"
        "def no_tests_fn() -> None:\n    pass\n\n"
        "def happy_only_fn() -> None:\n    pass\n\n"
        "def modmark_only_fn() -> None:\n    pass\n",
    )
    _write(
        tests / "test_mod.py",
        "from __future__ import annotations\nimport pytest\n\n"
        "pytestmark = [pytest.mark.happy, pytest.mark.unhappy]\n\n"
        "@pytest.mark.happy\ndef test_happy_only_fn_ok() -> None:\n    pass\n\n"
        "def test_modmark_only_fn_case() -> None:\n    pass\n",
    )
    violations = check_test_names(src, tests)
    joined = "\n".join(violations)
    assert "UntestedBox" in joined
    assert "untested_method" in joined
    assert "no_tests_fn" in joined
    assert "happy_only_fn" in joined
    assert "modmark_only_fn" in joined
    assert len(violations) == 5


@pytest.mark.unhappy
def test_check_test_names_flags_missing_tests_dir_when_src_has_symbols(tmp_path: Path) -> None:
    src = tmp_path / "src"
    _write(
        src / "vigil" / "mod.py",
        "from __future__ import annotations\n\ndef public_fn() -> None:\n    pass\n",
    )
    violations = check_test_names(src, tmp_path / "tests")
    assert len(violations) == 1
    assert "public_fn" in violations[0]


@pytest.mark.happy
def test_main_returns_zero_on_valid_tree(tmp_path: Path) -> None:
    src = tmp_path / "src"
    tests = tmp_path / "tests"
    _write(src / "vigil" / "a.py", "from __future__ import annotations\n\ndef run_scan() -> None:\n    pass\n")
    _write(
        tests / "test_a.py",
        "from __future__ import annotations\nimport pytest\n\n"
        "@pytest.mark.happy\ndef test_run_scan_ok() -> None:\n    pass\n\n"
        "@pytest.mark.unhappy\ndef test_run_scan_fail() -> None:\n    pass\n",
    )
    assert main(["--src", str(src), "--tests", str(tests)]) == 0


@pytest.mark.unhappy
def test_main_returns_one_and_prints_violations(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "a.py", "from __future__ import annotations\n\ndef orphan_fn() -> None:\n    pass\n")
    rc = main(["--src", str(src), "--tests", str(tmp_path / "tests")])
    captured = capsys.readouterr()
    assert rc == 1
    assert "orphan_fn" in captured.out

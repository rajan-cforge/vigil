from __future__ import annotations

from pathlib import Path

import pytest

from tools.check_mutation import (
    check_mutation_score,
    find_sensitive_modules,
    main,
    parse_mutmut_results,
)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.happy
def test_find_sensitive_modules_discovers_record_runstate_and_readers(tmp_path: Path) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "registry" / "types.py", "from __future__ import annotations\n")
    _write(src / "vigil" / "runstate" / "__init__.py", "from __future__ import annotations\n")
    _write(src / "vigil" / "record" / "writer.py", "from __future__ import annotations\n")
    _write(src / "vigil" / "readers" / "credentials.py", "from __future__ import annotations\n")
    assert find_sensitive_modules(src) == ["vigil.readers", "vigil.record", "vigil.runstate"]


@pytest.mark.unhappy
def test_find_sensitive_modules_returns_empty_when_none_present(tmp_path: Path) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "registry" / "types.py", "from __future__ import annotations\n")
    assert find_sensitive_modules(src) == []
    assert find_sensitive_modules(tmp_path / "missing") == []


@pytest.mark.happy
def test_parse_mutmut_results_groups_mutants_by_status() -> None:
    text = (
        "vigil.runstate.x_snap__mutmut_1: killed\n"
        "vigil.runstate.x_snap__mutmut_2: survived\n"
        "vigil.record.x_write__mutmut_1: killed\n"
        "vigil.record.x_write__mutmut_2: timeout\n"
    )
    parsed = parse_mutmut_results(text)
    assert parsed["killed"] == ["vigil.runstate.x_snap__mutmut_1", "vigil.record.x_write__mutmut_1"]
    assert parsed["survived"] == ["vigil.runstate.x_snap__mutmut_2"]
    assert parsed["timeout"] == ["vigil.record.x_write__mutmut_2"]


@pytest.mark.unhappy
def test_parse_mutmut_results_rejects_empty_or_unrecognized_output() -> None:
    with pytest.raises(ValueError, match="mutmut"):
        parse_mutmut_results("   \n")
    with pytest.raises(ValueError, match="mutmut"):
        parse_mutmut_results("unexpected line without status\n")


@pytest.mark.happy
def test_check_mutation_score_passes_at_or_above_threshold() -> None:
    results = {
        "killed": [f"vigil.runstate.m_{i}" for i in range(8)],
        "survived": ["vigil.runstate.m_8", "vigil.runstate.m_9", "vigil.registry.ignored_1"],
    }
    assert check_mutation_score(results, min_score=80.0, module_prefixes=["vigil.runstate"]) == []


@pytest.mark.unhappy
def test_check_mutation_score_fails_below_threshold_or_with_zero_mutants() -> None:
    low = {
        "killed": [f"vigil.runstate.m_{i}" for i in range(7)],
        "survived": ["vigil.runstate.m_7", "vigil.runstate.m_8"],
        "timeout": ["vigil.runstate.m_9"],
    }
    violations = check_mutation_score(low, min_score=80.0, module_prefixes=["vigil.runstate"])
    assert len(violations) == 1
    assert "70.0%" in violations[0]
    assert "vigil.runstate.m_7" in violations[0]

    empty_violations = check_mutation_score(low, min_score=80.0, module_prefixes=["vigil.record"])
    assert len(empty_violations) == 1
    assert "no mutants" in empty_violations[0]


@pytest.mark.happy
def test_main_skips_when_no_sensitive_modules_and_passes_valid_results(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--src", str(tmp_path / "src")]) == 0
    assert "skipping" in capsys.readouterr().out

    src = tmp_path / "src"
    _write(src / "vigil" / "runstate" / "__init__.py", "from __future__ import annotations\n")
    results_file = tmp_path / "results.txt"
    results_file.write_text(
        "\n".join(f"vigil.runstate.m_{i}: killed" for i in range(4)) + "\nvigil.runstate.m_4: survived\n",
        encoding="utf-8",
    )
    assert main(["--src", str(src), "--results-file", str(results_file)]) == 0


@pytest.mark.unhappy
def test_main_returns_one_when_score_below_threshold_or_file_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "runstate" / "__init__.py", "from __future__ import annotations\n")
    assert main(["--src", str(src), "--results-file", str(tmp_path / "missing.txt")]) == 1

    results_file = tmp_path / "results.txt"
    results_file.write_text(
        "vigil.runstate.m_1: killed\nvigil.runstate.m_2: survived\n",
        encoding="utf-8",
    )
    rc = main(["--src", str(src), "--results-file", str(results_file)])
    assert rc == 1
    assert "50.0%" in capsys.readouterr().out

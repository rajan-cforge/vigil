from __future__ import annotations

import subprocess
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
def test_find_sensitive_modules_lists_record_runstate_and_each_reader_module(tmp_path: Path) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "registry" / "types.py", "from __future__ import annotations\n")
    _write(src / "vigil" / "runstate" / "__init__.py", "from __future__ import annotations\n")
    _write(src / "vigil" / "record" / "writer.py", "from __future__ import annotations\n")
    _write(src / "vigil" / "readers" / "__init__.py", "")
    _write(src / "vigil" / "readers" / "credentials.py", "from __future__ import annotations\n")
    _write(src / "vigil" / "readers" / "env.py", "from __future__ import annotations\n")
    assert find_sensitive_modules(src) == [
        "vigil.readers.credentials",
        "vigil.readers.env",
        "vigil.record",
        "vigil.runstate",
    ]


@pytest.mark.unhappy
def test_find_sensitive_modules_returns_empty_when_none_present(tmp_path: Path) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "registry" / "types.py", "from __future__ import annotations\n")
    assert find_sensitive_modules(src) == []
    assert find_sensitive_modules(tmp_path / "missing") == []


@pytest.mark.happy
def test_parse_mutmut_results_handles_real_3_10_method_names_and_all_statuses() -> None:
    text = (
        "    vigil.runstate.x\u01c1RunState\u01c1__post_init____mutmut_5: killed\n"
        "    vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1: survived\n"
        "    vigil.runstate.x__subtree__mutmut_3: timeout\n"
        "    vigil.record.x_write__mutmut_1: no tests\n"
        "    vigil.record.x_write__mutmut_2: check was interrupted by user\n"
        "    vigil.record.x_write__mutmut_3: not checked\n"
        "    vigil.record.x_write__mutmut_4: skipped\n"
        "    vigil.record.x_write__mutmut_5: suspicious\n"
        "    vigil.record.x_write__mutmut_6: caught by type check\n"
        "    vigil.record.x_write__mutmut_7: segfault\n"
    )
    parsed = parse_mutmut_results(text)
    assert parsed["killed"] == ["vigil.runstate.x\u01c1RunState\u01c1__post_init____mutmut_5"]
    assert parsed["survived"] == ["vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1"]
    assert parsed["check was interrupted by user"] == ["vigil.record.x_write__mutmut_2"]
    assert parsed["caught by type check"] == ["vigil.record.x_write__mutmut_6"]
    assert len(parsed) == 10


@pytest.mark.unhappy
def test_parse_mutmut_results_fails_closed_on_empty_bad_line_or_unknown_status() -> None:
    with pytest.raises(ValueError, match="mutmut"):
        parse_mutmut_results("   \n")
    with pytest.raises(ValueError, match="unrecognized"):
        parse_mutmut_results("    vigil.runstate.m_1: killed\n    garbage line without colon\n")
    with pytest.raises(ValueError, match="status"):
        parse_mutmut_results("    vigil.runstate.m_1: killed\n    vigil.runstate.m_2: invented status\n")


@pytest.mark.happy
def test_check_mutation_score_passes_when_every_target_meets_threshold() -> None:
    results = {
        "killed": [
            *[f"vigil.record.m_{i}" for i in range(10)],
            *[f"vigil.runstate.m_{i}" for i in range(8)],
            *[f"vigil.readers.credentials.m_{i}" for i in range(4)],
        ],
        "survived": [
            "vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1",
            "vigil.runstate.m_9",
            "vigil.readers.credentials.m_4",
            "vigil.registry.ignored_1",
        ],
    }
    targets = ["vigil.record", "vigil.runstate", "vigil.readers.credentials"]
    assert check_mutation_score(results, min_score=80.0, module_prefixes=targets) == []


@pytest.mark.unhappy
def test_check_mutation_score_enforces_per_target_floor_and_reports_empty_targets() -> None:
    # vigil.record is 100% (95/95), vigil.runstate is 33.3% (5/15); pooled would be 90.9%, must fail!
    results = {
        "killed": [
            *[f"vigil.record.m_{i}" for i in range(95)],
            *[f"vigil.runstate.m_{i}" for i in range(5)],
        ],
        "survived": [
            "vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1",
            *[f"vigil.runstate.s_{i}" for i in range(9)],
        ],
    }
    violations = check_mutation_score(
        results, min_score=80.0, module_prefixes=["vigil.record", "vigil.runstate", "vigil.readers.env"]
    )
    assert len(violations) == 2
    assert any("vigil.runstate" in v and "33.3%" in v for v in violations)
    assert any("vigil.readers.env" in v and "no mutants" in v for v in violations)


@pytest.mark.happy
def test_main_skips_when_no_sensitive_modules_and_prints_unkilled_even_on_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--src", str(tmp_path / "src")]) == 0
    assert "skipping" in capsys.readouterr().out

    src = tmp_path / "src"
    _write(src / "vigil" / "runstate" / "__init__.py", "from __future__ import annotations\n")
    results_file = tmp_path / "results.txt"
    results_file.write_text(
        "\n".join(f"    vigil.runstate.x_f__mutmut_{i}: killed" for i in range(4))
        + "\n    vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1: survived\n",
        encoding="utf-8",
    )
    rc = main(["--src", str(src), "--results-file", str(results_file)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "80.0%" in out
    assert "vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1: survived" in out


@pytest.mark.unhappy
def test_main_returns_one_on_low_score_exit_code_2_or_timeout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "runstate" / "__init__.py", "from __future__ import annotations\n")
    assert main(["--src", str(src), "--results-file", str(tmp_path / "missing.txt")]) == 1
    capsys.readouterr()

    results_file = tmp_path / "results.txt"
    results_file.write_text(
        "    vigil.runstate.x_f__mutmut_1: killed\n"
        "    vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1: survived\n",
        encoding="utf-8",
    )
    rc = main(["--src", str(src), "--results-file", str(results_file)])
    out = capsys.readouterr().out
    assert rc == 1
    assert "50.0%" in out
    assert "vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1: survived" in out

    def _return_exit_2(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["mutmut"], returncode=2, stdout="", stderr="bad args")

    monkeypatch.setattr(subprocess, "run", _return_exit_2)
    rc_exit2 = main(["--src", str(src), "--run"])
    out_exit2 = capsys.readouterr().out
    assert rc_exit2 == 1
    assert "exit 2" in out_exit2

    def _raise_timeout(*_args: object, **_kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd=["mutmut"], timeout=5)

    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    rc_timeout = main(["--src", str(src), "--run"])
    out_timeout = capsys.readouterr().out
    assert rc_timeout == 1
    assert "timed out" in out_timeout.lower()

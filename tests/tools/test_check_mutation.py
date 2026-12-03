from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tools.check_mutation import (
    check_mutation_score,
    find_sensitive_modules,
    main,
    mutant_module,
    parse_mutmut_results,
)

_FN_BODY = "from __future__ import annotations\n\ndef f() -> int:\n    return 1\n"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.happy
def test_find_sensitive_modules_includes_readers_init_and_skips_functionless(tmp_path: Path) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "registry" / "types.py", _FN_BODY)
    _write(src / "vigil" / "runstate" / "__init__.py", _FN_BODY)
    _write(src / "vigil" / "record" / "writer.py", _FN_BODY)
    _write(src / "vigil" / "readers" / "__init__.py", "")
    _write(src / "vigil" / "readers" / "const.py", "from __future__ import annotations\nX = 1\n")
    _write(src / "vigil" / "readers" / "example" / "__init__.py", _FN_BODY)
    _write(src / "vigil" / "readers" / "example" / "settings.py", _FN_BODY)
    _write(src / "vigil" / "readers" / "x_files.py", _FN_BODY)
    assert find_sensitive_modules(src) == [
        "vigil.readers.example",
        "vigil.readers.example.settings",
        "vigil.readers.x_files",
        "vigil.record",
        "vigil.runstate",
    ]


@pytest.mark.unhappy
def test_find_sensitive_modules_returns_empty_when_none_present(tmp_path: Path) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "registry" / "types.py", _FN_BODY)
    _write(src / "vigil" / "readers" / "__init__.py", "")
    assert find_sensitive_modules(src) == []
    assert find_sensitive_modules(tmp_path / "missing") == []


@pytest.mark.happy
def test_mutant_module_extracts_module_before_last_mutmut_component() -> None:
    assert mutant_module("vigil.runstate.x\u01c1RunState\u01c1__post_init____mutmut_5") == "vigil.runstate"
    assert mutant_module("vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1") == "vigil.runstate.calc"
    assert mutant_module("vigil.readers.example.x_load__mutmut_1") == "vigil.readers.example"
    assert mutant_module("vigil.readers.example.settings.x_read__mutmut_2") == "vigil.readers.example.settings"
    assert mutant_module("vigil.readers.x_files.x_read__mutmut_1") == "vigil.readers.x_files"
    assert mutant_module("vigil.readers.x_files.x\u01c1Reader\u01c1load__mutmut_1") == "vigil.readers.x_files"


@pytest.mark.unhappy
def test_mutant_module_rejects_name_without_mutmut_prefix() -> None:
    with pytest.raises(ValueError, match="module"):
        mutant_module("vigil.runstate.not_a_mutant_name")
    with pytest.raises(ValueError, match="module"):
        mutant_module("x_bare__mutmut_1")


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
        parse_mutmut_results("    vigil.runstate.x_m__mutmut_1: killed\n    garbage line without colon\n")
    with pytest.raises(ValueError, match="status"):
        parse_mutmut_results("    vigil.runstate.x_m__mutmut_1: killed\n    vigil.runstate.x_m__mutmut_2: bogus\n")


@pytest.mark.happy
def test_check_mutation_score_scores_readers_init_submodule_and_x_files_separately() -> None:
    results = {
        "killed": [
            *[f"vigil.record.x_w__mutmut_{i}" for i in range(10)],
            *[f"vigil.runstate.x_s__mutmut_{i}" for i in range(8)],
            *[f"vigil.readers.example.x_init__mutmut_{i}" for i in range(4)],
            *[f"vigil.readers.example.settings.x_read__mutmut_{i}" for i in range(4)],
            "vigil.readers.x_files.x_read__mutmut_1",
        ],
        "survived": [
            "vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1",
            "vigil.runstate.x_s__mutmut_9",
            "vigil.readers.example.x_init__mutmut_4",
            "vigil.readers.example.settings.x_read__mutmut_4",
            "vigil.registry.x_ignored__mutmut_1",
        ],
    }
    targets = [
        "vigil.record",
        "vigil.runstate",
        "vigil.readers.example",
        "vigil.readers.example.settings",
        "vigil.readers.x_files",
    ]
    assert check_mutation_score(results, min_score=80.0, module_prefixes=targets) == []


@pytest.mark.unhappy
def test_check_mutation_score_enforces_per_target_exact_match_and_flags_untargeted() -> None:
    results = {
        "killed": [
            *[f"vigil.record.x_w__mutmut_{i}" for i in range(95)],
            *[f"vigil.runstate.x_s__mutmut_{i}" for i in range(5)],
            *[f"vigil.readers.example.x_init__mutmut_{i}" for i in range(10)],
            "vigil.readers.example.settings.x_read__mutmut_1",
        ],
        "survived": [
            "vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1",
            *[f"vigil.runstate.x_s__mutmut_{i}" for i in range(10, 19)],
            "vigil.readers.example.settings.x_read__mutmut_2",
            "vigil.readers.orphan.x_leak__mutmut_1",
        ],
    }
    targets = [
        "vigil.record",
        "vigil.runstate",
        "vigil.readers.example",
        "vigil.readers.example.settings",
        "vigil.readers.empty",
    ]
    violations = check_mutation_score(results, min_score=80.0, module_prefixes=targets)
    assert len(violations) == 4
    assert any("vigil.runstate" in v and "33.3%" in v for v in violations)
    assert any("vigil.readers.example.settings" in v and "50.0%" in v for v in violations)
    assert any("vigil.readers.empty" in v and "no mutants" in v for v in violations)
    assert any("vigil.readers.orphan.x_leak__mutmut_1" in v and "no target" in v for v in violations)


@pytest.mark.happy
def test_main_skips_empty_readers_init_with_notice_and_prints_unkilled_on_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--src", str(tmp_path / "src")]) == 0
    assert "skipping" in capsys.readouterr().out

    src = tmp_path / "src"
    _write(src / "vigil" / "readers" / "__init__.py", "")
    _write(src / "vigil" / "readers" / "pkg" / "__init__.py", "")
    _write(src / "vigil" / "readers" / "x_files.py", _FN_BODY)
    _write(src / "vigil" / "runstate" / "__init__.py", _FN_BODY)
    results_file = tmp_path / "results.txt"
    results_file.write_text(
        "\n".join(f"    vigil.runstate.x_f__mutmut_{i}: killed" for i in range(4))
        + "\n    vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1: survived\n"
        + "    vigil.readers.x_files.x_f__mutmut_1: killed\n",
        encoding="utf-8",
    )
    rc = main(["--src", str(src), "--results-file", str(results_file)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "vigil.readers" in out and "skipping" in out
    assert "vigil.readers.pkg" in out
    assert "vigil.readers.x_files: 100.0%" in out
    assert "80.0%" in out
    assert "vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1: survived" in out


@pytest.mark.unhappy
def test_main_fails_on_function_module_with_zero_mutants_exit_code_2_stdout_tail_and_timeout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src"
    _write(src / "vigil" / "runstate" / "__init__.py", _FN_BODY)
    _write(src / "vigil" / "readers" / "untested.py", _FN_BODY)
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
    assert "vigil.readers.untested: no mutants recorded" in out
    assert "vigil.runstate.calc.x\u01c1Box\u01c1double__mutmut_1: survived" in out

    noisy_stdout = "\n".join(f"stdout-line-{i}" for i in range(1, 26))

    def _return_exit_2(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["mutmut"], returncode=2, stdout=noisy_stdout, stderr="bad args")

    monkeypatch.setattr(subprocess, "run", _return_exit_2)
    rc_exit2 = main(["--src", str(src), "--run"])
    out_exit2 = capsys.readouterr().out
    assert rc_exit2 == 1
    assert "exit 2" in out_exit2
    assert "bad args" in out_exit2
    assert "stdout-line-6" in out_exit2
    assert "stdout-line-25" in out_exit2
    assert "stdout-line-5\n" not in out_exit2

    calls = iter(
        [
            subprocess.CompletedProcess(args=["mutmut"], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(args=["mutmut"], returncode=1, stdout="results-out-line", stderr="results-err"),
        ]
    )
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: next(calls))
    rc_res_fail = main(["--src", str(src), "--run"])
    out_res_fail = capsys.readouterr().out
    assert rc_res_fail == 1
    assert "results-err" in out_res_fail
    assert "results-out-line" in out_res_fail

    def _raise_timeout(*_args: object, **_kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd=["mutmut"], timeout=5)

    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    rc_timeout = main(["--src", str(src), "--run"])
    out_timeout = capsys.readouterr().out
    assert rc_timeout == 1
    assert "timed out" in out_timeout.lower()

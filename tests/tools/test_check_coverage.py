from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.check_coverage import (
    READERS_EXEMPTIONS,
    STRICT_FILES,
    check_coverage_report,
    compute_percent,
    expected_strict_files,
    is_strict_file,
    main,
)


def _summary(stmts: int, cov_lines: int, branches: int, cov_branches: int) -> dict[str, object]:
    return {
        "num_statements": stmts,
        "covered_lines": cov_lines,
        "num_branches": branches,
        "covered_branches": cov_branches,
        "missing_lines": stmts - cov_lines,
        "missing_branches": branches - cov_branches,
    }


def _report(files: dict[str, dict[str, object]], *, branch_coverage: bool = True) -> dict[str, object]:
    return {
        "meta": {"branch_coverage": branch_coverage},
        "files": {path: {"summary": summary} for path, summary in files.items()},
    }


@pytest.mark.happy
def test_compute_percent_combines_statements_and_branches() -> None:
    assert compute_percent([_summary(80, 76, 20, 19)]) == pytest.approx(95.0)
    assert compute_percent([_summary(0, 0, 0, 0)]) == 100.0


@pytest.mark.unhappy
def test_compute_percent_rejects_empty_or_malformed_summary() -> None:
    with pytest.raises(ValueError, match="summaries"):
        compute_percent([])
    with pytest.raises(ValueError, match="numeric"):
        compute_percent([{"num_statements": "bad", "covered_lines": 0, "num_branches": 0, "covered_branches": 0}])


@pytest.mark.happy
def test_is_strict_file_uses_explicit_tuple_and_all_readers_unless_exempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert STRICT_FILES == ("src/vigil/record/writer.py", "src/vigil/record/disclosure.py")
    assert is_strict_file("src/vigil/record/writer.py") is True
    assert is_strict_file("src/vigil/record/disclosure.py") is True
    assert is_strict_file("src/vigil/readers/credentials.py") is True
    assert is_strict_file("src/vigil/readers/tool_servers.py") is True

    monkeypatch.setitem(READERS_EXEMPTIONS, "src/vigil/readers/tool_servers.py", "non-credential reader")
    assert is_strict_file("src/vigil/readers/tool_servers.py") is False


@pytest.mark.unhappy
def test_is_strict_file_ignores_filename_matching_and_rejects_blank_exemption_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert is_strict_file("src/vigil/record/disclosure_rules.py") is False
    assert is_strict_file("src/vigil/registry/types.py") is False
    assert is_strict_file("src/vigil/runstate/__init__.py") is False

    monkeypatch.setitem(READERS_EXEMPTIONS, "src/vigil/readers/sample.py", "   ")
    with pytest.raises(ValueError, match="reason"):
        is_strict_file("src/vigil/readers/sample.py")


@pytest.mark.happy
def test_expected_strict_files_lists_existing_strict_files_on_disk(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "vigil" / "record").mkdir(parents=True)
    (src / "vigil" / "readers").mkdir(parents=True)
    (src / "vigil" / "record" / "writer.py").write_text("from __future__ import annotations\n", encoding="utf-8")
    (src / "vigil" / "record" / "vocab.py").write_text("from __future__ import annotations\n", encoding="utf-8")
    (src / "vigil" / "readers" / "env_reader.py").write_text("from __future__ import annotations\n", encoding="utf-8")
    assert expected_strict_files(src) == [
        "src/vigil/readers/env_reader.py",
        "src/vigil/record/writer.py",
    ]


@pytest.mark.unhappy
def test_expected_strict_files_returns_empty_when_none_exist(tmp_path: Path) -> None:
    assert expected_strict_files(tmp_path / "missing") == []


@pytest.mark.happy
def test_check_coverage_report_passes_when_all_thresholds_met(tmp_path: Path) -> None:
    src = tmp_path / "src"
    for rel in (
        "vigil/registry/types.py",
        "vigil/runstate/__init__.py",
        "vigil/record/writer.py",
        "vigil/record/disclosure.py",
        "vigil/readers/credentials.py",
    ):
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("from __future__ import annotations\n", encoding="utf-8")
    report = _report(
        {
            "src/vigil/registry/types.py": _summary(90, 81, 10, 9),
            "src/vigil/runstate/__init__.py": _summary(80, 76, 20, 19),
            "src/vigil/record/writer.py": _summary(40, 40, 12, 12),
            "src/vigil/record/disclosure.py": _summary(20, 20, 6, 6),
            "src/vigil/readers/credentials.py": _summary(30, 30, 8, 8),
        }
    )
    assert check_coverage_report(report, src_dir=src) == []


@pytest.mark.unhappy
def test_check_coverage_report_fails_below_thresholds_missing_strict_or_malformed(tmp_path: Path) -> None:
    no_branch = _report({"src/vigil/registry/types.py": _summary(10, 10, 0, 0)}, branch_coverage=False)
    assert any("branch" in v for v in check_coverage_report(no_branch))

    src = tmp_path / "src"
    (src / "vigil" / "record").mkdir(parents=True)
    (src / "vigil" / "record" / "disclosure.py").write_text("from __future__ import annotations\n", encoding="utf-8")

    low = _report(
        {
            "src/vigil/registry/types.py": _summary(100, 80, 0, 0),
            "src/vigil/runstate/__init__.py": _summary(90, 85, 10, 9),
            "src/vigil/record/writer.py": _summary(10, 10, 4, 3),
            "src/vigil/readers/credentials.py": _summary(10, 9, 2, 2),
        }
    )
    violations = check_coverage_report(low, src_dir=src)
    joined = "\n".join(violations)
    assert "90%" in joined
    assert "vigil.runstate" in joined
    assert "writer.py" in joined
    assert "credentials.py" in joined
    assert "disclosure.py" in joined
    assert "missing from coverage report" in joined
    assert len(violations) == 5

    malformed = _report({"src/vigil/registry/types.py": {"num_statements": "oops"}})
    assert len(check_coverage_report(malformed)) == 1


@pytest.mark.happy
def test_main_skips_when_src_missing_and_passes_valid_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--src", str(tmp_path / "src")]) == 0
    assert "skipping" in capsys.readouterr().out

    src = tmp_path / "src" / "vigil"
    src.mkdir(parents=True)
    (src / "mod.py").write_text("from __future__ import annotations\n", encoding="utf-8")
    report_file = tmp_path / "coverage.json"
    report_file.write_text(json.dumps(_report({"src/vigil/mod.py": _summary(10, 9, 0, 0)})), encoding="utf-8")
    assert main(["--src", str(tmp_path / "src"), "--report", str(report_file)]) == 0


@pytest.mark.unhappy
def test_main_returns_one_on_missing_malformed_or_failing_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "src" / "vigil"
    src.mkdir(parents=True)
    (src / "mod.py").write_text("from __future__ import annotations\n", encoding="utf-8")
    assert main(["--src", str(tmp_path / "src"), "--report", str(tmp_path / "missing.json")]) == 1

    bad_root = tmp_path / "list.json"
    bad_root.write_text("[]", encoding="utf-8")
    assert main(["--src", str(tmp_path / "src"), "--report", str(bad_root)]) == 1
    assert "malformed" in capsys.readouterr().out.lower()

    report_file = tmp_path / "coverage.json"
    report_file.write_text(json.dumps(_report({"src/vigil/mod.py": _summary(10, 5, 0, 0)})), encoding="utf-8")
    rc = main(["--src", str(tmp_path / "src"), "--report", str(report_file)])
    assert rc == 1
    assert "90%" in capsys.readouterr().out

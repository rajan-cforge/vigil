from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.check_size import check_size, count_changed_lines, main


def _policy() -> dict[str, object]:
    return {
        "approvers": [],
        "changed_lines": {
            "limit": 400,
            "hard_ceiling": 800,
            "exclude_prefixes": ["tests/"],
            "exclude_files": ["requirements-dev.lock"],
            "exception_marker": "review-gate/size-exception",
        },
    }


@pytest.mark.happy
def test_count_changed_lines_counts_text_and_binary_and_excludes_tests_and_lock() -> None:
    numstat = (
        "120\t30\tsrc/vigil/mod.py\n"
        "50\t10\tdocs/notes.md\n"
        "500\t200\ttests/test_mod.py\n"
        "400\t0\trequirements-dev.lock\n"
        "-\t-\tassets/logo.png\n"
        "-\t-\ttests/fixtures/sample.bin\n"
    )
    total, per_file = count_changed_lines(numstat, ["tests/"], ["requirements-dev.lock"])
    assert total == 211
    assert per_file == {"src/vigil/mod.py": 150, "docs/notes.md": 60, "assets/logo.png": 1}


@pytest.mark.unhappy
def test_count_changed_lines_rejects_malformed_line() -> None:
    with pytest.raises(ValueError, match="numstat"):
        count_changed_lines("not-a-numstat-line\n", ["tests/"], [])


@pytest.mark.happy
def test_check_size_passes_at_or_under_limit() -> None:
    assert check_size("300\t100\tsrc/vigil/a.py\n", _policy()) == []


@pytest.mark.unhappy
def test_check_size_fails_above_limit_including_binary_and_states_exceptions_unsupported() -> None:
    violations = check_size("400\t0\tsrc/vigil/a.py\n-\t-\tassets/icon.png\n", _policy())
    assert len(violations) == 1
    assert "401" in violations[0]
    assert "not supported yet" in violations[0]


@pytest.mark.happy
def test_main_returns_zero_for_numstat_under_limit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(_policy()), encoding="utf-8")
    numstat_file = tmp_path / "numstat.txt"
    numstat_file.write_text("150\t20\ttools/a.py\n500\t0\ttests/test_a.py\n", encoding="utf-8")
    assert main(["--policy", str(policy_file), "--numstat-file", str(numstat_file)]) == 0
    assert main(["--policy", str(policy_file)]) == 0
    assert "nothing measured" in capsys.readouterr().out


@pytest.mark.unhappy
def test_main_returns_one_when_over_limit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(_policy()), encoding="utf-8")
    numstat_file = tmp_path / "numstat.txt"
    numstat_file.write_text("450\t0\ttools/a.py\n", encoding="utf-8")
    rc = main(["--policy", str(policy_file), "--numstat-file", str(numstat_file)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "450" in captured.out
    assert "not supported yet" in captured.out

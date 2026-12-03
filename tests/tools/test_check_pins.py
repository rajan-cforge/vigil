from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.check_pins import check_pins, is_pinned_uses, load_workflow_prefixes, main


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _write_policy(root: Path, prefixes: list[str] | None = None) -> Path:
    policy_path = root / ".github" / "review-gate" / "policy.json"
    data = {
        "gate_files": {
            "workflow_prefixes": prefixes if prefixes is not None else [".github/workflows/", ".github/actions/"]
        }
    }
    return _write(policy_path, json.dumps(data))


@pytest.mark.happy
def test_load_workflow_prefixes_reads_policy_list(tmp_path: Path) -> None:
    policy = _write_policy(tmp_path, [".github/workflows/", ".github/actions/"])
    assert load_workflow_prefixes(policy) == [".github/workflows/", ".github/actions/"]


@pytest.mark.unhappy
def test_load_workflow_prefixes_rejects_missing_or_invalid_policy(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="policy"):
        load_workflow_prefixes(tmp_path / "missing.json")
    bad = _write(tmp_path / "bad.json", json.dumps({"gate_files": {"workflow_prefixes": []}}))
    with pytest.raises(ValueError, match="workflow_prefixes"):
        load_workflow_prefixes(bad)


@pytest.mark.happy
def test_is_pinned_uses_accepts_full_sha_and_local_path() -> None:
    sha = "a" * 40
    assert is_pinned_uses(f"actions/checkout@{sha}") is True
    assert is_pinned_uses(f"github/codeql-action/init@{sha}") is True
    assert is_pinned_uses("./.github/actions/local-step") is True


@pytest.mark.unhappy
def test_is_pinned_uses_rejects_tags_short_shas_docker_and_empty() -> None:
    assert is_pinned_uses("actions/checkout@v4") is False
    assert is_pinned_uses("actions/checkout@main") is False
    assert is_pinned_uses("actions/checkout@abcdef123456") is False
    assert is_pinned_uses("actions/checkout@" + "A" * 40) is False
    assert is_pinned_uses("docker://alpine:3.20") is False
    assert is_pinned_uses("./") is False
    assert is_pinned_uses("") is False


@pytest.mark.happy
def test_check_pins_passes_for_pinned_workflows_and_ignores_run_blocks(tmp_path: Path) -> None:
    _write_policy(tmp_path)
    sha = "0123456789abcdef0123456789abcdef01234567"
    _write(
        tmp_path / ".github" / "workflows" / "ci.yml",
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{sha} # v7\n"
        "      - uses: ./.github/actions/setup\n"
        "      - name: Script\n"
        "        run: |\n"
        "          echo 'uses: actions/checkout@v4'\n"
        "          uses: not/a-step@v1\n",
    )
    _write(
        tmp_path / ".github" / "actions" / "setup" / "action.yaml",
        f"runs:\n  steps:\n    - uses: 'actions/setup-python@{sha}'\n",
    )
    assert check_pins(tmp_path) == []


@pytest.mark.unhappy
def test_check_pins_flags_unpinned_uses_in_workflows_and_actions(tmp_path: Path) -> None:
    _write_policy(tmp_path)
    _write(
        tmp_path / ".github" / "workflows" / "ci.yml",
        "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n",
    )
    _write(
        tmp_path / ".github" / "actions" / "helper" / "action.yml",
        "runs:\n  steps:\n    - uses: docker://python:3.12\n",
    )
    violations = check_pins(tmp_path)
    assert len(violations) == 2
    assert any("ci.yml:4:" in v for v in violations)
    assert any("action.yml:3:" in v for v in violations)


@pytest.mark.unhappy
def test_check_pins_flags_unparseable_uses_keys_quoted_flow_anchor_alias(tmp_path: Path) -> None:
    _write_policy(tmp_path)
    sha = "0123456789abcdef0123456789abcdef01234567"
    _write(
        tmp_path / ".github" / "workflows" / "tricky.yml",
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        f'      - "uses": actions/checkout@{sha}\n'
        f"      - 'uses': actions/checkout@{sha}\n"
        f"      - {{name: x, uses: actions/checkout@{sha}}}\n"
        f"      - uses: &pinned actions/checkout@{sha}\n"
        "      - uses: *pinned\n"
        "      - uses: >-\n"
        "          actions/checkout@v4\n",
    )
    violations = check_pins(tmp_path)
    assert len(violations) == 6
    for lineno in (4, 5, 6, 7, 8, 9):
        assert any(f"tricky.yml:{lineno}:" in v for v in violations)


@pytest.mark.happy
def test_main_returns_zero_when_all_actions_pinned(tmp_path: Path) -> None:
    policy = _write_policy(tmp_path)
    sha = "abcdef0123456789abcdef0123456789abcdef01"
    _write(tmp_path / ".github" / "workflows" / "ci.yml", f"steps:\n  - uses: actions/checkout@{sha}\n")
    assert main(["--root", str(tmp_path), "--policy", str(policy)]) == 0


@pytest.mark.unhappy
def test_main_returns_one_and_prints_unpinned_uses(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy = _write_policy(tmp_path)
    _write(tmp_path / ".github" / "workflows" / "ci.yml", "steps:\n  - uses: actions/checkout@v4\n")
    rc = main(["--root", str(tmp_path), "--policy", str(policy)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "ci.yml:2:" in captured.out

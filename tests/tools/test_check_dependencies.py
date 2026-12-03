from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.check_dependencies import (
    check_dependencies,
    check_lock_file,
    check_manifest_dependencies,
    main,
)

_FAKE_HASH = "a" * 64


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _setup_valid_repo(root: Path) -> Path:
    policy = _write(
        root / ".github" / "review-gate" / "policy.json",
        json.dumps(
            {
                "dependencies": {
                    "manifest": "pyproject.toml",
                    "lock_input": "requirements-dev.in",
                    "lock_file": "requirements-dev.lock",
                }
            }
        ),
    )
    _write(root / "pyproject.toml", '[project]\nname = "vigil"\ndependencies = []\n')
    _write(root / "requirements-dev.in", "pytest==9.2.0\nruff==0.17.6\n")
    _write(
        root / "requirements-dev.lock",
        "# header\n"
        "pytest==9.2.0 \\\n"
        f"    --hash=sha256:{_FAKE_HASH}\n"
        "ruff==0.17.6 ; sys_platform != 'none' \\\n"
        f"    --hash=sha256:{_FAKE_HASH}\n",
    )
    return policy


@pytest.mark.happy
def test_check_manifest_dependencies_accepts_empty_list(tmp_path: Path) -> None:
    manifest = _write(tmp_path / "pyproject.toml", '[project]\nname = "vigil"\ndependencies = []\n')
    assert check_manifest_dependencies(manifest) == []


@pytest.mark.unhappy
def test_check_manifest_dependencies_rejects_non_empty_dynamic_optional_or_missing(tmp_path: Path) -> None:
    assert len(check_manifest_dependencies(tmp_path / "missing.toml")) == 1
    manifest = _write(tmp_path / "pyproject.toml", '[project]\nname = "vigil"\ndependencies = ["requests>=2"]\n')
    violations = check_manifest_dependencies(manifest)
    assert len(violations) == 1
    assert "dependencies" in violations[0]

    dynamic_manifest = _write(
        tmp_path / "dynamic.toml",
        '[project]\nname = "vigil"\ndynamic = ["dependencies", "optional-dependencies"]\n',
    )
    dyn_violations = check_manifest_dependencies(dynamic_manifest)
    assert len(dyn_violations) == 2
    assert any("dynamic" in v for v in dyn_violations)

    opt_manifest = _write(
        tmp_path / "opt.toml",
        '[project]\nname = "vigil"\ndependencies = []\n\n[project.optional-dependencies]\nextra = ["httpx"]\n',
    )
    opt_violations = check_manifest_dependencies(opt_manifest)
    assert len(opt_violations) == 1
    assert "optional-dependencies" in opt_violations[0]


@pytest.mark.happy
def test_check_lock_file_accepts_exact_versions_and_hashes(tmp_path: Path) -> None:
    lock_in = _write(tmp_path / "requirements-dev.in", "pytest==9.2.0\n")
    lock = _write(
        tmp_path / "requirements-dev.lock",
        f"pytest==9.2.0 \\\n    --hash=sha256:{_FAKE_HASH}\n",
    )
    assert check_lock_file(lock, lock_in) == []


@pytest.mark.unhappy
def test_check_lock_file_rejects_unpinned_unhashed_or_stale_lock(tmp_path: Path) -> None:
    lock_in = _write(tmp_path / "requirements-dev.in", "pytest==9.2.0\nruff==0.17.6\n")
    lock = _write(
        tmp_path / "requirements-dev.lock",
        f"pytest>=9.0.0 \\\n    --hash=sha256:{_FAKE_HASH}\npluggy==1.7.0\n",
    )
    violations = check_lock_file(lock, lock_in)
    joined = "\n".join(violations)
    assert "exact version" in joined
    assert "hash" in joined
    assert "ruff==0.17.6" in joined


@pytest.mark.happy
def test_check_dependencies_passes_when_valid_and_lock_regenerated(tmp_path: Path) -> None:
    _setup_valid_repo(tmp_path)
    assert check_dependencies(tmp_path, changed_files={"requirements-dev.in", "requirements-dev.lock"}) == []


@pytest.mark.unhappy
def test_check_dependencies_fails_when_lock_input_changed_without_lock_or_policy_missing_keys(
    tmp_path: Path,
) -> None:
    _setup_valid_repo(tmp_path)
    violations = check_dependencies(tmp_path, changed_files={"requirements-dev.in"})
    assert len(violations) == 1
    assert "requirements-dev.lock" in violations[0]

    bad_policy = _write(tmp_path / "bad_policy.json", json.dumps({"dependencies": {"manifest": "pyproject.toml"}}))
    policy_violations = check_dependencies(tmp_path, policy_path=bad_policy)
    assert len(policy_violations) == 1
    assert "lock_input" in policy_violations[0] or "lock_file" in policy_violations[0]


@pytest.mark.happy
def test_main_returns_zero_on_valid_dependencies(tmp_path: Path) -> None:
    policy = _setup_valid_repo(tmp_path)
    assert main(["--root", str(tmp_path), "--policy", str(policy)]) == 0


@pytest.mark.unhappy
def test_main_returns_one_when_dependencies_added(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy = _setup_valid_repo(tmp_path)
    _write(tmp_path / "pyproject.toml", '[project]\nname = "vigil"\ndependencies = ["httpx"]\n')
    rc = main(["--root", str(tmp_path), "--policy", str(policy)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "dependencies" in captured.out

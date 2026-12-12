"""The activity readers of PLAN item 3 take shared helpers from readers/_common.py, never from another reader's module
(the 2026-12-12 08:10 ruling): a reader's private name is that reader's own."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import vigil.readers._json_stream

READERS = Path(vigil.readers._json_stream.__file__).parent
_PLAN_ITEM_3 = (
    "antigravity_cli_transcripts",
    "claude_code_transcripts",
    "claude_desktop",
    "claude_in_chrome",
    "openclaw_transcripts",
    "sculptor",
)
_BEFORE_PLAN_ITEM_3 = {"claude_desktop": ["claude_code._DEFAULT_MODE_MAP"]}
"""On main before this PR and outside the 08:10 ruling's list; left for its owner."""


def _private_imports_from_readers(module: str) -> list[str]:
    tree = ast.parse((READERS / f"{module}.py").read_text(encoding="utf-8"))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("vigil.readers."):
            source = node.module.rsplit(".", 1)[1]
            if not source.startswith("_"):
                found += [f"{source}.{alias.name}" for alias in node.names if alias.name.startswith("_")]
    return found


@pytest.mark.happy
@pytest.mark.parametrize("module", _PLAN_ITEM_3)
def test_activity_reader_imports_no_private_helper_from_another_reader(module: str) -> None:
    assert _private_imports_from_readers(module) == _BEFORE_PLAN_ITEM_3.get(module, [])


@pytest.mark.unhappy
def test_activity_dates_module_is_gone_into_common() -> None:
    assert not (READERS / "_activity_dates.py").exists()

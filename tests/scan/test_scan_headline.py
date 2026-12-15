"""The headline answers the scan gives from vendor documentation or from settings another agent shares (claims D5,
R17b, HL1 to HL3 and HL6): each cell, its value, basis and reason, through product_answers and write_scan."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.scan.test_scan import (
    _discovery_settled,
    _no_real_machine,  # noqa: F401 - fixture
    _scan,
)
from tests.scan.test_scan_readers import _every_product
from vigil.registry import Agent, Tri, TriValue

_A = "permissions.agent."
_UNDOCUMENTED = {"value": None, "strength": "unknown", "reason": "undocumented-by-vendor"}
_UNREADABLE = {"value": None, "strength": "unknown", "reason": "unreadable"}


def _answers(machine: dict, slug: str, version: str | None = None) -> dict:
    from vigil.scan import _readers

    agent = Agent(id=slug, name=slug, known=True, installed=TriValue(Tri.YES), version=version)
    return _readers.product_answers(agent, machine, machine["roots"], {})


# --- Grok Build desktop (C2), Claude in Chrome (D5, HL2), OpenClaw (R17b, HL3), Claude Desktop's acceptance (HL6).
@pytest.mark.happy
def test_product_answers_leaves_grok_build_desktops_bypass_acceptance_undocumented(tmp_path: Path) -> None:
    """C2: Run Everything exists, and no file or store is named for the run mode or for its acceptance."""
    assert _answers(_every_product(tmp_path), "cursor")[_A + "bypass_previously_accepted"] == _UNDOCUMENTED


@pytest.mark.unhappy
def test_product_answers_declares_grok_build_desktops_bypass_acceptance_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    def broken(**_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_grok_build_permissions", broken)
    assert _answers(_every_product(tmp_path), "cursor")[_A + "bypass_previously_accepted"] == _UNREADABLE


@pytest.mark.happy
def test_product_answers_gives_claude_in_chromes_documented_modes(tmp_path: Path) -> None:
    """HL2: Skip turns approvals off; an organisation's controls are in its account (MD2). D5: the mode in use is on
    disk in no place the docs name. The cells that do not apply stay unwritten."""
    answers = _answers(_every_product(tmp_path), "claude-in-chrome")
    assert answers[_A + "bypass_available"] == {
        "value": "yes",
        "strength": "exact",
        "basis": ["vendor-documentation"],
        "coverage": "partial",
        "missing": ["held-in-vendor-account"],
    }
    assert answers[_A + "starting_mode"] == _UNDOCUMENTED
    for name in ("widest_in_force", "widest_configured", "sandbox", "bypass_previously_accepted"):
        assert _A + name not in answers, name


@pytest.mark.happy
def test_product_answers_gives_openclaws_documented_bypass(tmp_path: Path) -> None:
    """R17b: exec security full runs anything without asking, in every version the row quotes."""
    answers = _answers(_every_product(tmp_path), "openclaw")
    documented = {"value": "yes", "strength": "exact", "basis": ["vendor-documentation"]}
    assert answers[_A + "bypass_available"] == documented


@pytest.mark.unhappy
def test_product_answers_declares_openclaws_acknowledgement_when_the_reader_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil.scan import _readers

    def broken(**_kwargs: object) -> None:
        raise OSError("zq")

    monkeypatch.setattr(_readers, "read_openclaw", broken)
    assert _answers(_every_product(tmp_path), "openclaw")[_A + "bypass_previously_accepted"] == _UNREADABLE


@pytest.mark.happy
def test_product_answers_leaves_claude_desktops_bypass_acceptance_undocumented(tmp_path: Path) -> None:
    """HL6: a dialog is reported, and no vendor page says where its acceptance is kept."""
    assert _answers(_every_product(tmp_path), "claude-desktop")[_A + "bypass_previously_accepted"] == _UNDOCUMENTED


@pytest.mark.happy
def test_write_scan_writes_the_documented_headline_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Each line passes the validator with the new answers in it, and none is refused."""
    _discovery_settled(monkeypatch, {"claude-in-chrome", "openclaw", "cursor", "claude-desktop"})
    machine = _every_product(tmp_path)
    folder = machine["roots"].home / ".openclaw"
    folder.mkdir()
    (folder / "openclaw.json").write_text(json.dumps({"wizard": {"securityAcknowledgedAt": "zq-when"}}), "utf-8")
    lines = _scan(tmp_path, machine)
    assert lines[0]["item_refused"] == []
    items = {line["ai_agent"]["uid"]: line["permissions"]["agent"] for line in lines[1:]}
    assert items["claude-in-chrome"]["bypass_available"]["value"] == "yes"
    assert items["claude-in-chrome"]["starting_mode"] == _UNDOCUMENTED
    assert items["openclaw"]["bypass_previously_accepted"]["value"] == "yes"
    assert items["cursor"]["bypass_previously_accepted"] == _UNDOCUMENTED
    assert items["claude-desktop"]["bypass_previously_accepted"] == _UNDOCUMENTED
    assert "zq-when" not in json.dumps(lines)

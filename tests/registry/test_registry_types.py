"""Value types shared by the registry, discovery and run-state."""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

import pytest

from vigil.registry import JOIN_EXACT, JOIN_HEURISTIC, REASONS, Agent, Component, Tri, TriValue, tilde

HOME = Path("/fixture/home")
RECORD_FORMAT = Path(__file__).resolve().parents[2] / "docs" / "record-format.md"


def record_format_reasons() -> tuple[str, ...]:
    for line in RECORD_FORMAT.read_text(encoding="utf-8").splitlines():
        if line.startswith("| `reason` |"):
            return tuple(re.findall(r"`([a-z-]+)`", line.split("|")[2]))
    raise AssertionError("the record format has no reason row")


@pytest.mark.happy
def test_reasons_are_exactly_the_record_format_reason_vocabulary():
    assert REASONS == record_format_reasons()
    assert len(REASONS) == 11


@pytest.mark.unhappy
def test_reasons_hold_no_free_text_or_duplicates():
    assert len(set(REASONS)) == len(REASONS)
    assert all(re.fullmatch(r"[a-z]+(-[a-z]+)*", r) for r in REASONS)


class TestTri:
    @pytest.mark.happy
    def test_tri_values_are_the_record_yes_no_words_and_unknown(self):
        assert [t.value for t in Tri] == ["yes", "no", "unknown"]
        assert Tri.YES == "yes"

    @pytest.mark.unhappy
    def test_tri_has_no_boolean_or_empty_value(self):
        for bad in (True, False, "", "known-yes", None):
            with pytest.raises(ValueError):
                Tri(bad)


class TestTriValue:
    @pytest.mark.happy
    def test_tri_value_known_states_carry_no_reason_or_detail(self):
        assert TriValue(Tri.YES).reason is None and TriValue(Tri.YES).detail is None
        assert TriValue(Tri.NO).state is Tri.NO

    @pytest.mark.happy
    @pytest.mark.parametrize("reason", REASONS)
    def test_tri_value_unknown_takes_any_reason_code(self, reason):
        assert TriValue(Tri.UNKNOWN, reason).reason == reason

    @pytest.mark.happy
    def test_tri_value_detail_is_kept_apart_from_the_reason_code(self):
        value = TriValue(Tri.UNKNOWN, "unreadable", detail="Info.plist is not a property list")
        assert (value.reason, value.detail) == ("unreadable", "Info.plist is not a property list")

    @pytest.mark.unhappy
    @pytest.mark.parametrize("reason", [None, "", " ", 5, b"unreadable", "Unreadable", "could not read the file"])
    def test_tri_value_unknown_needs_a_reason_code(self, reason):
        with pytest.raises(ValueError, match="reason code"):
            TriValue(Tri.UNKNOWN, reason)

    @pytest.mark.unhappy
    @pytest.mark.parametrize("detail", ["", " \t", 5, b"text"])
    def test_tri_value_detail_must_be_non_blank_text(self, detail):
        with pytest.raises(ValueError, match="detail"):
            TriValue(Tri.UNKNOWN, "unreadable", detail=detail)

    @pytest.mark.unhappy
    @pytest.mark.parametrize(("reason", "detail"), [("unreadable", None), ("", None), (None, "a detail")])
    def test_tri_value_reason_or_detail_on_a_known_state_is_refused(self, reason, detail):
        with pytest.raises(ValueError, match="only allowed"):
            TriValue(Tri.YES, reason, detail=detail)

    @pytest.mark.unhappy
    def test_tri_value_state_must_be_a_tri(self):
        with pytest.raises(ValueError, match="Tri"):
            TriValue("yes")  # type: ignore[arg-type]


class TestTilde:
    @pytest.mark.happy
    def test_tilde_rewrites_paths_under_home(self):
        assert tilde("/fixture/home/.claude/settings.json", HOME) == "~/.claude/settings.json"
        assert tilde("/fixture/home", HOME) == "~"

    @pytest.mark.happy
    def test_tilde_leaves_paths_outside_home(self):
        assert tilde("/Applications/Example.app", HOME) == "/Applications/Example.app"

    @pytest.mark.unhappy
    def test_tilde_none_stays_none(self):
        assert tilde(None, HOME) is None

    @pytest.mark.unhappy
    def test_tilde_does_not_match_a_sibling_that_shares_the_prefix(self):
        assert tilde("/fixture/home2/file", HOME) == "/fixture/home2/file"
        assert tilde("relative/fixture/home/file", HOME) == "relative/fixture/home/file"


class TestComponent:
    @pytest.mark.happy
    def test_component_with_a_known_join(self):
        c = Component(kind="helper", name="Helper", path="~/Example", join=JOIN_EXACT, source="bundle")
        assert c.join == "exact"
        assert Component("app", "A", None, JOIN_HEURISTIC, "launchd").path is None

    @pytest.mark.unhappy
    def test_component_join_outside_the_vocabulary_is_refused(self):
        with pytest.raises(ValueError, match="join"):
            Component(kind="helper", name="Helper", path=None, join="guess", source="bundle")


class TestAgent:
    @pytest.mark.happy
    def test_agent_defaults_say_nothing_was_found(self):
        agent = Agent(id="example", name="Example", known=True, installed=TriValue(Tri.YES))
        assert agent.anchors == () and agent.components == () and agent.launchd_programs == {}
        assert agent.interpreter_hosted is False and agent.no_process_reason is None and agent.version is None

    @pytest.mark.happy
    def test_agent_keeps_its_components_and_programs(self):
        part = Component("app", "A", None, JOIN_EXACT, "bundle")
        agent = Agent("a", "A", True, TriValue(Tri.YES), components=(part,), launchd_programs={"x": "/x"})
        assert agent.components == (part,) and agent.launchd_programs == {"x": "/x"}
        assert hash(agent) == hash(Agent("a", "A", True, TriValue(Tri.YES), components=(part,)))

    @pytest.mark.unhappy
    def test_agent_installed_must_be_a_tri_value(self):
        with pytest.raises(ValueError, match="installed"):
            Agent(id="example", name="Example", known=True, installed=Tri.YES)  # type: ignore[arg-type]

    @pytest.mark.unhappy
    @pytest.mark.parametrize("components", [[], ("not a component",)])
    def test_agent_components_must_be_a_tuple_of_components(self, components):
        with pytest.raises(ValueError, match="components"):
            Agent("a", "A", True, TriValue(Tri.YES), components=components)

    @pytest.mark.unhappy
    def test_agent_is_frozen_and_its_programs_read_only(self):
        programs = {"x": "/x"}
        agent = Agent("a", "A", True, TriValue(Tri.YES), launchd_programs=programs)
        with pytest.raises(dataclasses.FrozenInstanceError):
            agent.anchors = ("/y",)  # type: ignore[misc]
        with pytest.raises(TypeError):
            agent.launchd_programs["y"] = "/y"  # type: ignore[index]
        programs["z"] = "/z"
        assert "z" not in agent.launchd_programs

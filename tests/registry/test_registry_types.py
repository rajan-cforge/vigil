"""Value types shared by the registry, discovery and run-state."""

from __future__ import annotations

from pathlib import Path

import pytest

from vigil.registry import JOIN_EXACT, JOIN_HEURISTIC, Agent, Component, Tri, TriValue, tilde

HOME = Path("/fixture/home")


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
    def test_tri_value_known_states_need_no_reason(self):
        assert TriValue(Tri.YES).reason is None
        assert TriValue(Tri.NO).state is Tri.NO

    @pytest.mark.happy
    def test_tri_value_unknown_carries_its_reason(self):
        assert TriValue(Tri.UNKNOWN, "unreadable").reason == "unreadable"

    @pytest.mark.unhappy
    @pytest.mark.parametrize("reason", [None, "", " ", "\t\n", 5, b"unreadable"])
    def test_tri_value_unknown_without_a_reason_is_refused(self, reason):
        """The reason is shown to the reader, so it must be a string with visible text."""
        with pytest.raises(ValueError, match="must say why"):
            TriValue(Tri.UNKNOWN, reason)

    @pytest.mark.unhappy
    def test_tri_value_reason_on_a_known_state_is_refused(self):
        with pytest.raises(ValueError, match="only allowed"):
            TriValue(Tri.YES, "unreadable")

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
        assert agent.anchors == () and agent.components == [] and agent.launchd_programs == {}
        assert agent.interpreter_hosted is False and agent.no_process_reason is None and agent.version is None

    @pytest.mark.unhappy
    def test_agent_installed_must_be_a_tri_value(self):
        with pytest.raises(ValueError, match="installed"):
            Agent(id="example", name="Example", known=True, installed=Tri.YES)  # type: ignore[arg-type]

    @pytest.mark.unhappy
    def test_agent_defaults_are_not_shared_between_instances(self):
        a = Agent(id="a", name="A", known=True, installed=TriValue(Tri.YES))
        b = Agent(id="b", name="B", known=True, installed=TriValue(Tri.YES))
        a.components.append(Component("app", "A", None, JOIN_EXACT, "bundle"))
        a.launchd_programs["x"] = "/x"
        assert b.components == [] and b.launchd_programs == {}

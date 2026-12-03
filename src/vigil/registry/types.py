"""Value types shared by the registry, discovery and run-state.

Names and labels in these types come from plists and other files on the scanned
machine, so they are untrusted text: a consumer places them as text, never as markup.
"""

from __future__ import annotations

import enum
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from vigil.registry.vocab import REASONS

JOIN_EXACT = "exact"
JOIN_HEURISTIC = "heuristic"
JOINS = (JOIN_EXACT, JOIN_HEURISTIC)


class Tri(enum.StrEnum):
    """The three states of every yes/no answer; unknown is never written as no."""

    YES = "yes"
    NO = "no"
    UNKNOWN = "unknown"


def tilde(path: str | None, home: Path) -> str | None:
    """Rewrite a path under ``home`` to start with ``~`` so output carries no user name."""
    if path is None:
        return None
    home_str = str(home)
    if path == home_str:
        return "~"
    if path.startswith(home_str + "/"):
        return "~" + path[len(home_str) :]
    return path


@dataclass(frozen=True)
class TriValue:
    """A tri-state; unknown needs a reason code from ``REASONS`` and may add a detail."""

    state: Tri
    reason: str | None = None
    detail: str | None = None
    """Free text for the machine report, kept apart from the reason code."""

    def __post_init__(self) -> None:
        if not isinstance(self.state, Tri):
            raise ValueError("state must be a Tri")
        if self.state is not Tri.UNKNOWN:
            if self.reason is not None or self.detail is not None:
                raise ValueError("a reason or detail is only allowed on an unknown state")
            return
        if self.reason not in REASONS:
            raise ValueError("an unknown state needs a reason code from REASONS")
        if self.detail is not None and not (isinstance(self.detail, str) and self.detail.strip()):
            raise ValueError("a detail must be non-blank text")


@dataclass(frozen=True)
class Component:
    """One installed part of exactly one agent: app, program, helper, LaunchAgent."""

    kind: str
    name: str
    path: str | None
    join: str
    source: str

    def __post_init__(self) -> None:
        if self.join not in JOINS:
            raise ValueError(f"join must be one of {JOINS}")


@dataclass(frozen=True)
class Agent:
    """A registry entry as found on this machine, or an unknown item found by a sweep."""

    id: str
    name: str
    known: bool
    installed: TriValue
    aliases: tuple[str, ...] = ()
    version: str | None = None
    components: tuple[Component, ...] = ()
    anchors: tuple[str, ...] = ()
    """Absolute paths that identify this agent's processes."""
    launchd_programs: Mapping[str, str] = field(default_factory=dict, hash=False)
    """LaunchAgent label to resolved program path, for labels the registry claims."""
    interpreter_hosted: bool = False
    """True when the agent runs as a script under a generic interpreter such as node."""
    no_process_reason: str | None = None
    """Why this agent can never be matched to a process, when it cannot."""

    def __post_init__(self) -> None:
        if not isinstance(self.installed, TriValue):
            raise ValueError("installed must be a TriValue")
        if not (isinstance(self.components, tuple) and all(isinstance(c, Component) for c in self.components)):
            raise ValueError("components must be a tuple of Component")
        object.__setattr__(self, "launchd_programs", MappingProxyType(dict(self.launchd_programs)))

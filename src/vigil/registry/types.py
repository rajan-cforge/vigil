"""Value types shared by the registry, discovery and run-state.

Names and labels in these types come from plists and other files on the scanned
machine, so they are untrusted text: a consumer places them as text, never as markup.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from pathlib import Path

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
    """A tri-state with the reason that is mandatory when the state is unknown."""

    state: Tri
    reason: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.state, Tri):
            raise ValueError("state must be a Tri")
        if self.state is Tri.UNKNOWN and not (isinstance(self.reason, str) and self.reason.strip()):
            raise ValueError("an unknown state must say why, in a non-blank string")
        if self.state is not Tri.UNKNOWN and self.reason is not None:
            raise ValueError("a reason is only allowed on an unknown state")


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


@dataclass
class Agent:
    """A registry entry as found on this machine, or an unknown item found by a sweep."""

    id: str
    name: str
    known: bool
    installed: TriValue
    aliases: tuple[str, ...] = ()
    version: str | None = None
    components: list[Component] = field(default_factory=list)
    anchors: tuple[str, ...] = ()
    """Absolute paths that identify this agent's processes."""
    launchd_programs: dict[str, str] = field(default_factory=dict)
    """LaunchAgent label to resolved program path, for labels the registry claims."""
    interpreter_hosted: bool = False
    """True when the agent runs as a script under a generic interpreter such as node."""
    no_process_reason: str | None = None
    """Why this agent can never be matched to a process, when it cannot."""

    def __post_init__(self) -> None:
        if not isinstance(self.installed, TriValue):
            raise ValueError("installed must be a TriValue")

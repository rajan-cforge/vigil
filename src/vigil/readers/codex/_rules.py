"""Inventory the literal prefix rules documented by OpenAI (claims X17)."""

from __future__ import annotations

import os
import re
import stat
from collections import Counter
from collections.abc import Iterator, Sequence
from itertools import islice, product
from pathlib import Path

from vigil.readers._rule_stream import classify_shell_rule_stream
from vigil.readers.rules import compute_widest_configured
from vigil.record.vocab import VOCABULARIES

_MAX_BYTES = 128 * 1024
_MAX_ENTRIES = 128
_MAX_EXPANSIONS = 128
_OPEN = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_TOKEN = re.compile(
    r"""(?P<skip>\s+|#[^\n]*)|(?P<string>"(?:[^"\\\n]|\\[^\n])*"|'(?:[^'\\\n]|\\[^\n])*')|[A-Za-z_]\w*|."""
)
_WORD = re.compile(r"[A-Za-z0-9_./+=-]{1,256}")
_DECISIONS = {"allow": "allow", "prompt": "ask", "forbidden": "deny"}
_ORDER = (*VOCABULARIES["widest_configured"], "narrow", "ungrouped")


class _InvalidRules(Exception):
    """The supported literal rule syntax is malformed."""


class _UnsupportedRules(Exception):
    """The file uses syntax outside the static reader's scope."""


class _Tokens:
    def __init__(self, text: str) -> None:
        self._tokens = _TOKEN.finditer(text)
        self.value = ""
        self.new_line = False
        self.take()

    def take(self) -> str:
        previous = self.value
        self.value = ""
        self.new_line = False
        for match in self._tokens:
            if match.lastgroup != "skip":
                self.value = match[0]
                break
            self.new_line |= "\n" in match[0]
        return previous

    def expect(self, value: str) -> None:
        if self.take() != value:
            raise _InvalidRules

    def items(self, end: str) -> Iterator[None]:
        while self.value != end:
            yield
            if self.value == end:
                break
            self.expect(",")
        self.expect(end)

    def string(self) -> str:
        token = self.take()
        if not token.startswith(('"', "'")) or len(token) < 2:
            raise _InvalidRules
        if "\\" in token:
            raise _UnsupportedRules
        return token[1:-1]

    def literals(self, *, nested: bool) -> list[str | list[str]]:
        self.expect("[")
        items: list[str | list[str]] = []
        for _ in self.items("]"):
            if self.value == "[" and nested:
                self.take()
                items.append([self.string() for _ in self.items("]")])
            else:
                items.append(self.string())
        return items


def _group(pattern: list[str | list[str]]) -> str:
    options = [(item,) if isinstance(item, str) else item for item in pattern]
    if len(options) > 32 or any(not _WORD.fullmatch(word) for option in options for word in option):
        raise _UnsupportedRules
    prefixes = list(islice(product(*options), _MAX_EXPANSIONS + 1))
    if len(prefixes) > _MAX_EXPANSIONS:
        raise _UnsupportedRules
    # Starlark patterns match an argv prefix. The trailing wildcard is synthetic and only feeds the shared classifier.
    groups = (classify_shell_rule_stream(iter(" ".join((*prefix, "*")))) for prefix in prefixes)
    return min(groups, key=_ORDER.index)


def _prefix_rule(tokens: _Tokens) -> tuple[str, str | None]:
    tokens.expect("(")
    pattern: list[str | list[str]] = []
    decision = "allow"
    examples: dict[str, list[str | list[str]]] = {}
    seen: set[str] = set()
    for _ in tokens.items(")"):
        name = tokens.take()
        if name in seen:
            raise _InvalidRules
        seen.add(name)
        tokens.expect("=")
        if name == "pattern":
            pattern = tokens.literals(nested=True)
        elif name == "decision":
            decision = tokens.string()
        elif name == "justification":
            if not tokens.string().strip():
                raise _InvalidRules
        elif name in ("match", "not_match"):
            examples[name] = tokens.literals(nested=True)
        else:
            raise _UnsupportedRules
    if decision not in _DECISIONS or not pattern or any(not item for item in pattern):
        raise _InvalidRules
    for name, commands in examples.items():
        for command in commands:
            words = command.split() if isinstance(command, str) else command
            if not words or any(not _WORD.fullmatch(word) for word in words):
                raise _UnsupportedRules
            matches = len(words) >= len(pattern) and all(
                word == part if isinstance(part, str) else word in part
                for word, part in zip(words, pattern, strict=False)
            )
            if matches != (name == "match"):
                raise _InvalidRules
    return _DECISIONS[decision], _group(pattern) if decision == "allow" else None


def _read_file(directory: int, name: str) -> tuple[Counter[str], Counter[str]]:
    fd = os.open(name, _OPEN, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_BYTES:
            raise _InvalidRules
        contents = source.read(_MAX_BYTES + 1)
    if len(contents) > _MAX_BYTES or b"\0" in contents:
        raise _InvalidRules
    tokens = _Tokens(contents.decode("utf-8"))
    decisions: Counter[str] = Counter()
    groups: Counter[str] = Counter()
    while tokens.value:
        if tokens.take() != "prefix_rule":
            raise _UnsupportedRules
        decision, group = _prefix_rule(tokens)
        if tokens.value and not tokens.new_line:
            raise _InvalidRules
        decisions[decision] += 1
        if group is not None:
            groups[group] += 1
    return decisions, groups


def _read_dir(path: Path) -> tuple[Counter[str], Counter[str], set[str]]:
    totals: Counter[str] = Counter()
    groups: Counter[str] = Counter()
    gaps: set[str] = set()
    try:
        fd = os.open(path, _OPEN | os.O_DIRECTORY)
    except FileNotFoundError:
        return totals, groups, gaps
    except OSError:
        return totals, groups, {"unreadable"}
    try:
        with os.scandir(fd) as listing:
            names = [entry.name for entry in islice(listing, _MAX_ENTRIES + 1)]
        if len(names) > _MAX_ENTRIES:
            return totals, groups, {"not-looked-at"}
        for name in names:
            if not name.endswith(".rules"):
                continue
            try:
                decisions, file_groups = _read_file(fd, name)
            except _UnsupportedRules:
                gaps.add("not-looked-at")
            except (OSError, UnicodeError, _InvalidRules):
                gaps.add("unreadable")
            else:
                totals.update(decisions)
                groups.update(file_groups)
    except OSError:
        gaps.add("unreadable")
    finally:
        os.close(fd)
    return totals, groups, gaps


def _read_rules(
    user: Path | None,
    system: Path | None,
    legacy: Path | None,
    profile: Path | None,
    projects: Sequence[Path],
) -> tuple[dict[str, object], dict[str, object]]:
    paths = [
        ("user", None, user),
        ("user", None, profile),
        ("managed", None, system),
        ("managed", None, legacy),
        *(("project", f"p{index}", path) for index, path in enumerate(projects, 1)),
    ]
    seen: set[Path] = set()
    entries: list[dict[str, object]] = []
    local_gaps: set[str] = set()
    for scope, project, config in paths:
        if config is None:
            continue
        directory = config.parent / "rules"
        if directory in seen:
            continue
        seen.add(directory)
        decisions, groups, missing = _read_dir(directory)
        local_gaps.update(missing)
        if not decisions:
            continue
        entry = {
            "scope": scope,
            **{name: decisions[name] for name in ("allow", "ask", "deny")},
            "groups": dict(groups),
            "default_mode": "not-set",
        }
        if project is not None:
            entry["project"] = project
        entries.append(entry)
    reason = "unreadable" if "unreadable" in local_gaps else "not-looked-at"
    unknown = {"value": None, "strength": "unknown", "reason": reason}
    if not entries and (not seen or local_gaps):
        return unknown, dict(unknown)
    # A clean local search can be empty even when Team Config or project layers are outside the scan.
    missing = sorted(local_gaps | {"not-looked-at"})
    inventory = {
        "value": entries,
        "strength": "exact",
        "basis": ["settings-file"],
        "coverage": "partial",
        "missing": missing,
    }
    widest = (
        compute_widest_configured(
            entries, strengths=("exact",), basis=("settings-file",), coverage="partial", missing=missing
        )
        if not entries or any(entry["allow"] for entry in entries)
        else unknown
    )
    return inventory, widest

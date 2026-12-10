"""Inventory the literal prefix rules documented by OpenAI (claims X17)."""

from __future__ import annotations

import os
import re
import stat
from collections import Counter
from collections.abc import Iterator, Sequence
from itertools import islice, product
from pathlib import Path

from vigil.readers._common import _MAX_RULE_BYTES as _MAX_BYTES
from vigil.readers._rule_stream import classify_shell_rule_stream
from vigil.readers.rules import compute_widest_configured
from vigil.record.vocab import VOCABULARIES

_MAX_ENTRIES = 128
_MAX_EXPANSIONS = 128
_MAX_DEPTH = 32
_OPEN = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_STRING_TOKENS = (
    rf"{quote}(?:\\(?:\r?\n|[^\r\n])|(?!{quote}){body})*{quote}"
    for quote, body in (('"""', r"[^\\]"), ("'''", r"[^\\]"), ('"', r"[^\\\r\n]"), ("'", r"[^\\\r\n]"))
)
_TOKEN = re.compile(r"(?P<skip>\s+|#[^\n]*)|r?(?:" + "|".join(_STRING_TOKENS) + r")|[A-Za-z_]\w*|.")
_WORD = re.compile(r"[A-Za-z0-9_./+=-]+")
_ESCAPE = re.compile(r"\\(\r?\n|[0-7]{1,3}|x[\da-fA-F]{2}|u[\da-fA-F]{4}|U[\da-fA-F]{8}|[\s\S])", re.ASCII)
_ESCAPES = dict(zip("abfnrtv\\\"'", "\a\b\f\n\r\t\v\\\"'", strict=True))
_CLOSERS = {"(": ")", "[": "]", "{": "}"}
_DECISIONS = {"allow": "allow", "prompt": "ask", "forbidden": "deny"}
_ORDER = (*VOCABULARIES["widest_configured"], "narrow", "ungrouped")


class _InvalidRules(Exception):
    """The supported literal rule syntax is malformed."""


class _UnsupportedRules(Exception):
    """The file uses syntax outside the static reader's scope."""


def _decode_string(token: str) -> str:
    raw = token.startswith("r")
    token = token[1:] if raw else token
    if len(token) < 2 or token[0] not in "\"'":
        raise _InvalidRules
    width = 3 if len(token) >= 6 and token.startswith(token[0] * 3) else 1

    def unescape(match: re.Match[str]) -> str:
        code = match[1]
        if raw:
            return code if code == token[0] else match[0]
        if code in _ESCAPES:
            return _ESCAPES[code]
        if code.endswith("\n"):
            return ""
        if code[0] in "01234567":
            point = int(code, 8)
        elif code[0] in "xuU" and len(code) > 1:
            point = int(code[1:], 16)
        else:
            raise _InvalidRules
        if (code[0] not in "uU" and point > 127) or point > 0x10FFFF or 0xD800 <= point <= 0xDFFF:
            raise _InvalidRules
        return chr(point)

    return _ESCAPE.sub(unescape, token[width:-width].replace("\r\n", "\n"))


def _statements(text: str) -> Iterator[list[str]]:
    """Split on line boundaries outside literals and balanced delimiters."""
    expected: list[str] = []
    words: list[str] = []
    for match in _TOKEN.finditer(text):
        word = match[0]
        if match.lastgroup == "skip":
            if not expected and words and "\n" in word:
                yield words
                words = []
            continue
        if word in _CLOSERS:
            if len(expected) >= _MAX_DEPTH:
                raise _InvalidRules
            expected.append(_CLOSERS[word])
        elif word in _CLOSERS.values() and (not expected or expected.pop() != word):
            raise _InvalidRules
        words.append(word)
    if expected:
        raise _InvalidRules
    if words:
        yield words


class _Tokens:
    def __init__(self, words: Sequence[str]) -> None:
        self._tokens = iter(words)
        self.value = next(self._tokens, "")

    def take(self) -> str:
        previous = self.value
        self.value = next(self._tokens, "")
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
        return _decode_string(self.take())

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

    def skip_argument(self) -> None:
        depth = 0
        while self.value and (depth or self.value not in (",", ")")):
            word = self.take()
            depth += int(word in _CLOSERS) - int(word in _CLOSERS.values())


def _group(pattern: list[str | list[str]]) -> str:
    options = [(item,) if isinstance(item, str) else item for item in pattern]
    if len(options) > 32:
        raise _UnsupportedRules
    prefixes = list(islice(product(*options), _MAX_EXPANSIONS + 1))
    if len(prefixes) > _MAX_EXPANSIONS:
        raise _UnsupportedRules
    # Preserve argv boundaries and distinguish literal punctuation from the classifier's synthetic wildcard.
    groups = (
        classify_shell_rule_stream(iter(" ".join((*(_shell_word(word) for word in prefix), "*"))))
        for prefix in prefixes
    )
    return min(groups, key=_ORDER.index)


def _shell_word(word: str) -> str:
    if word.startswith("/") and not _WORD.fullmatch(word):
        word = word.rsplit("/", 1)[-1]
    return word if _WORD.fullmatch(word) else "[literal]"


def _prefix_rule(tokens: _Tokens) -> tuple[str, str | None, bool]:
    tokens.expect("(")
    pattern: list[str | list[str]] = []
    decision = "allow"
    examples: dict[str, list[str | list[str]]] = {}
    seen: set[str] = set()
    unsupported = False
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
            unsupported = True
            tokens.skip_argument()
    if tokens.value or decision not in _DECISIONS or not pattern or any(item == [] for item in pattern):
        raise _InvalidRules
    try:
        if unsupported:
            raise _UnsupportedRules
        _check_examples(pattern, examples)
        return _DECISIONS[decision], _group(pattern) if decision == "allow" else None, False
    except _UnsupportedRules:
        return _DECISIONS[decision], "ungrouped" if decision == "allow" else None, True


def _check_examples(pattern: list[str | list[str]], examples: dict[str, list[str | list[str]]]) -> None:
    for name, commands in examples.items():
        for command in commands:
            words = command.split() if isinstance(command, str) else command
            if not words or (isinstance(command, str) and any(not _WORD.fullmatch(word) for word in words)):
                raise _UnsupportedRules
            matches = len(words) >= len(pattern) and all(
                word == part if isinstance(part, str) else word in part
                for word, part in zip(words, pattern, strict=False)
            )
            if matches != (name == "match"):
                raise _InvalidRules


def _read_file(directory: int, name: str) -> tuple[Counter[str], Counter[str], set[str]]:
    fd = os.open(name, _OPEN, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_BYTES:
            raise _InvalidRules
        contents = source.read(_MAX_BYTES + 1)
    if len(contents) > _MAX_BYTES or b"\0" in contents:
        raise _InvalidRules
    decisions: Counter[str] = Counter()
    groups: Counter[str] = Counter()
    gaps: set[str] = set()
    for words in _statements(contents.decode("utf-8")):
        if words[0] != "prefix_rule":
            gaps.add("not-looked-at")
            continue
        decision, group, unsupported = _prefix_rule(_Tokens(words[1:]))
        if unsupported:
            gaps.add("not-looked-at")
        decisions[decision] += 1
        if group is not None:
            groups[group] += 1
    return decisions, groups, gaps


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
                decisions, file_groups, missing = _read_file(fd, name)
            except (OSError, UnicodeError, _InvalidRules):
                gaps.add("unreadable")
            else:
                totals.update(decisions)
                groups.update(file_groups)
                gaps.update(missing)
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
    projects: Sequence[tuple[Path, str]],
    project_gaps: set[str],
) -> tuple[dict[str, object], dict[str, object]]:
    paths = [
        ("user", None, user),
        ("user", None, profile),
        ("managed", None, system),
        ("managed", None, legacy),
        *(("project", label, path) for path, label in projects),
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
    gaps = local_gaps | project_gaps
    reason = "unreadable" if "unreadable" in gaps else "not-looked-at"
    unknown = {"value": None, "strength": "unknown", "reason": reason}
    if not entries and (not seen or local_gaps):
        return unknown, dict(unknown)
    # A clean local search can be empty even when Team Config or project layers are outside the scan.
    missing = sorted(gaps | {"not-looked-at"})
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

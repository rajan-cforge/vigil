"""Reduce attributed Codex rollout rows to activity totals and credential-use hints."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from io import BytesIO

from vigil.readers._json_stream import BadJson, JsonStream
from vigil.readers.claude_code_transcripts import _PATH_CRED_KINDS, _SHELL_CRED_KINDS, WINDOW_DAYS

_MAX_ARGUMENTS = 64 * 1024
_MAX_CALLS = 20_000
_TOOL_NAMES = {
    "exec_command": "shell",
    "shell": "shell",
    "shell_command": "shell",
    "write_stdin": "shell",
    "apply_patch": "file-edit",
    "read_file": "file-read",
    "list_dir": "file-read",
    "grep_files": "file-read",
    "spawn_agent": "subagent",
    "mcp__": "tool-server-call",
}
_SPECIAL_CALLS = {"web_search_call": "web-search", "local_shell_call": "shell"}
_CALLS = ("function_call", "custom_tool_call")
_PAYLOAD_TYPES = ("message", "user_message", "agent_message", *_CALLS, *_SPECIAL_CALLS)
_MESSAGE_ROLES = ("user", "assistant", "developer", "system")
_CREDENTIAL_PATH_TOOLS = {"read_file", "list_dir", "grep_files"}
_SHELL_ARGUMENT_TOOLS = {"exec_command", "shell", "shell_command"}
_EXEC_CALL = ["tools", ".", "exec_command", "(", "{"]
# Code Mode exec takes raw JavaScript. Consume comments, literals and possible regexes as single tokens.
_JS_TOKEN = re.compile(
    r"""(?P<skip>\s+|//[^\n]*|/\*[\s\S]*?\*/)|"(?:[^"\\]|\\[\s\S])*"|'
        (?:[^'\\]|\\[\s\S])*'|`(?:[^`\\]|\\[\s\S])*`|/(?:[^/\\\r\n]|\\[^\r\n])+/[a-z]*|
        [A-Za-z_$][\w$]*|[0-9]+|.""",
    re.VERBOSE,
)
_PROPERTY = re.compile(r"[A-Za-z_$][\w$]*")
_Hint = tuple[str, str, str]


def _window(observed_at: datetime | None) -> tuple[str, str] | None:
    if observed_at is None or observed_at.tzinfo is None:
        return None
    end = observed_at.astimezone(UTC)
    first_day = date.fromordinal(max(1, end.date().toordinal() - WINDOW_DAYS + 1))
    return first_day.isoformat(), end.isoformat(timespec="seconds").replace("+00:00", "Z")


def _credential_hints(name: str, arguments: str | None) -> tuple[_Hint, ...]:
    if arguments is None:
        raise BadJson
    nested = JsonStream(BytesIO(arguments.encode("utf-8")), max_bytes=4 * _MAX_ARGUMENTS)
    hints: tuple[_Hint, ...] | None = None
    shell = name in _SHELL_ARGUMENT_TOOLS
    keys = ("cmd", "command") if shell else ("path", "file_path")

    def entry(key: str | object, _line: int) -> None:
        nonlocal hints
        nested.ws()
        if not isinstance(key, str):
            nested.skip_value(0)
        elif hints is not None:
            raise BadJson
        elif shell:
            hints = tuple(
                (_SHELL_CRED_KINDS[p], "default-use", "likely")
                for p in nested.match_command_programs(_SHELL_CRED_KINDS)
            )
        else:
            hit = nested.match_path_markers(_PATH_CRED_KINDS)
            hints = ((_PATH_CRED_KINDS[hit], "named-in-command", "exact"),) if hit else ()

    nested.scan_object(keys, entry)
    if nested.ws() != -1 or hints is None:
        raise BadJson
    return hints


def _exec_literal(tokens: list[str], index: int) -> str | None:
    """Find one literal cmd in a flat object; dynamic JavaScript is outside this reader."""
    command = None
    while index + 3 < len(tokens):
        key, colon, value, separator = tokens[index : index + 4]
        if colon != ":" or separator not in (",", "}"):
            return None
        if key in ("cmd", '"cmd"', "'cmd'"):
            if command is not None or len(value) < 2:
                return None
            command = value
        elif not _PROPERTY.fullmatch(key):
            return None
        if separator == "}" or tokens[index + 4 : index + 5] == ["}"]:
            return command
        index += 4
    return None


def _custom_exec_hints(source: str | None) -> tuple[_Hint, ...]:
    """Reduce literal Code Mode shell dispatches without executing JavaScript."""
    if source is None:
        raise BadJson
    tokens = [match[0] for match in _JS_TOKEN.finditer(source) if match.lastgroup != "skip"]
    hints: list[_Hint] = []
    for index, word in enumerate(tokens):
        if word != "tools" or tokens[index : index + len(_EXEC_CALL)] != _EXEC_CALL:
            continue
        literal = _exec_literal(tokens, index + len(_EXEC_CALL))
        if literal is None:
            continue
        if literal.startswith('"') and literal.endswith('"'):
            try:
                command = json.loads(literal)
            except ValueError:
                continue
        elif literal[0] in "'`" and literal[-1] == literal[0] and "\\" not in literal and "${" not in literal:
            command = literal[1:-1]
        else:
            continue
        hints.extend(_credential_hints("exec_command", json.dumps({"cmd": command})))
    return tuple(hints)


@dataclass
class _Row:
    """Only a row's safe facts; nested argument text is reduced within the parser."""

    timestamp: str | None = None
    subtype: str | None = None
    role: str | None = None
    name: str | None = None
    call_id: bytes | None = None
    item_id: bytes | None = None
    hints: tuple[_Hint, ...] = ()
    credential_gap: str | None = None

    def fields(self, stream: JsonStream) -> dict:
        def choose(options: tuple[str, ...], *, prefixes: tuple[str, ...] = ()) -> str | None:
            stream.ws()
            value = stream.match_string(options, prefixes=prefixes)
            return value if isinstance(value, str) else None

        def digest(key: str) -> None:
            stream.ws()
            setattr(self, key, stream.hash_string())

        return {
            "type": lambda: setattr(self, "subtype", choose(_PAYLOAD_TYPES)),
            "role": lambda: setattr(self, "role", choose(_MESSAGE_ROLES)),
            "name": lambda: setattr(self, "name", choose((*_TOOL_NAMES, "exec"), prefixes=("mcp__",))),
            "call_id": lambda: digest("call_id"),
            "id": lambda: digest("item_id"),
        }

    def tool(self) -> str | None:
        if self.subtype == "custom_tool_call" and self.name == "exec":
            return "shell"
        if self.subtype in _CALLS:
            return _TOOL_NAMES.get(self.name, "other")
        return _SPECIAL_CALLS.get(self.subtype)


@dataclass(frozen=True)
class _Call:
    timestamp: str
    kind: str
    hints: tuple[_Hint, ...]
    credential_gap: str | None


@dataclass
class _Activity:
    dates: set[str] = field(default_factory=set)
    latest: str = ""
    calls: dict[bytes, _Call] = field(default_factory=dict)
    anonymous: Counter[str] = field(default_factory=Counter)
    gaps: set[str] = field(default_factory=set)

    def add(self, call_id: bytes, call: _Call) -> None:
        previous = self.calls.get(call_id)
        if previous is not None:
            if previous != call:
                self.gaps.add("unreadable")
        elif len(self.calls) >= _MAX_CALLS:
            self.gaps.add("not-looked-at")
        else:
            self.calls[call_id] = call

    def observe(self, record_type: str | None, row: _Row, window: tuple[str, str]) -> None:
        tool = row.tool() if record_type == "response_item" else None
        message = (
            record_type == "response_item" and row.subtype == "message" and row.role in ("user", "assistant")
        ) or (record_type == "event_msg" and row.subtype in ("user_message", "agent_message"))
        if not (message or tool or record_type == "turn_context"):
            return
        first, end = window
        timestamp = row.timestamp
        if timestamp is None or timestamp > end:
            self.gaps.add("unreadable")
            return
        self.latest = max(self.latest, timestamp)
        if timestamp[:10] < first:
            return
        self.dates.add(timestamp[:10])
        if tool is None:
            return
        call_id = row.call_id or row.item_id
        if call_id is None:
            if row.subtype in _CALLS:
                self.gaps.add("unreadable")
            else:
                self.anonymous[tool] += 1
            return
        self.add(call_id, _Call(timestamp, tool, row.hints, row.credential_gap))

    def merge(self, other: _Activity) -> None:
        self.dates.update(other.dates)
        self.latest = max(self.latest, other.latest)
        self.anonymous.update(other.anonymous)
        self.gaps.update(other.gaps)
        for call_id, call in other.calls.items():
            self.add(call_id, call)

    def counts(self, strength: str) -> tuple[Counter[str], Counter[_Hint], dict[_Hint, tuple[str, str]], set[str]]:
        tools = self.anonymous.copy()
        counts: Counter[_Hint] = Counter()
        bounds: dict[_Hint, tuple[str, str]] = {}
        gaps = {"not-looked-at"} if self.anonymous else set()
        for call in self.calls.values():
            tools[call.kind] += 1
            if call.credential_gap:
                gaps.add(call.credential_gap)
            for kind, how, confidence in call.hints:
                hint = (kind, how, "likely" if strength == "likely" else confidence)
                counts[hint] += 1
                first, last = bounds.get(hint, (call.timestamp, call.timestamp))
                bounds[hint] = (min(first, call.timestamp), max(last, call.timestamp))
        return tools, counts, bounds, gaps

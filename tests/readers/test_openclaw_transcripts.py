"""OpenClaw session transcripts through the shared transcript core (PLAN item 3; OBS-D19, OBS-D22; the session format
in OpenClaw 2026.4.1's installed docs, reference/session-management-compaction.md: a `session` header line, then
`message` entries whose message.role is user, assistant or toolResult). Fixtures are invented; command text is reduced
to program names and never kept."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vigil.readers.openclaw_transcripts import default_openclaw_agents_dir, read_openclaw_transcripts
from vigil.record import validate_line

NOW = datetime(2026, 12, 10, 19, 0, 0, tzinfo=UTC)
MARKER = "INVENTED_COMMAND_TEXT_7"


def _call(call_id: str, name: str, arguments: dict) -> dict:
    return {"type": "toolCall", "id": call_id, "name": name, "arguments": arguments}


def _message(when: str, role: str, content: list | None = None) -> dict:
    message = {"role": role, "content": content or []}
    return {"type": "message", "id": f"m-{when}", "timestamp": when, "message": message}


def _write(path: Path, records: list[object]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(r if isinstance(r, str) else json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return path


def _home(tmp_path: Path) -> Path:
    agents = tmp_path / ".openclaw" / "agents"
    header = {"type": "session", "id": "s", "timestamp": "2026-12-09T08:00:00.000Z", "cwd": f"/{MARKER}"}
    _write(
        agents / "main" / "sessions" / "s1.jsonl",
        [
            header,
            _message("2026-12-09T08:00:01.000Z", "user", [{"type": "text", "text": MARKER}]),
            _message(
                "2026-12-09T08:00:02.000Z",
                "assistant",
                [
                    {"type": "text", "text": MARKER},
                    _call("call-1", "exec", {"command": f"gh auth status && echo {MARKER}"}),
                    _call("call-2", "read", {"path": "~/.ssh/id_example"}),
                    _call("call-3", "web_fetch", {"url": f"https://{MARKER}.example"}),
                ],
            ),
            {
                "type": "message",
                "timestamp": "2026-12-09T08:00:03.000Z",
                "message": {"role": "toolResult", "toolName": "exec", "content": [], "details": {"tool": "exec"}},
            },
        ],
    )
    _write(
        agents / "helper" / "sessions" / "s2-topic-9.jsonl",
        [_message("2026-11-20T10:00:00Z", "assistant", [_call("call-4", "write", {"path": "notes/x.md"})])],
    )
    # A reset archive is superseded (OBS-D19): never read.
    _write(
        agents / "main" / "sessions" / "s0.jsonl.reset.2026-12-01T00-00-00",
        [_message("2026-12-08T00:00:00Z", "assistant", [_call("call-9", "exec", {"command": "aws s3 ls"})])],
    )
    return tmp_path


@pytest.mark.happy
def test_default_openclaw_agents_dir_is_the_documented_folder(tmp_path: Path) -> None:
    assert default_openclaw_agents_dir(tmp_path) == tmp_path / ".openclaw" / "agents"


@pytest.mark.unhappy
def test_default_openclaw_agents_dir_refuses_a_home_that_is_not_a_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_openclaw_agents_dir("home")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_openclaw_transcripts_counts_every_agents_sessions_and_reduces_command_text(tmp_path: Path) -> None:
    answers = read_openclaw_transcripts(agents_dir=default_openclaw_agents_dir(_home(tmp_path)), observed_at=NOW)
    assert answers["activity.active_days"] == {"value": 1, "strength": "exact", "basis": ["transcript"]}
    assert answers["activity.tool_uses"]["value"] == {"file-read": 1, "shell": 1, "web-fetch": 1}
    assert answers["run.last_active_at"]["value"] == "2026-12-09T08:00:02Z"
    assert answers["run.ever_used"]["value"] == "yes"
    used = {(entry["kind"], entry["how"]) for entry in answers["credentials.used"]["value"]}
    assert used == {("github-cli-login", "default-use"), ("ssh-private-key", "named-in-command")}
    assert MARKER not in json.dumps(answers) and "aws" not in json.dumps(answers)


@pytest.mark.happy
@pytest.mark.parametrize(
    ("tool", "kind"),
    [
        ("exec", "shell"),
        ("bash", "shell"),
        ("process", "shell"),
        ("read", "file-read"),
        ("write", "file-write"),
        ("edit", "file-edit"),
        ("apply_patch", "file-edit"),
        ("web_search", "web-search"),
        ("web_fetch", "web-fetch"),
        ("sessions_spawn", "subagent"),
        ("browser", "other"),
    ],
)
def test_read_openclaw_transcripts_maps_the_documented_tool_names(tmp_path: Path, tool: str, kind: str) -> None:
    """The tool names of OpenClaw's tool groups (docs/tools/index.md); any other name is other."""
    _write(
        tmp_path / "agents" / "main" / "sessions" / "s.jsonl",
        [_message("2026-12-10T00:00:00Z", "assistant", [_call("c", tool, {})])],
    )
    answers = read_openclaw_transcripts(agents_dir=tmp_path / "agents", observed_at=NOW)
    assert answers["activity.tool_uses"]["value"] == {kind: 1}


@pytest.mark.unhappy
def test_read_openclaw_transcripts_counts_no_header_result_or_custom_entry_as_activity(tmp_path: Path) -> None:
    """Only user and assistant messages are activity; a tool's result is not a second use."""
    _write(
        tmp_path / "agents" / "main" / "sessions" / "s.jsonl",
        [
            {"type": "session", "timestamp": "2026-12-10T00:00:00Z"},
            {"type": "custom_message", "timestamp": "2026-12-10T00:00:00Z", "message": {"role": "user"}},
            {"timestamp": "2026-12-10T00:00:00Z", "message": {"role": "toolResult", "toolName": "exec"}},
            {"type": "message", "timestamp": "2026-12-10T00:00:00Z", "message": {"role": "toolResult"}},
            {"type": "message", "timestamp": "2026-12-10T00:00:00Z", "message": {"role": "toolResult", "content": 7}},
        ],
    )
    answers = read_openclaw_transcripts(agents_dir=tmp_path / "agents", observed_at=NOW)
    assert answers["run.ever_used"] == {"value": "no", "strength": "likely", "basis": ["transcript"]}
    assert answers["activity.active_days"]["value"] == 0


@pytest.mark.unhappy
def test_read_openclaw_transcripts_counts_a_repeated_tool_call_once(tmp_path: Path) -> None:
    call = _call("same-id", "exec", {"command": "ls"})
    _write(
        tmp_path / "agents" / "main" / "sessions" / "s.jsonl",
        [_message("2026-12-10T00:00:00Z", "assistant", [call]), _message("2026-12-10T00:00:01Z", "assistant", [call])],
    )
    answers = read_openclaw_transcripts(agents_dir=tmp_path / "agents", observed_at=NOW)
    assert answers["activity.tool_uses"]["value"] == {"shell": 1}


@pytest.mark.unhappy
def test_read_openclaw_transcripts_with_no_agents_folder_says_no_with_likely(tmp_path: Path) -> None:
    answers = read_openclaw_transcripts(agents_dir=tmp_path / "absent", observed_at=NOW)
    assert answers["run.ever_used"] == {"value": "no", "strength": "likely", "basis": ["transcript"]}
    assert "run.last_active_at" not in answers


@pytest.mark.unhappy
def test_read_openclaw_transcripts_follows_no_link_and_records_the_gap(tmp_path: Path) -> None:
    """A linked agent folder, sessions folder or session file is not followed: not looked at, never none."""
    elsewhere = _write(tmp_path / "elsewhere" / "s.jsonl", [_message("2026-12-10T00:00:00Z", "user")])
    agents = tmp_path / "agents"
    _write(agents / "main" / "sessions" / "s.jsonl", [_message("2026-12-10T00:00:00Z", "user")])
    os.symlink(elsewhere.parent, agents / "linked")
    (agents / "other").mkdir()
    os.symlink(elsewhere.parent, agents / "other" / "sessions")
    os.symlink(elsewhere, agents / "main" / "sessions" / "linked.jsonl")
    (agents / "notes.txt").write_text("x", encoding="utf-8")
    answers = read_openclaw_transcripts(agents_dir=agents, observed_at=NOW)
    assert answers["activity.active_days"]["value"] == 1
    assert answers["activity.active_days"]["missing"] == ["not-looked-at"]
    linked = read_openclaw_transcripts(agents_dir=agents / "linked", observed_at=NOW)
    assert linked["activity.active_days"] == {"value": None, "strength": "unknown", "reason": "not-looked-at"}


@pytest.mark.unhappy
def test_read_openclaw_transcripts_keeps_an_agent_without_sessions_out_of_the_gaps(tmp_path: Path) -> None:
    """An agent folder with no sessions folder yet is nothing to read, not a gap."""
    agents = tmp_path / "agents"
    (agents / "main").mkdir(parents=True)
    answers = read_openclaw_transcripts(agents_dir=agents, observed_at=NOW)
    assert answers["run.ever_used"]["value"] == "no" and "missing" not in answers["activity.active_days"]


@pytest.mark.happy
def test_read_openclaw_transcripts_answers_pass_the_record_validator(tmp_path: Path) -> None:
    from tests.record import spec

    answers = read_openclaw_transcripts(agents_dir=default_openclaw_agents_dir(_home(tmp_path)), observed_at=NOW)
    line = spec.example(1)
    del line["run"]["instances"]
    line["run"].pop("last_active_on", None)
    for path, answer in answers.items():
        node = line
        *parents, last = path.split(".")
        for key in parents:
            node = node.setdefault(key, {})
        node[last] = answer
    assert validate_line(json.dumps(line)) == []


@pytest.mark.unhappy
def test_read_openclaw_transcripts_skips_a_content_item_that_is_not_an_object(tmp_path: Path) -> None:
    _write(
        tmp_path / "agents" / "main" / "sessions" / "s.jsonl",
        [_message("2026-12-10T00:00:00Z", "assistant", [MARKER, 7, _call("c", "read", {"path": "notes.md"})])],
    )
    answers = read_openclaw_transcripts(agents_dir=tmp_path / "agents", observed_at=NOW)
    assert answers["activity.tool_uses"] == {
        "value": {"file-read": 1},
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "complete",
    }
    assert MARKER not in json.dumps(answers)


_UNREADABLE = {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "message",
    [
        "text",
        None,
        {"role": {"name": "user"}, "content": []},
        {"role": 7, "content": []},
        {"content": []},
        {"role": "assistant", "content": True},
        {"role": "user", "content": 7},
        {"role": "assistant", "content": {"type": "text"}},
    ],
)
def test_read_openclaw_transcripts_records_a_malformed_message_as_unreadable(tmp_path: Path, message: object) -> None:
    """A message entry whose message, role or content has the wrong shape is unreadable, never proof of no use."""
    record = {"type": "message", "timestamp": "2026-12-10T00:00:00Z", "message": message}
    if message is None:
        del record["message"]
    _write(tmp_path / "agents" / "main" / "sessions" / "s.jsonl", [record])
    answers = read_openclaw_transcripts(agents_dir=tmp_path / "agents", observed_at=NOW)
    assert answers["run.ever_used"] == _UNREADABLE
    assert answers["activity.tool_uses"]["missing"] == ["unreadable"]


@pytest.mark.unhappy
def test_read_openclaw_transcripts_keeps_valid_messages_beside_a_malformed_one(tmp_path: Path) -> None:
    """A user message's content may be a string; the valid messages still count and the bad one is a gap."""
    bad = {"type": "message", "timestamp": "2026-12-09T00:00:00Z", "message": {"role": "assistant", "content": 1}}
    good = {"type": "message", "timestamp": "2026-12-10T00:00:00Z", "message": {"role": "user", "content": MARKER}}
    _write(tmp_path / "agents" / "main" / "sessions" / "s.jsonl", [good, bad])
    answers = read_openclaw_transcripts(agents_dir=tmp_path / "agents", observed_at=NOW)
    assert answers["activity.active_days"]["value"] == 1
    assert answers["activity.active_days"]["missing"] == ["unreadable"]
    assert answers["run.ever_used"]["value"] == "yes"
    assert MARKER not in json.dumps(answers)


@pytest.mark.unhappy
def test_read_openclaw_transcripts_records_an_entry_whose_type_is_not_text(tmp_path: Path) -> None:
    """Found by the bad-input harness (check 2): an entry whose type was not text was passed over as no message,
    with nothing missing. It is an unreadable line now."""
    good = _message("2026-12-09T08:00:01.000Z", "assistant", [_call("c1", "exec", {"command": "ls"})])
    bad = _message("2026-12-09T08:00:02.000Z", "assistant", [_call("c2", "exec", {"command": "ls"})])
    bad["type"] = 7
    _write(tmp_path / "agents" / "main" / "sessions" / "s1.jsonl", [good, bad])
    answers = read_openclaw_transcripts(agents_dir=tmp_path / "agents", observed_at=NOW)
    assert answers["activity.tool_uses"]["value"] == {"shell": 1}
    assert answers["activity.tool_uses"]["missing"] == ["unreadable"]


@pytest.mark.unhappy
@pytest.mark.parametrize("arguments", [7, {"command": 7}])
def test_read_openclaw_transcripts_records_shell_arguments_of_the_wrong_type(tmp_path: Path, arguments: object) -> None:
    """Found by the bad-input harness (check 2): a shell call whose arguments were not a map, or whose command was
    not text, was counted with no credential read from it and nothing missing. It is still counted; what it used is
    an unreadable gap."""
    good = _message("2026-12-09T08:00:01.000Z", "assistant", [_call("c1", "exec", {"command": "ls"})])
    bad = _message("2026-12-09T08:00:02.000Z", "assistant", [_call("c2", "exec", {"command": "ls"})])
    bad["message"]["content"][0]["arguments"] = arguments
    _write(tmp_path / "agents" / "main" / "sessions" / "s1.jsonl", [good, bad])
    answers = read_openclaw_transcripts(agents_dir=tmp_path / "agents", observed_at=NOW)
    assert answers["activity.tool_uses"]["value"] == {"shell": 2}
    assert answers["credentials.used"]["missing"] == ["unreadable"]

"""Tests for vigil.readers.claude_code_transcripts (zero-buffer activity & usage reader)."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.record import checks
from tests.record.spec import example
from vigil.readers.claude_code_transcripts import (
    TRANSCRIPTS_DIR_RELPATH,
    WINDOW_DAYS,
    default_claude_code_transcripts_dir,
    read_claude_code_transcripts,
)
from vigil.record import validate_line

NOW = datetime(2026, 12, 3, 19, 0, 0, tzinfo=UTC)


def _write_jsonl(path: Path, lines: list[object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = "\n".join(ln if isinstance(ln, str) else json.dumps(ln) for ln in lines) + "\n"
    path.write_text(raw, encoding="utf-8")


@pytest.mark.happy
def test_default_claude_code_transcripts_dir_returns_documented_path(tmp_path: Path) -> None:
    assert WINDOW_DAYS == 7
    assert TRANSCRIPTS_DIR_RELPATH == Path(".claude/projects")
    assert default_claude_code_transcripts_dir(tmp_path) == tmp_path / ".claude" / "projects"


@pytest.mark.unhappy
def test_default_claude_code_transcripts_dir_rejects_non_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_claude_code_transcripts_dir("home")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_claude_code_transcripts_absent_dir_gives_honest_absence(tmp_path: Path) -> None:
    result = read_claude_code_transcripts(transcripts_dir=tmp_path / "absent", observed_at=NOW)
    assert result == {
        "activity.window_days": 7,
        "activity.active_days": {"value": 0, "strength": "exact", "basis": ["transcript"]},
        "activity.tool_uses": {"value": {}, "strength": "exact", "basis": ["transcript"], "coverage": "complete"},
        "run.ever_used": {"value": "no", "strength": "likely", "basis": ["transcript", "vendor-documentation"]},
        "credentials.used": {
            "value": [],
            "strength": "exact",
            "basis": ["transcript"],
            "coverage": "complete",
            "window_days": 7,
        },
    }
    assert "run.last_active_at" not in result

    # Existing empty projects directory with zero transcripts also yields likely (K25 30-day retention), never exact.
    empty_dir = tmp_path / "empty-projects"
    (empty_dir / "p1").mkdir(parents=True)
    (empty_dir / "p1" / "empty.jsonl").write_text("", encoding="utf-8")
    empty_res = read_claude_code_transcripts(transcripts_dir=empty_dir, observed_at=NOW)
    assert empty_res["run.ever_used"] == {
        "value": "no",
        "strength": "likely",
        "basis": ["transcript", "vendor-documentation"],
    }
    assert "run.last_active_at" not in empty_res

    record = example(4)
    record["activity"]["window_days"] = result["activity.window_days"]
    record["activity"]["active_days"] = result["activity.active_days"]
    record["activity"]["tool_uses"] = result["activity.tool_uses"]
    record["run"]["ever_used"] = result["run.ever_used"]
    record["run"].pop("last_active_at", None)
    record["run"].pop("last_active_on", None)
    record["credentials"]["used"] = result["credentials.used"]
    assert validate_line(json.dumps(record)) == []


@pytest.mark.happy
def test_read_claude_code_transcripts_live_session_unfinished_last_line_stays_complete(tmp_path: Path) -> None:
    proj = tmp_path / "projects" / "open-session"
    proj.mkdir(parents=True)
    # Valid record followed by unfinished final line with NO trailing newline (open live session).
    (proj / "live.jsonl").write_bytes(
        b'{"type": "assistant", "timestamp": "2026-12-03T10:00:00Z", "message": {"content": '
        b'[{"type": "tool_use", "id": "live-1", "name": "Bash", "input": {"command": "gh pr view"}}]}}\n'
        b'{"type": "assistant", "timestamp": "2026-12-03T10:01'
    )
    res = read_claude_code_transcripts(transcripts_dir=tmp_path / "projects", observed_at=NOW)
    assert res["activity.active_days"] == {"value": 1, "strength": "exact", "basis": ["transcript"]}
    assert res["activity.tool_uses"] == {
        "value": {"shell": 1},
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "complete",
    }
    assert res["run.last_active_at"] == {"value": "2026-12-03T10:00:00Z", "strength": "exact", "basis": ["transcript"]}
    assert res["credentials.used"] == {
        "value": [
            {
                "kind": "github-cli-login",
                "count": 1,
                "how": "default-use",
                "first_used_at": "2026-12-03T10:00:00Z",
                "last_used_at": "2026-12-03T10:00:00Z",
            }
        ],
        "strength": "likely",
        "basis": ["transcript"],
        "coverage": "complete",
        "window_days": 7,
    }


@pytest.mark.happy
def test_read_claude_code_transcripts_counts_window_dedups_ids_and_validates(tmp_path: Path) -> None:
    proj = tmp_path / "projects" / "-synthetic-dev-secret-repo"
    # Window for 2026-12-03 is 2026-11-27 .. 2026-12-03 (inclusive, 7 UTC dates).
    _write_jsonl(
        proj / "sess-1.jsonl",
        [
            # Outside 7-day window (Nov 26) -> counts for ever_used/last_active_on, NOT active_days/tool_uses/used.
            {
                "type": "assistant",
                "timestamp": "2026-11-26T23:59:59Z",
                "message": {
                    "content": [{"type": "tool_use", "id": "old-1", "name": "Bash", "input": {"command": "aws s3 ls"}}]
                },
            },
            # Boundary inside window (Nov 27) via timezone offset: 2026-11-26T23:30:00-02:00 == 2026-11-27T01:30:00Z!
            {
                "type": "user",
                "timestamp": "2026-11-26T23:30:00-02:00",
                "message": {"content": "user prompt text"},
            },
            # Assistant message with multiple tools + duplicate tool_use id on next line + no-id block + text block.
            {
                "type": "assistant",
                "timestamp": "2026-12-02T10:00:00.123Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        {"type": "text", "text": "ignored text"},
                        {"type": "tool_use", "id": "t-bash", "name": "Bash", "input": {"command": "gh pr list"}},
                        {
                            "type": "tool_use",
                            "id": "t-read",
                            "name": "Read",
                            "input": {"file_path": "/a/.aws/credentials"},
                        },
                        {"type": "tool_use", "id": "t-write", "name": "Write", "input": {"file_path": "/b/out.txt"}},
                        {"type": "tool_use", "id": "t-edit", "name": "MultiEdit", "input": {}},
                        {"type": "tool_use", "id": "t-fetch", "name": "WebFetch", "input": {"url": "https://x"}},
                        {"type": "tool_use", "id": "t-search", "name": "WebSearch", "input": {"query": "q"}},
                        {"type": "tool_use", "id": "t-mcp", "name": "mcp__my_srv__secret_tool", "input": {}},
                        {"type": "tool_use", "id": "t-sub", "name": "Agent", "input": {}},
                        {"type": "tool_use", "id": "t-other", "name": "CustomTool", "input": {}},
                        {"type": "tool_use", "name": "mc"},  # partial prefix -> other, no id -> still counted
                    ],
                },
            },
            # Repeated streaming line with duplicate t-bash id -> must NOT double-count tool_uses or credentials.used!
            {
                "type": "assistant",
                "timestamp": "2026-12-02T10:00:05Z",
                "message": {
                    "content": [
                        {"type": "tool_use", "id": "t-bash", "name": "Bash", "input": {"command": "gh pr list"}},
                        "plain-item-in-content-array",
                    ]
                },
            },
            # Non-activity bookkeeping record -> ignored for counts
            {"type": "file-history-snapshot", "timestamp": "2026-12-03T12:00:00Z", "snapshot": {}},
            # Future record after observed_at UTC date -> not in window
            {"type": "user", "timestamp": "2026-12-04T00:00:01Z", "message": {"content": "future"}},
        ],
    )
    # Subagent transcript under <session>/subagents/*.jsonl + ignored non-jsonl file
    _write_jsonl(
        proj / "sess-1" / "subagents" / "agent-1.jsonl",
        [
            {
                "timestamp": "2026-12-03T08:00:00Z",
                "type": "assistant",
                "message": {"content": [{"type": "tool_use", "id": "sub-grep", "name": "Grep", "input": {}}]},
            }
        ],
    )
    (proj / "notes.txt").write_text("ignored", encoding="utf-8")
    (proj / "sess-1" / "other-subdir").mkdir(parents=True)
    (proj / "sess-1" / "other-subdir" / "ignored.jsonl").write_text("{broken", encoding="utf-8")
    (proj / "sess-1" / "subagents" / "notes.txt").write_text("ignored", encoding="utf-8")

    # Pass non-UTC aware observed_at representing same UTC date (2026-12-03)
    observed_local = datetime(2026, 12, 3, 11, 0, 0, tzinfo=timezone(timedelta(hours=-8)))
    result = read_claude_code_transcripts(transcripts_dir=tmp_path / "projects", observed_at=observed_local)

    assert result == {
        "activity.window_days": 7,
        "activity.active_days": {"value": 3, "strength": "exact", "basis": ["transcript"]},
        "activity.tool_uses": {
            "value": {
                "file-edit": 1,
                "file-read": 2,
                "file-write": 1,
                "other": 2,
                "shell": 1,
                "subagent": 1,
                "tool-server-call": 1,
                "web-fetch": 1,
                "web-search": 1,
            },
            "strength": "exact",
            "basis": ["transcript"],
            "coverage": "complete",
        },
        "run.ever_used": {"value": "yes", "strength": "exact", "basis": ["transcript"]},
        "run.last_active_at": {"value": "2026-12-04T00:00:01Z", "strength": "exact", "basis": ["transcript"]},
        "credentials.used": {
            "value": [
                {
                    "kind": "aws-long-lived-key",
                    "count": 1,
                    "how": "named-in-command",
                    "first_used_at": "2026-12-02T10:00:00Z",
                    "last_used_at": "2026-12-02T10:00:00Z",
                    "strength": "exact",
                    "basis": ["transcript"],
                },
                {
                    "kind": "github-cli-login",
                    "count": 1,
                    "how": "default-use",
                    "first_used_at": "2026-12-02T10:00:00Z",
                    "last_used_at": "2026-12-02T10:00:00Z",
                    "strength": "likely",
                    "basis": ["transcript"],
                },
            ],
            "strength": "likely",
            "basis": ["transcript"],
            "coverage": "complete",
            "window_days": 7,
        },
    }
    for key, val in result.items():
        if isinstance(val, dict):
            assert "evidence" not in val, f"{key} must not carry evidence"

    record = example(1)
    record["activity"]["window_days"] = result["activity.window_days"]
    record["activity"]["active_days"] = result["activity.active_days"]
    record["activity"]["tool_uses"] = result["activity.tool_uses"]
    record["run"]["ever_used"] = result["run.ever_used"]
    record["run"]["last_active_at"] = result["run.last_active_at"]
    record["run"].pop("last_active_on", None)
    record["credentials"]["used"] = result["credentials.used"]
    assert validate_line(json.dumps(record), known_server_names={"browser-driver"}) == []
    assert checks.schema_problems(record) == []


@pytest.mark.happy
def test_read_claude_code_transcripts_counts_all_shell_programs_and_file_credential_paths(tmp_path: Path) -> None:
    proj = tmp_path / "projects" / "creds"
    _write_jsonl(
        proj / "shell-only.jsonl",
        [
            {
                "type": "assistant",
                "timestamp": "2026-12-03T10:00:00Z",
                "message": {
                    "content": [
                        {"type": "tool_use", "id": "s1", "name": "Bash", "input": {"command": "aws s3 ls"}},
                        {
                            "type": "tool_use",
                            "id": "s2",
                            "name": "Bash",
                            "input": {"command": "/usr/bin/gh auth status"},
                        },
                        {"type": "tool_use", "id": "s3", "name": "Bash", "input": {"command": "ssh host"}},
                        {
                            "type": "tool_use",
                            "id": "s4",
                            "name": "Bash",
                            "input": {"command": "security find-generic-password"},
                        },
                        {"type": "tool_use", "id": "s5", "name": "Bash", "input": {"command": "gcloud auth list"}},
                        {"type": "tool_use", "id": "s6", "name": "Bash", "input": {"command": "az account show"}},
                        {"type": "tool_use", "id": "s7", "name": "Bash", "input": {"command": "op whoami"}},
                        {"type": "tool_use", "id": "s8", "name": "Bash", "input": {"command": "kubectl get pods"}},
                        {
                            "type": "tool_use",
                            "id": "s8b",
                            "name": "Bash",
                            "input": {"command": "cd /synthetic/repo && FOO=1 sudo -u root aws s3 ls | gh pr list"},
                        },
                        {"type": "tool_use", "id": "s9", "name": "Bash", "input": {"command": "echo aws"}},
                        {"type": "tool_use", "id": "s10", "name": "Bash", "input": {"command": 123}},
                        {"type": "tool_use", "id": "s11", "name": "Bash", "input": "not-an-object"},
                    ]
                },
            }
        ],
    )
    shell_res = read_claude_code_transcripts(transcripts_dir=tmp_path / "projects", observed_at=NOW)
    t10 = "2026-12-03T10:00:00Z"
    assert shell_res["credentials.used"] == {
        "value": [
            {"kind": "aws-long-lived-key", "count": 2, "how": "default-use", "first_used_at": t10, "last_used_at": t10},
            {"kind": "gcloud-config", "count": 1, "how": "default-use", "first_used_at": t10, "last_used_at": t10},
            {"kind": "github-cli-login", "count": 2, "how": "default-use", "first_used_at": t10, "last_used_at": t10},
            {"kind": "kube-context", "count": 1, "how": "default-use", "first_used_at": t10, "last_used_at": t10},
            {"kind": "other", "count": 3, "how": "default-use", "first_used_at": t10, "last_used_at": t10},
            {"kind": "ssh-private-key", "count": 1, "how": "default-use", "first_used_at": t10, "last_used_at": t10},
        ],
        "strength": "likely",
        "basis": ["transcript"],
        # Changed 2026-12-15 (check 2): the Bash use s11 has an input that is not a map, so what it used is not
        # known. It is counted as before; the answer is partial with an unreadable gap, no longer complete.
        "coverage": "partial",
        "missing": ["unreadable"],
        "window_days": 7,
    }

    # Exact-only file-tool credential paths (including input before name, and a path that is not text)
    fproj = tmp_path / "file-projects" / "p1"
    _write_jsonl(
        fproj / "files.jsonl",
        [
            {
                "type": "assistant",
                "timestamp": "2026-12-03T11:00:00Z",
                "message": {
                    "content": [
                        {
                            "input": {"file_path": "~/.ssh/id_ed25519", "other": 1},
                            "type": "tool_use",
                            "id": "f1",
                            "name": "Read",
                        },
                        {"type": "tool_use", "id": "f2", "name": "Edit", "input": {"path": ".env"}},
                        {
                            "type": "tool_use",
                            "id": "f3",
                            "name": "NotebookRead",
                            "input": {"notebook_path": "/x/.docker/config.json"},
                        },
                        {"type": "tool_use", "id": "f4", "name": "Read", "input": {"file_path": 999}},
                        {"type": "tool_use", "id": "f5", "name": "Read", "input": {"file_path": "/x/app.py"}},
                    ]
                },
            }
        ],
    )
    file_res = read_claude_code_transcripts(transcripts_dir=tmp_path / "file-projects", observed_at=NOW)
    t11 = "2026-12-03T11:00:00Z"
    assert file_res["credentials.used"] == {
        "value": [
            {"kind": "docker-login", "count": 1, "how": "named-in-command", "first_used_at": t11, "last_used_at": t11},
            {
                "kind": "project-env-file",
                "count": 1,
                "how": "named-in-command",
                "first_used_at": t11,
                "last_used_at": t11,
            },
            {
                "kind": "ssh-private-key",
                "count": 1,
                "how": "named-in-command",
                "first_used_at": t11,
                "last_used_at": t11,
            },
        ],
        "strength": "exact",
        "basis": ["transcript"],
        # Changed 2026-12-15 (review of #143): the Read use f4 has a `file_path` that is not text, so what it used
        # is not known. It is counted as before; the answer is partial with an unreadable gap, no longer complete.
        "coverage": "partial",
        "missing": ["unreadable"],
        "window_days": 7,
    }

    # Out-of-order multi-use timestamps record exact min first_used_at and max last_used_at + scan wiring.
    from vigil.discovery import Roots
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    home = tmp_path / "cc-home"
    mproj = default_claude_code_transcripts_dir(home) / "p1"
    _write_jsonl(
        mproj / "s1.jsonl",
        [
            {
                "type": "assistant",
                "timestamp": "2026-12-03T14:20:00Z",
                "message": {
                    "content": [{"type": "tool_use", "id": "m2", "name": "Bash", "input": {"command": "gh pr"}}]
                },
            },
            {
                "type": "assistant",
                "timestamp": "2026-12-02T09:15:30-02:00",
                "message": {
                    "content": [{"type": "tool_use", "id": "m1", "name": "Bash", "input": {"command": "gh pr"}}]
                },
            },
            {
                "type": "assistant",
                "timestamp": "2026-12-03T18:45:12.999Z",
                "message": {
                    "content": [{"type": "tool_use", "id": "m3", "name": "Bash", "input": {"command": "gh pr"}}]
                },
            },
        ],
    )
    mres = read_claude_code_transcripts(transcripts_dir=default_claude_code_transcripts_dir(home), observed_at=NOW)
    assert mres["run.last_active_at"] == {"value": "2026-12-03T18:45:12Z", "strength": "exact", "basis": ["transcript"]}
    assert mres["credentials.used"]["value"] == [
        {
            "kind": "github-cli-login",
            "count": 3,
            "how": "default-use",
            "first_used_at": "2026-12-02T11:15:30Z",
            "last_used_at": "2026-12-03T18:45:12Z",
        }
    ]
    agent = Agent(id="claude-code", name="Claude Code", known=True, installed=TriValue(Tri.YES))
    roots = Roots(home=home, applications=(), brew=tmp_path / "brew")
    ans = product_answers(agent, {"now": NOW.timestamp()}, roots, {})
    assert ans["run.last_active_at"] == mres["run.last_active_at"]


@pytest.mark.happy
def test_read_claude_code_transcripts_old_only_activity_gives_empty_window_and_no_credentials_used(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "projects" / "old-proj"
    _write_jsonl(
        proj / "old.jsonl",
        [{"type": "user", "timestamp": "2026-10-15T12:00:00Z", "message": {"content": "old"}}],
    )
    result = read_claude_code_transcripts(transcripts_dir=tmp_path / "projects", observed_at=NOW)
    assert result["activity.active_days"] == {"value": 0, "strength": "exact", "basis": ["transcript"]}
    assert result["activity.tool_uses"] == {
        "value": {},
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "complete",
    }
    assert result["run.ever_used"] == {"value": "yes", "strength": "exact", "basis": ["transcript"]}
    assert result["run.last_active_at"] == {
        "value": "2026-10-15T12:00:00Z",
        "strength": "exact",
        "basis": ["transcript"],
    }
    assert result["credentials.used"] == {
        "value": [],
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "complete",
        "window_days": 7,
    }


@pytest.mark.happy
def test_read_claude_code_transcripts_never_buffers_or_repeats_transcript_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "INVENTED_TRANSCRIPT_SECRET_999"
    proj = tmp_path / "projects" / f"proj-{marker}"
    _write_jsonl(
        proj / f"sess-{marker}.jsonl",
        [
            {
                "type": "assistant",
                "timestamp": "2026-12-03T10:00:00Z",
                "message": {
                    "content": [
                        {"type": "text", "text": f"prompt {marker}"},
                        {
                            "type": "tool_use",
                            "id": f"id-{marker}",
                            "name": f"mcp__{marker}__tool",
                            "input": {"command": f"curl -H {marker}"},
                        },
                    ]
                },
            }
        ],
    )

    real_fdopen = os.fdopen
    bufferings: list[int] = []

    def spy_fdopen(fd: int, mode: str = "r", buffering: int = -1, *args: object, **kwargs: object) -> object:
        bufferings.append(buffering)
        return real_fdopen(fd, mode, buffering, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "fdopen", spy_fdopen)
    result = read_claude_code_transcripts(transcripts_dir=tmp_path / "projects", observed_at=NOW)
    assert bufferings == [0]
    captured = capsys.readouterr()
    combined = json.dumps(result) + captured.out + captured.err
    assert marker not in combined
    assert str(tmp_path) not in combined


@pytest.mark.unhappy
def test_read_claude_code_transcripts_recovers_bad_and_truncated_lines_and_records_gaps(tmp_path: Path) -> None:
    proj = tmp_path / "projects" / "live"
    _write_jsonl(
        proj / "live.jsonl",
        [
            "{broken-mid-line",
            {
                "type": "assistant",
                "timestamp": "2026-12-03T09:00:00Z",
                "message": {"content": [{"type": "tool_use", "id": "ok-1", "name": "Bash", "input": {}}]},
            },
            # Wrong types inside record -> recovered and counted as unreadable gap
            {"type": "assistant", "timestamp": 123, "message": {"content": []}},
            {"type": "assistant", "timestamp": "2026-12-03T09:01:00Z", "message": "not-obj"},
            {"type": "assistant", "timestamp": "2026-12-03T09:02:00Z", "message": {"content": 123}},
            {"type": "assistant", "timestamp": "2026-12-03T09:03:00Z", "message": {"content": [{"type": 1}]}},
            {
                "type": "assistant",
                "timestamp": "2026-12-03T09:04:00Z",
                "message": {"content": [{"type": "tool_use", "id": 1}]},
            },
            {
                "type": "assistant",
                "timestamp": "2026-12-03T09:05:00Z",
                "message": {"content": [{"type": "tool_use", "name": 1}]},
            },
            # Missing / invalid timestamp on activity line -> records unreadable gap, still sets ever_used=yes
            {"type": "user", "timestamp": "not-a-timestamp", "message": {"content": "hi"}},
            # Deeply nested JSON line -> recovered
            '{"a": ' + "[" * 70 + "]" * 70 + "}",
            # Truncated live trailing line -> recovered
            '{"type": "assistant", "timestamp": "2026-12-03T09:10:00Z", "message": {"content": [{"type": "tool_u',
        ],
    )
    result = read_claude_code_transcripts(transcripts_dir=tmp_path / "projects", observed_at=NOW)
    assert result["activity.active_days"] == {
        "value": 1,
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    assert result["activity.tool_uses"] == {
        "value": {"shell": 1},
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    assert result["run.ever_used"] == {"value": "yes", "strength": "exact", "basis": ["transcript"]}
    assert result["run.last_active_at"] == {
        "value": "2026-12-03T09:00:00Z",
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    assert result["credentials.used"] == {
        "value": [],
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "partial",
        "missing": ["unreadable"],
        "window_days": 7,
    }


@pytest.mark.unhappy
def test_read_claude_code_transcripts_handles_symlinks_fifo_oversize_permissions_and_bad_args(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(TypeError, match=r"^transcripts_dir must be a Path$"):
        read_claude_code_transcripts(transcripts_dir="x", observed_at=NOW)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^observed_at must be a datetime$"):
        read_claude_code_transcripts(transcripts_dir=tmp_path, observed_at="2026-12-03")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"^observed_at must be timezone-aware$"):
        read_claude_code_transcripts(transcripts_dir=tmp_path, observed_at=datetime(2026, 12, 3, 12, 0, 0))
    with pytest.raises(ValueError, match=r"^max_file_bytes must be a positive int$"):
        read_claude_code_transcripts(transcripts_dir=tmp_path, observed_at=NOW, max_file_bytes=0)
    with pytest.raises(ValueError, match=r"^max_file_bytes must be a positive int$"):
        read_claude_code_transcripts(transcripts_dir=tmp_path, observed_at=NOW, max_file_bytes=True)

    # Symlinked transcripts_dir -> unknown / not-looked-at
    ext = tmp_path / "ext"
    ext.mkdir()
    sym_root = tmp_path / "sym-projects"
    sym_root.symlink_to(ext)
    sym_res = read_claude_code_transcripts(transcripts_dir=sym_root, observed_at=NOW)
    unknown_nla = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    assert sym_res["activity.active_days"] == unknown_nla
    assert sym_res["activity.tool_uses"] == unknown_nla
    assert sym_res["run.ever_used"] == unknown_nla
    assert sym_res["run.last_active_at"] == unknown_nla
    assert sym_res["credentials.used"] == unknown_nla

    # Non-directory transcripts_dir -> unknown / unreadable
    file_root = tmp_path / "file-projects"
    file_root.write_text("x", encoding="utf-8")
    file_res = read_claude_code_transcripts(transcripts_dir=file_root, observed_at=NOW)
    unknown_unr = {"value": None, "strength": "unknown", "reason": "unreadable"}
    assert file_res["activity.active_days"] == unknown_unr
    assert file_res["activity.tool_uses"] == unknown_unr
    assert file_res["run.ever_used"] == unknown_unr
    assert file_res["run.last_active_at"] == unknown_unr
    assert file_res["credentials.used"] == unknown_unr

    # Mixed gaps: symlinked project/file, FIFO, oversized file, plain file in projects_dir
    mix = tmp_path / "mix-projects"
    (mix / "p1").mkdir(parents=True)
    (mix / "plain-file").write_text("x", encoding="utf-8")
    (mix / "sym-proj").symlink_to(ext)
    (mix / "p1" / "sym.jsonl").symlink_to(ext)
    fifo = mix / "p1" / "pipe.jsonl"
    os.mkfifo(fifo)
    over = mix / "p1" / "over.jsonl"
    over.write_text('{"type": "user", "timestamp": "2026-12-03T10:00:00Z"}\n', encoding="utf-8")
    mix_res = read_claude_code_transcripts(transcripts_dir=mix, observed_at=NOW, max_file_bytes=10)
    assert mix_res["run.ever_used"] == unknown_unr
    assert mix_res["run.last_active_at"] == unknown_unr
    assert mix_res["activity.active_days"] == unknown_unr
    assert mix_res["activity.tool_uses"] == unknown_unr
    assert mix_res["credentials.used"] == unknown_unr

    # One readable empty file + one symlink -> ever_used is unknown (not "no"!), active_days/tool_uses partial
    part = tmp_path / "part-projects"
    (part / "p1").mkdir(parents=True)
    (part / "p1" / "empty.jsonl").write_text("", encoding="utf-8")
    (part / "p1" / "sym.jsonl").symlink_to(ext)
    (part / "p1" / "sess-x").mkdir()
    (part / "p1" / "sess-x" / "subagents").symlink_to(ext)
    part_res = read_claude_code_transcripts(transcripts_dir=part, observed_at=NOW)
    assert part_res["run.ever_used"] == unknown_nla
    assert part_res["run.last_active_at"] == unknown_nla
    assert part_res["activity.active_days"]["missing"] == ["not-looked-at"]  # type: ignore[index]
    assert part_res["activity.tool_uses"]["missing"] == ["not-looked-at"]  # type: ignore[index]
    assert part_res["credentials.used"] == {
        "value": [],
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "partial",
        "missing": ["not-looked-at"],
        "window_days": 7,
    }

    # PermissionError on lstat / iterdir
    perm = tmp_path / "perm-projects"
    (perm / "p1" / "s1" / "subagents").mkdir(parents=True)
    sub_file = perm / "p1" / "s1" / "subagents" / "a.jsonl"
    sub_file.write_text("", encoding="utf-8")
    real_lstat = Path.lstat
    real_iterdir = Path.iterdir

    def deny_root_lstat(self: Path) -> os.stat_result:
        if self == perm:
            raise PermissionError("denied")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", deny_root_lstat)
    assert read_claude_code_transcripts(transcripts_dir=perm, observed_at=NOW)["run.ever_used"] == unknown_unr
    monkeypatch.setattr(Path, "lstat", real_lstat)

    def deny_root_iterdir(self: Path):
        if self == perm:
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", deny_root_iterdir)
    assert read_claude_code_transcripts(transcripts_dir=perm, observed_at=NOW)["run.ever_used"] == unknown_unr
    monkeypatch.setattr(Path, "iterdir", real_iterdir)

    def deny_sub_lstat(self: Path) -> os.stat_result:
        if self == sub_file:
            raise PermissionError("denied")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", deny_sub_lstat)
    assert read_claude_code_transcripts(transcripts_dir=perm, observed_at=NOW)["run.ever_used"] == unknown_unr
    monkeypatch.setattr(Path, "lstat", real_lstat)

    # PermissionError on project subdir iterdir
    def deny_proj_iterdir(self: Path):
        if self == perm / "p1":
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", deny_proj_iterdir)
    assert read_claude_code_transcripts(transcripts_dir=perm, observed_at=NOW)["run.ever_used"] == unknown_unr
    monkeypatch.setattr(Path, "iterdir", real_iterdir)

    # Activity record with no valid timestamp -> ever_used=yes, last_active_at=unknown(unreadable)
    no_ts = tmp_path / "no-ts-projects"
    _write_jsonl(no_ts / "p1" / "s1.jsonl", [{"type": "user", "message": {"content": "hi"}}])
    no_ts_res = read_claude_code_transcripts(transcripts_dir=no_ts, observed_at=NOW)
    assert no_ts_res["run.ever_used"] == {"value": "yes", "strength": "exact", "basis": ["transcript"]}
    assert no_ts_res["run.last_active_at"] == unknown_unr


@pytest.mark.unhappy
def test_read_claude_code_transcripts_records_a_folder_in_place_of_a_transcript(tmp_path: Path) -> None:
    """Found by the bad-input harness (check 2): a folder where a transcript file belongs was passed over without a
    word, so the answers stayed known and complete as if the session had never been."""
    project = tmp_path / "projects" / "-work-fixture"
    (project / "session-a.jsonl").mkdir(parents=True)
    (project / "session-b").mkdir()
    answers = read_claude_code_transcripts(transcripts_dir=tmp_path / "projects", observed_at=NOW)
    assert answers["activity.tool_uses"]["strength"] == "unknown"
    assert answers["activity.tool_uses"]["reason"] == "unreadable"
    assert answers["run.ever_used"] == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
def test_read_claude_code_transcripts_records_a_shell_tool_input_that_is_not_a_map(tmp_path: Path) -> None:
    """Found by the bad-input harness (check 2): a shell tool use whose input was not a map was counted with no
    credential read from it and nothing missing. It is still counted; what it used is an unreadable gap."""
    good = {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}
    bad = {"type": "tool_use", "id": "t2", "name": "Bash", "input": 7}
    lines = [
        {"type": "assistant", "timestamp": "2026-12-03T10:00:00.000Z", "message": {"content": [block]}}
        for block in (good, bad)
    ]
    _write_jsonl(tmp_path / "projects" / "-work-fixture" / "session.jsonl", lines)
    answers = read_claude_code_transcripts(transcripts_dir=tmp_path / "projects", observed_at=NOW)
    assert answers["activity.tool_uses"]["value"] == {"shell": 2}
    assert answers["credentials.used"]["coverage"] == "partial"
    assert answers["credentials.used"]["missing"] == ["unreadable"]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("name", "tool_input", "kind"),
    [
        ("Bash", {"command": 7}, "shell"),
        ("Read", {"file_path": ["x"]}, "file-read"),
        ("Edit", {"path": {}}, "file-edit"),
    ],
)
def test_read_claude_code_transcripts_records_a_command_or_path_of_the_wrong_type(
    tmp_path: Path, name: str, tool_input: dict, kind: str
) -> None:
    """Aligned with the shared argument scanner (review of #143): a tool use whose command or path inside its input
    map is not text is still counted, and what it used is an unreadable gap, not a use with no credential."""
    good = {"type": "tool_use", "id": "t1", "name": name, "input": {"command": "ls", "file_path": "notes.txt"}}
    bad = {"type": "tool_use", "id": "t2", "name": name, "input": tool_input}
    lines = [
        {"type": "assistant", "timestamp": "2026-12-03T10:00:00.000Z", "message": {"content": [block]}}
        for block in (good, bad)
    ]
    _write_jsonl(tmp_path / "projects" / "-work-fixture" / "session.jsonl", lines)
    answers = read_claude_code_transcripts(transcripts_dir=tmp_path / "projects", observed_at=NOW)
    assert answers["activity.tool_uses"]["value"] == {kind: 2}
    assert answers["credentials.used"]["coverage"] == "partial"
    assert answers["credentials.used"]["missing"] == ["unreadable"]


@pytest.mark.happy
def test_read_claude_code_transcripts_keeps_a_credential_path_beside_an_unread_one(tmp_path: Path) -> None:
    """A read tool whose `file_path` names a credential location and whose `path` is not text: the credential is
    counted, and the unread path is an unreadable gap beside it."""
    block = {
        "type": "tool_use",
        "id": "t1",
        "name": "Read",
        "input": {"file_path": "/work/.aws/credentials", "path": 7},
    }
    line = {"type": "assistant", "timestamp": "2026-12-03T10:00:00.000Z", "message": {"content": [block]}}
    _write_jsonl(tmp_path / "projects" / "-work-fixture" / "session.jsonl", [line])
    answers = read_claude_code_transcripts(transcripts_dir=tmp_path / "projects", observed_at=NOW)
    assert answers["credentials.used"]["value"]
    assert answers["credentials.used"]["missing"] == ["unreadable"]

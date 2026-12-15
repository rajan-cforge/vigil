"""Tests for vigil.readers.antigravity_cli_transcripts (AG9 zero-buffer activity & credentials.used)."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.record import checks
from tests.record.spec import example
from vigil.readers.antigravity_cli_transcripts import (
    TRANSCRIPTS_DIR_RELPATH,
    WINDOW_DAYS,
    default_antigravity_cli_transcripts_dir,
    read_antigravity_cli_transcripts,
)
from vigil.record import validate_line

NOW = datetime(2026, 12, 3, 19, 0, 0, tzinfo=UTC)


def _write_jsonl(path: Path, lines: list[object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = "\n".join(ln if isinstance(ln, str) else json.dumps(ln) for ln in lines) + "\n"
    path.write_text(raw, encoding="utf-8")


@pytest.mark.happy
def test_default_antigravity_cli_transcripts_dir_returns_documented_path(tmp_path: Path) -> None:
    assert WINDOW_DAYS == 7
    assert TRANSCRIPTS_DIR_RELPATH == Path(".gemini/antigravity-cli/brain")
    assert default_antigravity_cli_transcripts_dir(tmp_path) == tmp_path / ".gemini" / "antigravity-cli" / "brain"


@pytest.mark.unhappy
def test_default_antigravity_cli_transcripts_dir_rejects_non_path() -> None:
    with pytest.raises(TypeError, match=r"^home must be a Path$"):
        default_antigravity_cli_transcripts_dir("home")  # type: ignore[arg-type]


@pytest.mark.happy
def test_read_antigravity_cli_transcripts_absent_dir_gives_honest_absence(tmp_path: Path) -> None:
    result = read_antigravity_cli_transcripts(transcripts_dir=tmp_path / "absent", observed_at=NOW)
    assert result == {
        "activity.window_days": 7,
        "activity.active_days": {"value": 0, "strength": "exact", "basis": ["transcript"]},
        "activity.tool_uses": {"value": {}, "strength": "exact", "basis": ["transcript"], "coverage": "complete"},
        "run.ever_used": {"value": "no", "strength": "likely", "basis": ["transcript"]},
        "credentials.used": {
            "value": [],
            "strength": "exact",
            "basis": ["transcript"],
            "coverage": "complete",
            "window_days": 7,
        },
    }
    assert "run.last_active_at" not in result

    # Existing brain directory with empty transcript also yields likely (absence is not proof), never exact.
    empty_brain = tmp_path / "empty-brain"
    empty_t = empty_brain / "conv-empty" / ".system_generated" / "logs" / "transcript.jsonl"
    empty_t.parent.mkdir(parents=True)
    empty_t.write_text("", encoding="utf-8")
    empty_res = read_antigravity_cli_transcripts(transcripts_dir=empty_brain, observed_at=NOW)
    assert empty_res["run.ever_used"] == {"value": "no", "strength": "likely", "basis": ["transcript"]}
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
def test_read_antigravity_cli_transcripts_counts_window_tools_creds_and_validates(tmp_path: Path) -> None:
    brain = tmp_path / "brain"
    t1 = brain / "conv-1" / ".system_generated" / "logs" / "transcript.jsonl"
    _write_jsonl(
        t1,
        [
            # Outside window (Nov 26) -> ever_used/last_active_on only
            {
                "type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "timestamp": "2026-11-26T23:59:59Z",
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": "aws s3 ls"}}],
            },
            # Boundary inside window (Nov 27 via -02:00)
            {"type": "USER_INPUT", "source": "USER_EXPLICIT", "timestamp": "2026-11-26T23:30:00-02:00"},
            # Planner turn with all tool kinds + mixed credentials.used + id dedup
            {
                "type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "timestamp": "2026-12-02T10:00:00Z",
                "tool_calls": [
                    {
                        "id": "c1",
                        "name": "run_command",
                        "args": {"CommandLine": "/usr/bin/kubectl get pods", "extra": 1},
                    },
                    {"id": "c1", "name": "run_command", "args": {"CommandLine": "/usr/bin/kubectl get pods"}},
                    {"id": "c2", "name": "read_file", "args": {"Path": "/synthetic/home/.ssh/id_ed25519"}},
                    {"name": "write_file", "args": {"Path": "/synthetic/out.txt"}},
                    {"name": "edit_file", "args": {"TargetFile": ".env"}},
                    {"name": "read_url_content", "args": {"Url": "https://example.invalid"}},
                    {"name": "search_web", "args": {"query": "q"}, "status": "ok"},
                    {"name": "invoke_subagent", "args": {}},
                    {"name": "mcp_my_srv_tool", "args": {}},
                    {"name": "custom_tool", "args": "not-an-object"},
                    "non-object-entry",
                ],
            },
            # System error record -> ignored for activity counts
            {"type": "ERROR_MESSAGE", "source": "SYSTEM", "timestamp": "2026-12-03T12:00:00Z"},
            # Future record -> updates last_active_on, excluded from 7-day window
            {"type": "USER_INPUT", "source": "USER_EXPLICIT", "timestamp": "2026-12-04T01:00:00Z"},
        ],
    )
    # Second conversation on Dec 3 + ignored non-dir entry + conversation without transcript.jsonl
    t2 = brain / "conv-2" / ".system_generated" / "logs" / "transcript.jsonl"
    _write_jsonl(
        t2,
        [
            {
                "type": "PLANNER_RESPONSE",
                "timestamp": "2026-12-03T08:00:00Z",
                "tool_calls": [
                    {
                        "args": {"command": "cd /synthetic/repo && FOO=1 sudo -u root aws s3 ls | gh pr list"},
                        "name": "run_command",
                    }
                ],
            }
        ],
    )
    (brain / "plain-file").write_text("x", encoding="utf-8")
    (brain / "conv-empty").mkdir()

    observed_local = datetime(2026, 12, 3, 11, 0, 0, tzinfo=timezone(timedelta(hours=-8)))
    result = read_antigravity_cli_transcripts(transcripts_dir=brain, observed_at=observed_local)
    assert result == {
        "activity.window_days": 7,
        "activity.active_days": {"value": 3, "strength": "exact", "basis": ["transcript"]},
        "activity.tool_uses": {
            "value": {
                "file-edit": 1,
                "file-read": 1,
                "file-write": 1,
                "other": 1,
                "shell": 2,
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
        "run.last_active_at": {"value": "2026-12-04T01:00:00Z", "strength": "exact", "basis": ["transcript"]},
        "credentials.used": {
            "value": [
                {
                    "kind": "aws-long-lived-key",
                    "count": 1,
                    "how": "default-use",
                    "first_used_at": "2026-12-03T08:00:00Z",
                    "last_used_at": "2026-12-03T08:00:00Z",
                    "strength": "likely",
                    "basis": ["transcript"],
                },
                {
                    "kind": "github-cli-login",
                    "count": 1,
                    "how": "default-use",
                    "first_used_at": "2026-12-03T08:00:00Z",
                    "last_used_at": "2026-12-03T08:00:00Z",
                    "strength": "likely",
                    "basis": ["transcript"],
                },
                {
                    "kind": "kube-context",
                    "count": 1,
                    "how": "default-use",
                    "first_used_at": "2026-12-02T10:00:00Z",
                    "last_used_at": "2026-12-02T10:00:00Z",
                    "strength": "likely",
                    "basis": ["transcript"],
                },
                {
                    "kind": "project-env-file",
                    "count": 1,
                    "how": "named-in-command",
                    "first_used_at": "2026-12-02T10:00:00Z",
                    "last_used_at": "2026-12-02T10:00:00Z",
                    "strength": "exact",
                    "basis": ["transcript"],
                },
                {
                    "kind": "ssh-private-key",
                    "count": 1,
                    "how": "named-in-command",
                    "first_used_at": "2026-12-02T10:00:00Z",
                    "last_used_at": "2026-12-02T10:00:00Z",
                    "strength": "exact",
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

    record = example(4)
    record["activity"]["window_days"] = result["activity.window_days"]
    record["activity"]["active_days"] = result["activity.active_days"]
    record["activity"]["tool_uses"] = result["activity.tool_uses"]
    record["run"]["ever_used"] = result["run.ever_used"]
    record["run"]["last_active_at"] = result["run.last_active_at"]
    record["run"].pop("last_active_on", None)
    record["credentials"]["used"] = result["credentials.used"]
    assert validate_line(json.dumps(record)) == []
    assert checks.schema_problems(record) == []


@pytest.mark.happy
def test_read_antigravity_cli_transcripts_reads_created_at_records_and_tracks_cred_time_bounds(tmp_path: Path) -> None:
    from vigil.discovery import Roots
    from vigil.registry import Agent, Tri, TriValue
    from vigil.scan._readers import product_answers

    home = tmp_path / "home"
    brain = default_antigravity_cli_transcripts_dir(home)
    _write_jsonl(
        brain / "conv-real-shape" / ".system_generated" / "logs" / "transcript.jsonl",
        [
            {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-04T15:30:10Z"},
            {
                "type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "created_at": "2026-12-04T15:31:45Z",
                "tool_calls": [
                    {"id": "t2", "name": "run_command", "args": {"CommandLine": "gh pr list"}},
                ],
            },
            {
                "type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "created_at": "2026-12-04T10:05:00Z",
                "tool_calls": [
                    {"id": "t1", "name": "run_command", "args": {"CommandLine": "gh auth status"}},
                ],
            },
            {
                "type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "created_at": "2026-12-04T18:22:09Z",
                "tool_calls": [
                    {"id": "t3", "name": "run_command", "args": {"CommandLine": "gh pr view"}},
                ],
            },
        ],
    )
    obs = datetime(2026, 12, 4, 20, 0, 0, tzinfo=UTC)
    res = read_antigravity_cli_transcripts(transcripts_dir=brain, observed_at=obs)
    assert res["activity.active_days"] == {"value": 1, "strength": "exact", "basis": ["transcript"]}
    assert res["activity.tool_uses"] == {
        "value": {"shell": 3},
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "complete",
    }
    assert res["run.ever_used"] == {"value": "yes", "strength": "exact", "basis": ["transcript"]}
    assert res["run.last_active_at"] == {"value": "2026-12-04T18:22:09Z", "strength": "exact", "basis": ["transcript"]}
    assert res["credentials.used"] == {
        "value": [
            {
                "kind": "github-cli-login",
                "count": 3,
                "how": "default-use",
                "first_used_at": "2026-12-04T10:05:00Z",
                "last_used_at": "2026-12-04T18:22:09Z",
            }
        ],
        "strength": "likely",
        "basis": ["transcript"],
        "coverage": "complete",
        "window_days": 7,
    }

    agent = Agent(id="antigravity-cli", name="Antigravity CLI", known=True, installed=TriValue(Tri.YES))
    roots = Roots(home=home, applications=(), brew=tmp_path / "brew")
    ans = product_answers(agent, {"now": obs.timestamp()}, roots, {})
    assert ans["run.last_active_at"] == res["run.last_active_at"]
    assert ans["activity.active_days"]["value"] == 1


@pytest.mark.happy
def test_read_antigravity_cli_transcripts_live_session_unfinished_last_line_stays_complete(tmp_path: Path) -> None:
    brain = tmp_path / "live-brain"
    tpath = brain / "conv-live" / ".system_generated" / "logs" / "transcript.jsonl"
    tpath.parent.mkdir(parents=True)
    tpath.write_bytes(
        b'{"type": "PLANNER_RESPONSE", "timestamp": "2026-12-03T10:00:00Z", '
        b'"tool_calls": [{"id": "c1", "name": "run_command", "args": {"CommandLine": "gh pr view"}}]}\n'
        b'{"type": "PLANNER_RESPONSE", "timestamp": "2026-12-03T10:01'
    )
    res = read_antigravity_cli_transcripts(transcripts_dir=brain, observed_at=NOW)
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
def test_read_antigravity_cli_transcripts_never_buffers_or_repeats_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "INVENTED_AG_TRANSCRIPT_777"
    brain = tmp_path / "brain"
    _write_jsonl(
        brain / f"conv-{marker}" / ".system_generated" / "logs" / "transcript.jsonl",
        [
            {
                "type": "PLANNER_RESPONSE",
                "timestamp": "2026-12-03T10:00:00Z",
                "tool_calls": [
                    {
                        "id": f"id-{marker}",
                        "name": "run_command",
                        "args": {"CommandLine": f"aws s3 cp {marker}"},
                    },
                    {"name": f"mcp__{marker}__fn", "args": {"Path": f"/synthetic/{marker}"}},
                ],
            }
        ],
    )
    real_fdopen = os.fdopen
    bufferings: list[int] = []

    def spy_fdopen(fd: int, mode: str = "r", buffering: int = -1, *args: object, **kwargs: object) -> object:
        bufferings.append(buffering)
        return real_fdopen(fd, mode, buffering, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "fdopen", spy_fdopen)
    result = read_antigravity_cli_transcripts(transcripts_dir=brain, observed_at=NOW)
    assert bufferings == [0]
    assert result["credentials.used"] == {
        "value": [
            {
                "kind": "aws-long-lived-key",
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
    captured = capsys.readouterr()
    combined = json.dumps(result) + captured.out + captured.err
    assert marker not in combined
    assert str(tmp_path) not in combined


@pytest.mark.unhappy
def test_read_antigravity_cli_transcripts_recovers_bad_lines_symlinks_fifo_permissions_and_args(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(TypeError, match=r"^transcripts_dir must be a Path$"):
        read_antigravity_cli_transcripts(transcripts_dir="x", observed_at=NOW)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"^observed_at must be a datetime$"):
        read_antigravity_cli_transcripts(transcripts_dir=tmp_path, observed_at="2026-12-03")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"^observed_at must be timezone-aware$"):
        read_antigravity_cli_transcripts(transcripts_dir=tmp_path, observed_at=datetime(2026, 12, 3, 12, 0, 0))
    with pytest.raises(ValueError, match=r"^max_file_bytes must be a positive int$"):
        read_antigravity_cli_transcripts(transcripts_dir=tmp_path, observed_at=NOW, max_file_bytes=0)
    with pytest.raises(ValueError, match=r"^max_file_bytes must be a positive int$"):
        read_antigravity_cli_transcripts(transcripts_dir=tmp_path, observed_at=NOW, max_file_bytes=True)

    # Live line recovery + wrong field types + missing timestamp
    live = tmp_path / "live"
    _write_jsonl(
        live / "c1" / ".system_generated" / "logs" / "transcript.jsonl",
        [
            "{broken",
            {
                "type": "PLANNER_RESPONSE",
                "timestamp": "2026-12-03T10:00:00Z",
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": 123}}],
            },
            {"type": "PLANNER_RESPONSE", "timestamp": 123, "tool_calls": []},
            {"type": "PLANNER_RESPONSE", "timestamp": "2026-12-03T10:01:00Z", "tool_calls": 123},
            {"type": "USER_INPUT", "timestamp": "bad-date"},
            '{"type": "PLANNER_RESPONSE", "timestamp": "2026-12-03T10:02:00Z", "tool_calls": [{"na',
        ],
    )
    lr = read_antigravity_cli_transcripts(transcripts_dir=live, observed_at=NOW)
    assert lr["activity.active_days"]["missing"] == ["unreadable"]  # type: ignore[index]
    assert lr["activity.tool_uses"] == {
        "value": {"shell": 1},
        "strength": "exact",
        "basis": ["transcript"],
        "coverage": "partial",
        "missing": ["unreadable"],
    }
    assert lr["credentials.used"]["missing"] == ["unreadable"]  # type: ignore[index]
    assert lr["run.last_active_at"]["missing"] == ["unreadable"]  # type: ignore[index]

    # Symlink root, non-dir root, symlinked conv/transcript, FIFO, oversized, PermissionError, no-timestamp-only
    ext = tmp_path / "ext"
    ext.mkdir()
    unknown_nla = {"value": None, "strength": "unknown", "reason": "not-looked-at"}
    unknown_unr = {"value": None, "strength": "unknown", "reason": "unreadable"}

    sym_root = tmp_path / "sym-root"
    sym_root.symlink_to(ext)
    assert read_antigravity_cli_transcripts(transcripts_dir=sym_root, observed_at=NOW)["run.ever_used"] == unknown_nla

    file_root = tmp_path / "file-root"
    file_root.write_text("x", encoding="utf-8")
    assert read_antigravity_cli_transcripts(transcripts_dir=file_root, observed_at=NOW)["run.ever_used"] == unknown_unr

    part = tmp_path / "part"
    (part / "c-ok" / ".system_generated" / "logs").mkdir(parents=True)
    (part / "c-ok" / ".system_generated" / "logs" / "transcript.jsonl").write_text("", encoding="utf-8")
    (part / "c-sym").symlink_to(ext)
    (part / "c-sym-f" / ".system_generated" / "logs").mkdir(parents=True)
    (part / "c-sym-f" / ".system_generated" / "logs" / "transcript.jsonl").symlink_to(ext)
    pr = read_antigravity_cli_transcripts(transcripts_dir=part, observed_at=NOW)
    assert pr["run.ever_used"] == unknown_nla
    assert pr["run.last_active_at"] == unknown_nla
    assert pr["activity.tool_uses"]["missing"] == ["not-looked-at"]  # type: ignore[index]

    fifo_dir = tmp_path / "fifo-brain"
    (fifo_dir / "c1" / ".system_generated" / "logs").mkdir(parents=True)
    os.mkfifo(fifo_dir / "c1" / ".system_generated" / "logs" / "transcript.jsonl")
    assert read_antigravity_cli_transcripts(transcripts_dir=fifo_dir, observed_at=NOW)["run.ever_used"] == unknown_unr

    no_ts = tmp_path / "no-ts"
    _write_jsonl(no_ts / "c1" / ".system_generated" / "logs" / "transcript.jsonl", [{"type": "USER_INPUT"}])
    ntr = read_antigravity_cli_transcripts(transcripts_dir=no_ts, observed_at=NOW)
    assert ntr["run.ever_used"] == {"value": "yes", "strength": "exact", "basis": ["transcript"]}
    assert ntr["run.last_active_at"] == unknown_unr

    perm = tmp_path / "perm-brain"
    t_perm = perm / "c1" / ".system_generated" / "logs" / "transcript.jsonl"
    _write_jsonl(t_perm, [{"type": "USER_INPUT", "timestamp": "2026-12-03T10:00:00Z"}])
    real_lstat = Path.lstat
    real_iterdir = Path.iterdir
    for target_path in (perm, perm / "c1", t_perm):

        def deny_lstat(self: Path, _t: Path = target_path) -> os.stat_result:
            if self == _t:
                raise PermissionError("denied")
            return real_lstat(self)

        monkeypatch.setattr(Path, "lstat", deny_lstat)
        assert read_antigravity_cli_transcripts(transcripts_dir=perm, observed_at=NOW)["run.ever_used"] == unknown_unr
        monkeypatch.setattr(Path, "lstat", real_lstat)

    def deny_iterdir(self: Path):
        if self == perm:
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", deny_iterdir)
    assert read_antigravity_cli_transcripts(transcripts_dir=perm, observed_at=NOW)["run.ever_used"] == unknown_unr
    monkeypatch.setattr(Path, "iterdir", real_iterdir)


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("name", "args", "kind"),
    [
        ("run_command", 7, "shell"),
        ("run_command", {"CommandLine": True}, "shell"),
        ("read_file", {"Path": []}, "file-read"),
    ],
)
def test_read_antigravity_cli_transcripts_records_tool_arguments_of_the_wrong_type(
    tmp_path: Path, name: str, args: object, kind: str
) -> None:
    """Found by the bad-input harness (check 2): a shell or file call whose arguments were not a map, or whose
    command or path was not text, was counted with no credential read from it and nothing missing. It is still
    counted; what it used is an unreadable gap. A tool whose arguments name no credential is as before."""
    calls = [{"name": name, "args": args}, {"name": "custom_tool", "args": "not-a-map"}]
    line = {"type": "PLANNER_RESPONSE", "timestamp": "2026-12-02T10:00:00Z", "tool_calls": calls}
    _write_jsonl(tmp_path / "brain" / "conv-1" / ".system_generated" / "logs" / "transcript.jsonl", [line])
    answers = read_antigravity_cli_transcripts(transcripts_dir=tmp_path / "brain", observed_at=NOW)
    assert answers["activity.tool_uses"]["value"] == {kind: 1, "other": 1}
    assert answers["credentials.used"]["missing"] == ["unreadable"]


@pytest.mark.unhappy
def test_read_antigravity_cli_transcripts_keeps_what_was_read_beside_an_argument_it_could_not_read(
    tmp_path: Path,
) -> None:
    """A call with a readable command and a path that is not text keeps the credential its command shows, and the
    unread path is an unreadable gap (review of the first fix, which dropped what had been read)."""
    args = {"CommandLine": "aws s3 ls", "Path": 7}
    line = {"type": "PLANNER_RESPONSE", "timestamp": "2026-12-02T10:00:00Z"}
    line["tool_calls"] = [
        {"name": "run_command", "args": args},
        {"name": "read_file", "args": {"Path": "~/.ssh/k", "TargetFile": 7}},
    ]
    _write_jsonl(tmp_path / "brain" / "conv-1" / ".system_generated" / "logs" / "transcript.jsonl", [line])
    used = read_antigravity_cli_transcripts(transcripts_dir=tmp_path / "brain", observed_at=NOW)["credentials.used"]
    assert sorted(entry["kind"] for entry in used["value"]) == ["aws-long-lived-key", "ssh-private-key"]
    assert used["coverage"] == "partial" and used["missing"] == ["unreadable"]

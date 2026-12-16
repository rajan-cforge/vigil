"""The campaign's worker processes: a worker that hangs, dies or raises fails the campaign at once, by name.

Before this, a forked worker that never returned held `Pool.starmap` until CI cancelled the job at 15 minutes
(test (3.12), PR #145's first run). These run `run_shards` with stand-in workers, not the campaign itself.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from tests.robustness.campaign import run_shards


def _returns(conn: object, _base: Path, shard: int, shards: int, _allowed: object) -> None:
    conn.send(("ok", {"shard": shard, "of": shards}))
    conn.close()


def _hangs(conn: object, base: Path, shard: int, shards: int, allowed: object) -> None:
    if shard == 1:
        time.sleep(600)
    _returns(conn, base, shard, shards, allowed)


def _dies(conn: object, base: Path, shard: int, shards: int, allowed: object) -> None:
    if shard == 0:
        os._exit(3)
    _returns(conn, base, shard, shards, allowed)


def _raises(conn: object, base: Path, shard: int, shards: int, allowed: object) -> None:
    if shard == 1:
        conn.send(("raised", "ValueError"))
        conn.close()
        return
    _returns(conn, base, shard, shards, allowed)


@pytest.mark.happy
def test_run_shards_returns_every_workers_result(tmp_path: Path) -> None:
    results, failures = run_shards(tmp_path, 3, (), target=_returns, seconds=30)
    assert failures == []
    assert sorted(result["shard"] for result in results) == [0, 1, 2]


@pytest.mark.unhappy
def test_run_shards_stops_a_worker_that_runs_past_its_limit_and_names_it(tmp_path: Path) -> None:
    started = time.monotonic()
    results, failures = run_shards(tmp_path, 2, (), target=_hangs, seconds=3)
    assert time.monotonic() - started < 30
    assert [result["shard"] for result in results] == [0]
    assert failures == ["worker 1 had not finished after 3 seconds and was stopped"]


@pytest.mark.unhappy
def test_run_shards_reports_a_worker_that_dies_with_its_exit_code(tmp_path: Path) -> None:
    started = time.monotonic()
    results, failures = run_shards(tmp_path, 2, (), target=_dies, seconds=30)
    assert time.monotonic() - started < 15
    assert [result["shard"] for result in results] == [1]
    assert failures == ["worker 0 ended without a result (exit code 3)"]


@pytest.mark.unhappy
def test_run_shards_reports_a_worker_that_raised_by_the_exception_type_only(tmp_path: Path) -> None:
    results, failures = run_shards(tmp_path, 2, (), target=_raises, seconds=30)
    assert [result["shard"] for result in results] == [0]
    assert failures == ["worker 1 raised ValueError"]

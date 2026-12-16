"""Run the whole hostile campaign once per test session, in forked workers, and keep what each check found.

The parent forks every worker itself, from its main thread, before it has any other thread, and gives each a pipe
for its result. It waits for all of them against one deadline: a worker that is still running then is killed, and
a worker that dies or raises is reported by number, so a stuck worker fails the session in minutes instead of
holding it until CI cancels the job.

The seed scan is observed first: the files it opens, and the public modules that opened each, come from that
observation alone. Each worker plants its own copy of the seed home, builds the same ordered plan of (file, variant)
pairs, and runs its share: one whole scan per variant with only that file changed, then the file is put back. The
workers leave coverage measurement off; a whole scan per variant under the tracer would not fit a CI job.
"""

from __future__ import annotations

import multiprocessing
import os
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from multiprocessing.connection import wait
from pathlib import Path

from tests.robustness import harness
from tests.robustness.home import SeedHome, build_seed_home
from tests.robustness.variants import ABSENCE, VALID, kind_of, probe_variants, restore, variants
from vigil.discovery import _BUNDLE_PLIST_LIMIT
from vigil.discovery._launchd import _PLIST_MAX_BYTES
from vigil.discovery._manifest import _MAX_BYTES as MANIFEST_BYTES
from vigil.readers._common import _MAX_CREDENTIAL_BYTES, _MAX_RULE_BYTES, _MAX_TOML_BYTES
from vigil.readers._json_stream import MAX_FILE_BYTES, MAX_TRANSCRIPT_BYTES
from vigil.readers._sqlite import MAX_SQLITE_BYTES

Allowed = tuple[tuple[re.Pattern[str], re.Pattern[str]], ...]
_SAMPLE = int(os.environ.get("VIGIL_HARNESS_SAMPLE", "1"))
"""For triage only: run every n-th variant. The default runs them all, and the coverage test fails on a sample."""
SHARD_SECONDS = int(os.environ.get("VIGIL_HARNESS_SHARD_SECONDS", "480"))
"""How long the parent waits for every worker. A worker's share takes about five minutes on CI's slowest Python;
the CI job is cancelled at 15 minutes, so a stuck worker is killed and reported well before that."""
_SMALL_READERS = {"vigil.readers.credentials.identifiers", "vigil.readers.gemini_cli", "vigil.readers.cursor_cli"}
_SMALL_READERS |= {"vigil.readers.openclaw"}
_TRANSCRIPT_READERS = {"vigil.readers.claude_code_transcripts", "vigil.readers.codex"}
_TRANSCRIPT_READERS |= {"vigil.readers.openclaw_transcripts", "vigil.readers.antigravity_cli_transcripts"}


def size_limit(path: Path, data: bytes, modules: set[str]) -> int:
    """The documented size limit of the reader that opens this file, from the reader's own constant."""
    kind = kind_of(path, data)
    if kind == "sqlite":
        return MAX_SQLITE_BYTES
    if "vigil.discovery" in modules:
        if kind == "plist":
            return _BUNDLE_PLIST_LIMIT if path.name == "Info.plist" else _PLIST_MAX_BYTES
        return MANIFEST_BYTES
    if path.suffix == ".rules":
        return _MAX_RULE_BYTES
    if kind == "toml" and "vigil.readers.codex" in modules:
        return _MAX_TOML_BYTES
    if kind == "jsonl" and modules & _TRANSCRIPT_READERS:
        return MAX_TRANSCRIPT_BYTES
    return _MAX_CREDENTIAL_BYTES if modules and modules <= _SMALL_READERS else MAX_FILE_BYTES


def leak_problems(run: harness.Run, seed: SeedHome, allowed: Allowed, *, all_omitted: bool = False) -> list[str]:
    """Check 3 on one run. A credential-value canary is on no surface. A name canary is in no log, output or
    exception text; in the record it sits only in a field the table allows (none when every name is omitted); the
    report carries only what its record carries."""
    names, problems = seed.canaries.names, []
    for surface, text in run.surfaces.items():
        cores = set(harness.CANARY.findall(text))
        cores |= {label for label, value in seed.derived.items() if value in text}
        for core in sorted(cores):
            if core.startswith("zqs"):
                problems.append(f"{surface}: credential value {seed.canaries.secrets.get(core, core)}")
            elif surface not in ("record", "report") or all_omitted:
                problems.append(f"{surface}: {names.get(core, core)}")
    if all_omitted:
        return problems
    in_record: set[str] = set()
    for line in run.lines:
        for path, text in harness.strings(line):
            found = set(harness.CANARY.findall(text)) | {label for label, v in seed.derived.items() if v in text}
            for core in sorted(found - set(seed.canaries.secrets)):
                label = names.get(core, core)
                in_record.add(core)
                if not any(where.fullmatch(path) and which.search(label) for where, which in allowed):
                    problems.append(f"record field {re.sub('zq[cs][0-9]{4}[a-z0-9-]*', '<canary>', path)}: {label}")
    extra = set(harness.CANARY.findall(run.surfaces["report"])) - in_record - set(seed.canaries.secrets)
    problems += [f"report only: {names.get(core, core)}" for core in sorted(extra)]
    return problems


@dataclass
class Campaign:
    """What the session's hostile runs found, and the counts the manifest reports."""

    opened: dict[str, set[str]]
    probed: dict[str, set[str]]
    plan: list[tuple[str, str]]
    seed_problems: list[str]
    check1: list[str] = field(default_factory=list)
    check2: list[str] = field(default_factory=list)
    leaks: list[str] = field(default_factory=list)
    ran: list[int] = field(default_factory=list)

    def counts(self) -> dict[str, dict[str, int]]:
        """Per public module: the files it opened, the paths it only listed or probed, and the variants that ran on
        either."""
        found: dict[str, dict[str, int]] = {}
        per_path: dict[str, int] = {}
        for index in self.ran:
            per_path[self.plan[index][0]] = per_path.get(self.plan[index][0], 0) + 1
        for key, paths in (("files", self.opened), ("probes", self.probed)):
            for rel, modules in paths.items():
                for module in modules:
                    entry = found.setdefault(module, {"files": 0, "probes": 0, "variants": 0})
                    entry[key] += 1
                    entry["variants"] += per_path.get(rel, 0)
        return found


def _undo(path: Path, data: bytes) -> Callable[[], None]:
    info = path.lstat()
    return lambda: restore(path, data, info)


def probe_paths(seed: SeedHome, run: harness.Run) -> dict[str, set[str]]:
    """The probed paths that get the listing variants: those of modules that open no file, which nothing else
    covers. The home folder and the folders above it are left out: every module is handed the home."""
    openers = {module for modules in run.opened.values() for module in modules}
    above = {str(seed.home), *(str(parent) for parent in seed.home.parents)}
    return {
        path: modules - openers
        for path, modules in run.probed.items()
        if modules - openers and path not in above and os.path.lexists(path)
    }


def _plan(seed: SeedHome, run: harness.Run) -> list[tuple[Path, str, object, Callable[[], None]]]:
    """Every (path, variant name, change, undo) of the campaign, in a fixed order."""
    found: list[tuple[Path, str, object, Callable[[], None]]] = []
    for text in sorted(run.opened):
        path = Path(text)
        data = path.read_bytes()
        limit = size_limit(path, data, run.opened[text])
        found += [(path, name, change, _undo(path, data)) for name, change in variants(path, data, limit, seed.outside)]
    for text in sorted(probe_paths(seed, run)):
        found += [(Path(text), name, change, undo) for name, change, undo in probe_variants(Path(text), seed.outside)]
    return found


def _coverage_off() -> None:
    sys.settrace(None)
    try:
        import coverage

        current = coverage.Coverage.current()
        if current is not None:
            current.stop()
    except Exception:  # noqa: BLE001, S110 - coverage is optional here; a worker without it measures nothing anyway
        pass


def _shard(base: Path, shard: int, shards: int, allowed: Allowed) -> dict[str, object]:
    """One worker: its own seed home, the same ordered plan, every shards-th variant run as one whole scan."""
    _coverage_off()
    seed = build_seed_home(base / f"w{shard}")
    out = base / f"w{shard}-out"
    first = harness.run_scan(seed, out, observe=True)
    seed_answers = harness.answers(first.lines)
    plan = _plan(seed, first)
    result: dict[str, object] = {"plan": len(plan), "check1": [], "check2": [], "leaks": [], "ran": []}
    absent: dict[Path, dict[str, object]] = {}
    for index, (path, name, change, undo) in enumerate(plan):
        if index % shards != shard or index % _SAMPLE:
            continue
        try:
            if change == "vanish" and path not in absent:
                path.unlink()
                absent[path] = harness.answers(harness.run_scan(seed, out).lines)
                undo()
            fault = None
            if isinstance(change, str):
                fault = harness.Fault(str(path), change.removeprefix("probe-"), change.startswith("probe-"))
            else:
                change()
            run = harness.run_scan(seed, out, fault=fault)
        finally:
            undo()
        result["ran"].append(index)
        result["check1"] += [(index, problem) for problem in harness.validator_problems(run)]
        if run.error is None and run.lines and not name.endswith((VALID, ABSENCE)):
            gaps = harness.gap_problems(seed_answers, harness.answers(run.lines), absent.get(path))
            result["check2"] += [(index, problem) for problem in gaps]
        result["leaks"] += [(index, problem) for problem in leak_problems(run, seed, allowed)]
    if harness.answers(harness.run_scan(seed, out).lines) != seed_answers:
        result["check1"].append((-1, "the seed home was not restored after the hostile runs"))
    return result


def _worker(conn: object, base: Path, shard: int, shards: int, allowed: Allowed) -> None:
    """A worker process: run its share and send the result, or the type of what it raised (never its text)."""
    try:
        message: tuple[str, object] = ("ok", _shard(base, shard, shards, allowed))
    except BaseException as caught:  # noqa: BLE001 - the parent reports it; the worker has nothing else to do
        message = ("raised", type(caught).__name__)
    conn.send(message)
    conn.close()


def run_shards(
    base: Path, workers: int, allowed: Allowed, *, target: Callable[..., None] = _worker, seconds: int = SHARD_SECONDS
) -> tuple[list[dict[str, object]], list[str]]:
    """Fork one process per share and collect their results. A worker still running after `seconds` is killed; a
    worker that dies or raises gives no result. Each such worker is named in the failures returned."""
    context = multiprocessing.get_context("fork")
    pending: dict[object, tuple[int, multiprocessing.process.BaseProcess]] = {}
    for shard in range(workers):
        here, there = context.Pipe(duplex=False)
        process = context.Process(target=target, args=(there, base, shard, workers, allowed), daemon=True)
        process.start()
        there.close()
        pending[here] = (shard, process)
    results: list[dict[str, object]] = []
    failures: list[str] = []
    deadline = time.monotonic() + seconds
    while pending:
        ready = wait(list(pending), timeout=max(0.0, deadline - time.monotonic()))
        if not ready:
            for shard, process in sorted(pending.values(), key=lambda item: item[0]):
                process.kill()
                process.join()
                failures.append(f"worker {shard} had not finished after {seconds} seconds and was stopped")
            for conn in pending:
                conn.close()
            break
        for conn in ready:
            shard, process = pending.pop(conn)
            try:
                status, value = conn.recv()
            except EOFError:
                status, value = "died", None
            conn.close()
            process.join()
            if status == "ok":
                results.append(value)
            elif status == "raised":
                failures.append(f"worker {shard} raised {value}")
            else:
                failures.append(f"worker {shard} ended without a result (exit code {process.exitcode})")
    return results, sorted(failures)


def run_campaign(base: Path, allowed: Allowed) -> Campaign:
    """Observe the seed scan, then run every variant of every opened file across forked workers."""
    seed = build_seed_home(base / "seed")
    first = harness.run_scan(seed, base / "seed-out", exceptions=True, observe=True)
    relative = lambda path: os.path.relpath(path, seed.root)  # noqa: E731
    plan = [(relative(path), label) for path, label, _change, _undo in _plan(seed, first)]
    probed = {relative(path): modules for path, modules in first.probed.items()}
    campaign = Campaign({relative(path): modules for path, modules in first.opened.items()}, probed, plan, [])
    campaign.seed_problems = harness.validator_problems(first)
    workers = int(os.environ.get("VIGIL_HARNESS_WORKERS", "0")) or min(8, os.cpu_count() or 2)
    results, failures = run_shards(base, workers, allowed)
    campaign.check1 += failures
    for result in results:
        if result["plan"] != len(plan):
            campaign.check1.append("a worker built a different plan from the observed one")
        campaign.ran += result["ran"]
        for key in ("check1", "check2", "leaks"):
            for index, problem in result[key]:
                file, name = plan[index] if 0 <= index < len(plan) else ("(whole home)", "after all variants")
                getattr(campaign, key).append(f"{file} :: {name} :: {problem}")
    return campaign

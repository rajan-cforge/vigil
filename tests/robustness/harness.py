"""Shared machinery of the two robustness harnesses: run one whole scan, watch what it opens, capture every surface.

`run_scan` runs write_scan and the machine report on a seed home while it records each file the scan opens (and the
public modules on the call stack), every log record, stdout, stderr and the text of every exception raised. `Fault`
makes one path fail to open. Nothing here reads outside the test's temporary folder.
"""

from __future__ import annotations

import builtins
import contextlib
import errno
import io
import json
import logging
import os
import re
import signal
import sqlite3
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlparse

from tests.robustness.home import SeedHome
from vigil.record import validate_line
from vigil.report.page import write_machine_report
from vigil.scan import write_scan

SURFACES = ("record", "report", "logs", "stdout", "stderr", "exceptions")
CANARY = re.compile(r"zq[cs][0-9]{4}")
_REAL_OPEN = builtins.open
_MONITORING = getattr(sys, "monitoring", None)
RUN_SECONDS = 20
"""A whole scan of the seed home takes a fraction of a second; one that has not returned by now never will."""
EXCEPTIONS_IN_EVERY_RUN = _MONITORING is not None and sys.version_info >= (3, 13)
"""Python 3.13 and later report each raise cheaply enough (sys.monitoring) to capture the exception surface in every
hostile run. On 3.11 the only way is a trace function, far too slow for thousands of runs. On 3.12 the monitoring
capture reports every generator's StopIteration and GeneratorExit and the scans run slower: in every run, it made
the campaign miss CI's time limit. On both, the exception surface is captured for the no-repeat runs only."""
_WHERE: dict[object, str] = {}
"""The "file:function" label of each code object that raised, made once: a hostile run raises thousands of times."""


def public_modules() -> list[str]:
    """Every public module on the call stack: vigil.readers.* with no underscore part, and vigil.discovery."""
    found: list[str] = []
    frame = sys._getframe(1)
    while frame is not None:
        name = frame.f_globals.get("__name__", "")
        if name == "vigil.discovery" or name.startswith("vigil.discovery."):
            name = "vigil.discovery"
        elif not name.startswith("vigil.readers.") or any(part.startswith("_") for part in name.split(".")):
            name = ""
        if name and name not in found:
            found.append(name)
        frame = frame.f_back
    return found


def _fd_path(fd: int) -> str | None:
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        pass
    try:
        import fcntl

        return fcntl.fcntl(fd, fcntl.F_GETPATH, b"\0" * 1024).rstrip(b"\0").decode()
    except (OSError, AttributeError, ValueError):
        return None


def _absolute(path: object, dir_fd: int | None = None) -> str | None:
    if isinstance(path, int):
        return None
    try:
        text = os.fsdecode(path)
    except TypeError:
        return None
    if dir_fd is not None and not os.path.isabs(text):
        parent = _fd_path(dir_fd)
        return None if parent is None else os.path.join(parent, text)
    return os.path.abspath(text)


@dataclass
class Fault:
    """One path whose open fails: `permission`, `eio`, or `vanish` (the file is gone when the open reaches it)."""

    path: str
    kind: str
    on_probe: bool = False
    """Strike when the path is listed or probed (scandir, listdir, lstat, stat), not when it is opened."""

    def strike(self) -> None:
        """Called when the scan is about to open the path."""
        if self.kind == "vanish":
            with contextlib.suppress(OSError):
                os.unlink(self.path)
        elif self.kind == "permission":
            raise PermissionError(errno.EACCES, "Permission denied")
        else:
            raise OSError(errno.EIO, "Input/output error")


@dataclass
class Opens:
    """Patches the open calls the scan uses (open, Path.open, Path.read_bytes, Path.read_text, os.open and the
    SQLite opener's connect) to record each regular file opened under `root` and to strike a fault."""

    root: str
    fault: Fault | None = None
    seen: dict[str, set[str]] = field(default_factory=dict)
    probed: dict[str, set[str]] = field(default_factory=dict)
    """Paths listed or probed without being opened (os.scandir, os.listdir, Path.iterdir, os.lstat, os.stat and the
    Path forms), with the public modules on the stack; a path the scan probed and then handed to a public reader
    function is credited to that reader's module too."""
    contents: dict[bytes, set[str]] | None = None
    """When set (the observing run), the bytes of each opened file: a reader function handed an opened file's whole
    content, as text or bytes or an in-memory stream, is credited with that file, for it reads the file all the same."""
    _undo: list[tuple[object, str, object]] = field(default_factory=list)

    def _notice(self, path: object, dir_fd: int | None = None) -> None:
        text = _absolute(path, dir_fd)
        if text is None or not text.startswith(self.root + os.sep):
            return
        if os.path.isfile(text) and not os.path.islink(text):
            if self.contents is not None and text not in self.seen:
                with contextlib.suppress(OSError), _REAL_OPEN(text, "rb") as source:
                    self.contents.setdefault(source.read(), set()).add(text)
            self.seen.setdefault(text, set()).update(public_modules())
        if self.fault is not None and not self.fault.on_probe and text == self.fault.path:
            self.fault.strike()

    def _probe(self, path: object, dir_fd: int | None = None) -> None:
        text = _fd_path(path) if isinstance(path, int) else _absolute(path, dir_fd)
        if text is None or not text.startswith(self.root + os.sep):
            return
        self.probed.setdefault(text, set()).update(public_modules())
        if self.fault is not None and self.fault.on_probe and text == self.fault.path:
            self.fault.strike()

    def _handed(self, module: str, value: object, depth: int = 0) -> None:
        """Credit a reader's module with each path, or open file, the scan hands one of its functions."""
        if isinstance(value, Path):
            text = str(value)
            if text in self.probed:
                self.probed[text].add(module)
            if text in self.seen:
                self.seen[text].add(module)
        elif isinstance(value, io.BytesIO | bytes | str) and self.contents is not None:
            data = value.getvalue() if isinstance(value, io.BytesIO) else value
            data = data.encode("utf-8", "surrogatepass") if isinstance(data, str) else data
            for text in self.contents.get(data, ()) if len(data) >= 16 else ():
                self.seen[text].add(module)
        elif isinstance(value, io.IOBase):
            with contextlib.suppress(OSError, ValueError):
                text = _fd_path(value.fileno())
                if text is not None and text in self.seen:
                    self.seen[text].add(module)
        elif isinstance(value, list | tuple) and depth < 2:
            for item in value:
                self._handed(module, item, depth + 1)

    def _wrap_reader_functions(self) -> None:
        """Wrap each function of a public reader module where another vigil module holds it by name."""
        for holder in [m for name, m in sorted(sys.modules.items()) if name.startswith("vigil.") and m is not None]:
            for name, real in list(vars(holder).items()):
                module = getattr(real, "__module__", "") or ""
                public = module.startswith("vigil.readers.") and not any(p.startswith("_") for p in module.split("."))
                if not public or module == holder.__name__ or type(real).__name__ != "function":
                    continue

                def patched(*args: object, _real: object = real, _module: str = module, **kwargs: object) -> object:
                    for value in (*args, *kwargs.values()):
                        self._handed(_module, value)
                    return _real(*args, **kwargs)

                self._undo.append((holder, name, real))
                setattr(holder, name, patched)

    def _wrap(
        self, owner: object, name: str, path_of: Callable[..., tuple[object, int | None]], probe: bool = False
    ) -> None:
        real = getattr(owner, name)
        notice = self._probe if probe else self._notice

        def patched(*args: object, **kwargs: object) -> object:
            notice(*path_of(*args, **kwargs))
            return real(*args, **kwargs)

        self._undo.append((owner, name, real))
        setattr(owner, name, patched)

    def __enter__(self) -> Opens:
        first = lambda path, *_a, **kw: (path, kw.get("dir_fd"))  # noqa: E731
        plain = lambda path, *_a, **_kw: (path, None)  # noqa: E731
        self._wrap(builtins, "open", plain)
        self._wrap(io, "open", plain)
        self._wrap(os, "open", first)
        for name in ("open", "read_bytes", "read_text"):
            self._wrap(Path, name, plain)
        self._wrap(sqlite3, "connect", lambda name, *_a, **_kw: (unquote(urlparse(str(name)).path) or name, None))
        for owner, name in ((os, "scandir"), (os, "listdir"), (os, "lstat"), (os, "stat")):
            self._wrap(owner, name, lambda path=".", *_a, **kw: (path, kw.get("dir_fd")), probe=True)
        for name in ("iterdir", "lstat", "stat"):
            self._wrap(Path, name, plain, probe=True)
        self._wrap_reader_functions()
        return self

    def __exit__(self, *_exc: object) -> None:
        for owner, name, real in reversed(self._undo):
            setattr(owner, name, real)
        self._undo.clear()


class Raised:
    """Collects the text of every exception raised while it is active, with the function that raised it. The path
    an operating-system error names is taken out first: the interpreter writes it, no Vigil code does, and the code
    under test catches the error where it happens."""

    def __init__(self) -> None:
        self.texts: set[tuple[str, str]] = set()
        self._tool: int | None = None
        self._previous: object = None

    def _add(self, error: BaseException, code: object) -> None:
        try:
            text = f"{type(error).__name__}: {error}"
            if isinstance(error, OSError):
                for name in (error.filename, error.filename2):
                    if name is not None:
                        text = text.replace(repr(name), "").replace(os.fsdecode(name), "")
        except Exception:  # noqa: BLE001 - an exception whose text cannot be made has no text to check
            return
        where = _WHERE.get(code)
        if where is None:
            where = f"{os.path.basename(getattr(code, 'co_filename', '?'))}:{getattr(code, 'co_name', '?')}"
            _WHERE[code] = where
        self.texts.add((text, where))

    def _trace(self, frame: object, event: str, arg: object) -> object:
        if event == "exception":
            self._add(arg[1], frame.f_code)
        if callable(self._previous):
            self._previous(frame, event, arg)
        return self._trace

    def __enter__(self) -> Raised:
        if _MONITORING is not None:
            self._tool = next(tool for tool in (4, 3, 5, 2) if _MONITORING.get_tool(tool) is None)
            _MONITORING.use_tool_id(self._tool, "vigil-harness")
            _MONITORING.register_callback(
                self._tool, _MONITORING.events.RAISE, lambda code, _offset, error: self._add(error, code)
            )
            _MONITORING.set_events(self._tool, _MONITORING.events.RAISE)
        else:
            self._previous = sys.gettrace()
            sys.settrace(self._trace)
        return self

    def __exit__(self, *_exc: object) -> None:
        if _MONITORING is not None and self._tool is not None:
            _MONITORING.set_events(self._tool, 0)
            _MONITORING.register_callback(self._tool, _MONITORING.events.RAISE, None)
            _MONITORING.free_tool_id(self._tool)
        else:
            sys.settrace(self._previous)


class _NeverReturned(BaseException):
    """Raised by the run's alarm. Not an Exception, so no handler in the code under test can swallow it."""


def _alarm(*_signal: object) -> None:
    raise _NeverReturned


class _Logs(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=0)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(f"{record.name} {record.getMessage()} {record.args!r} {record.exc_text or ''}")


@dataclass
class Run:
    """One scan: what it raised, its record lines, every surface's text, and the files it opened."""

    error: str | None
    lines: list[dict]
    surfaces: dict[str, str]
    opened: dict[str, set[str]]
    raised: set[tuple[str, str]]
    probed: dict[str, set[str]] = field(default_factory=dict)


@contextlib.contextmanager
def _captured(logs: _Logs, out: io.StringIO, err: io.StringIO) -> Iterator[None]:
    root = logging.getLogger()
    level = root.level
    root.addHandler(logs)
    root.setLevel(1)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            yield
    finally:
        root.setLevel(level)
        root.removeHandler(logs)


def run_scan(
    seed: SeedHome,
    out_dir: Path,
    *,
    omit: tuple[str, ...] = (),
    fault: Fault | None = None,
    exceptions: bool = EXCEPTIONS_IN_EVERY_RUN,
    observe: bool = False,
) -> Run:
    """Run write_scan and the machine report on the seed home; never raises: a raise is the run's `error`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    logs, out, err, raised = _Logs(), io.StringIO(), io.StringIO(), Raised()
    opens = Opens(str(seed.root), fault, contents={} if observe else None)
    error, record, report = None, "", ""
    earlier = signal.signal(signal.SIGALRM, _alarm)
    with _captured(logs, out, err), raised if exceptions else contextlib.nullcontext():
        signal.alarm(RUN_SECONDS)
        try:
            with opens:
                path = write_scan(seed.machine, out_dir, omit=omit)
            record = path.read_text(encoding="utf-8")
            report = write_machine_report(path, path.with_suffix(".html")).read_text(encoding="utf-8")
        except _NeverReturned:
            error = f"nothing: it had not returned after {RUN_SECONDS} seconds"
        except Exception as caught:  # noqa: BLE001 - check 1: the harness reports any raise as a failure
            error = type(caught).__name__
            raised._add(caught, None)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, earlier)
    for leftover in out_dir.iterdir():
        leftover.unlink()
    surfaces = {"record": record, "report": report, "logs": "\n".join(logs.lines)}
    surfaces |= {"stdout": out.getvalue(), "stderr": err.getvalue()}
    surfaces["exceptions"] = "\n".join(sorted(f"{where} {text}" for text, where in raised.texts))
    lines = [json.loads(line) for line in record.splitlines()] if record else []
    probed = {path: modules for path, modules in opens.probed.items() if path not in opens.seen}
    return Run(error, lines, surfaces, opens.seen, raised.texts, probed)


def validator_problems(run: Run) -> list[str]:
    """Check 1 on one run: it returned, every line passes the validator, no reader failed, no item was refused."""
    if run.error is not None:
        return [f"write_scan raised {run.error}"]
    problems = [f"line {n}: {p}" for n, line in enumerate(run.lines) for p in validate_line(json.dumps(line))]
    if not run.lines:
        return ["the record file is empty"]
    readers = run.lines[0].get("scan_coverage", {}).get("readers", {})
    problems += [f"reader {name} failed" for name, state in readers.items() if state.get("state") == "failed"]
    if run.lines[0].get("item_refused"):
        problems.append(f"items refused: {run.lines[0]['item_refused']}")
    return problems


def _without_evidence(node: object) -> object:
    if isinstance(node, dict):
        return {key: _without_evidence(value) for key, value in node.items() if key != "evidence"}
    return [_without_evidence(value) for value in node] if isinstance(node, list) else node


def answers(lines: list[dict]) -> dict[str, object]:
    """Every outermost answer object of a record, by line and field path, without its evidence."""
    found: dict[str, object] = {}

    def walk(node: object, path: str) -> None:
        if isinstance(node, dict):
            if "strength" in node:
                found[path] = _without_evidence(node)
                return
            for key, value in node.items():
                walk(value, f"{path}.{key}")
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, f"{path}[{index}]")

    for line in lines:
        walk(line, line.get("ai_agent", {}).get("uid", "scan"))
    return found


def _recorded(seed: object, hostile: object) -> bool:
    """Whether a changed part of an answer records its gap: it is an answer object that is unknown with a reason or
    partial, or it has the seed's shape and each part of it that changed does so in turn."""
    if hostile == seed:
        return True
    if isinstance(hostile, dict) and "strength" in hostile:
        if hostile["strength"] == "unknown":
            return bool(hostile.get("reason"))
        if hostile.get("coverage") == "partial":
            return True
    if isinstance(hostile, dict) and isinstance(seed, dict) and hostile.keys() <= seed.keys():
        # A part derived from an answer may be left out once that answer is unknown: the unknown beside it is the
        # record of the gap. Nothing else may go missing.
        now_unknown = any(
            isinstance(value, dict) and value.get("strength") == "unknown" and value != seed[key]
            for key, value in hostile.items()
        )
        if hostile.keys() == seed.keys() or now_unknown:
            return all(_recorded(seed[key], value) for key, value in hostile.items())
    if isinstance(hostile, list) and isinstance(seed, list) and len(hostile) == len(seed):
        return all(_recorded(old, new) for old, new in zip(seed, hostile, strict=True))
    return False


def gap_problems(seed: dict[str, object], hostile: dict[str, object], absent: dict[str, object] | None) -> list[str]:
    """Check 2: each hostile answer equals the seed's, or is unknown with a reason, or is partial, or differs only
    in parts that are themselves such answers; in the vanishing-file run it may also be the answer the record format
    gives when the file is absent. A product whose line is gone must be an open gap of not_installed."""
    problems = []
    absence = hostile.get("scan.not_installed")
    absence = absence if isinstance(absence, dict) else {}
    settled = absence.get("value") if isinstance(absence.get("value"), list) else []
    open_gap = absence.get("strength") == "unknown" or absence.get("coverage") == "partial"
    lines = {path.split(".", 1)[0] for path in hostile}
    reported: set[str] = set()
    gone_when_absent = (
        set()
        if absent is None
        else {path.split(".", 1)[0] for path in seed} - {path.split(".", 1)[0] for path in absent}
    )
    for path in sorted(seed.keys() | hostile.keys()):
        answer = hostile.get(path)
        uid = path.split(".", 1)[0]
        if uid not in lines:
            # Discovery could not settle the install, so the product has no line: that is recorded only when the
            # scan record's not_installed answer is unknown or partial and does not list the product as absent.
            if uid not in reported and uid not in gone_when_absent and (not open_gap or uid in settled):
                problems.append(f"{uid}: the line is gone and not_installed does not record the gap")
            reported.add(uid)
            continue
        if absent is not None and (answer == absent.get(path) or (path not in absent and answer is None)):
            continue
        if path.endswith(".run.instances") and _version_gap(hostile.get(f"{uid}.install.versions_on_disk")):
            # A session names its version only when the copy's version was read; the install answer holds the gap.
            answer, kept = _without_version(answer), _without_version(seed.get(path))
            if answer == kept:
                continue
        if answer is None:
            problems.append(f"{path}: the answer is gone")
        elif not _recorded(seed.get(path), answer):
            unknown = isinstance(answer, dict) and answer.get("strength") == "unknown"
            problems.append(f"{path}: " + ("unknown without a reason" if unknown else _DIFFERENT))
    return problems


_DIFFERENT = "a different known answer with complete coverage"


def _version_gap(versions: object) -> bool:
    return isinstance(versions, dict) and (
        versions.get("strength") == "unknown" or versions.get("coverage") == "partial"
    )


def _without_version(answer: object) -> object:
    if not isinstance(answer, dict) or not isinstance(answer.get("value"), list):
        return answer
    sessions = [{k: v for k, v in s.items() if k != "version"} if isinstance(s, dict) else s for s in answer["value"]]
    return {**answer, "value": sessions}


def strings(node: object, path: str = "") -> Iterator[tuple[str, str]]:
    """Every key and string value of a JSON document with its field path, list positions written []."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield f"{path}.{key}" if path else str(key), str(key)
            yield from strings(value, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        for value in node:
            yield from strings(value, f"{path}[]")
    elif isinstance(node, str):
        yield path, node

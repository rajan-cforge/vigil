from __future__ import annotations

import ctypes
import json
import struct

import pytest

from tests.record.spec import example
from vigil.record import validate_line
from vigil.runstate import MatchedProcess, RunState, exposure

_FIELD = "exposure.listening"


def _running(*processes: MatchedProcess, count_reason: str | None = None) -> RunState:
    return RunState("running", "exact", ("process-table",), processes=processes, count_reason=count_reason)


def _match(pid: int = 31, *, via="exe", started_at: int | None = 200) -> MatchedProcess:
    return MatchedProcess(pid, via, "likely" if via == "parent" else "exact", started_at)


def _socket(port: int, address: bytes, *, family=2, state=1, protocol=6, kind=2) -> bytes:
    data = bytearray(792)
    struct.pack_into("=ii", data, 180, protocol, family)
    struct.pack_into("=i", data, 256, kind)
    struct.pack_into(">H", data, 268, port)
    struct.pack_into("=i", data, 344, state)
    offset = 324 if family == 2 else 312
    data[offset : offset + len(address)] = address
    return bytes(data)


def _fds(*rows: tuple[int, int]) -> bytes:
    return b"".join(struct.pack("=iI", *row) for row in rows)


def _api(monkeypatch, *, table: bytes | None, sockets=None, starts=(200, 200), saturated=False):
    sockets = sockets or {}
    starts = iter(starts)
    calls = []

    def pid_info(pid, flavor, arg, out, size):
        calls.append((pid, flavor))
        assert arg == 0
        if flavor == 3:
            assert size == 136
            struct.pack_into("=Q", out, 120, next(starts))
            return size
        assert flavor == 1
        if table is None:
            ctypes.set_errno(13)
            return 0
        if saturated:
            return size
        out[: len(table)] = table
        return len(table)

    def fd_info(pid, fd, flavor, out, size):
        calls.append((pid, fd, flavor))
        assert flavor == 3 and size == 792
        result = sockets[fd]
        out[: len(result)] = result
        return len(result)

    monkeypatch.setattr(exposure, "_load_socket_api", lambda: (pid_info, fd_info))
    return calls


def _answers(state: RunState):
    return exposure.listening_answers(state)[_FIELD]


@pytest.mark.happy
def test_listening_answers_reads_only_tcp_listeners_from_matched_process(monkeypatch):
    calls = _api(
        monkeypatch,
        table=_fds((3, 1), (4, 2), (5, 2), (6, 2), (7, 2), (8, 2), (9, 2)),
        sockets={
            4: _socket(8000, bytes(4)),
            5: _socket(9999, b"\x7f\x00\x00\x02"),
            6: _socket(8000, bytes(16), family=30),
            7: _socket(9999, bytes(15) + b"\x01", family=30),
            8: _socket(8888, bytes(4), state=4),
            9: _socket(6666, bytes(4), protocol=17, kind=1),
        },
    )

    assert _answers(_running(_match())) == {
        "value": [
            {"port": 8000, "bound": "every-interface", "owner": "agent"},
            {"port": 9999, "bound": "this-machine-only", "owner": "agent"},
        ],
        "strength": "exact",
        "basis": ["socket-table"],
        "coverage": "complete",
    }
    assert calls == [(31, 3), (31, 1), *((31, fd, 3) for fd in range(4, 10)), (31, 3)]


@pytest.mark.happy
def test_listening_answers_reports_no_listeners_after_empty_fd_snapshot(monkeypatch):
    _api(monkeypatch, table=b"")
    answer = _answers(_running(_match()))
    assert answer["value"] == []
    assert answer["coverage"] == "complete"


@pytest.mark.happy
def test_listening_answers_reports_empty_when_agent_is_not_running(monkeypatch):
    def blocked():
        pytest.fail("libproc called without a running agent")

    monkeypatch.setattr(exposure, "_load_socket_api", blocked)
    answer = _answers(RunState("not-running", "exact", ("process-table",), processes=()))
    assert answer["value"] == []
    assert answer["coverage"] == "complete"


@pytest.mark.unhappy
@pytest.mark.parametrize("table", [None, b"short"])
def test_listening_answers_leaves_unavailable_or_malformed_fd_table_unknown(monkeypatch, table):
    _api(monkeypatch, table=table)
    assert _answers(_running(_match())) == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
@pytest.mark.parametrize("starts", [(201,), (200, 201)])
def test_listening_answers_drops_results_when_a_pid_is_reused(monkeypatch, starts):
    _api(monkeypatch, table=_fds((4, 2)), sockets={4: _socket(8000, bytes(4))}, starts=starts)
    assert _answers(_running(_match())) == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.unhappy
def test_listening_answers_records_partial_coverage_for_unreadable_and_unattributed_sockets(monkeypatch):
    _api(
        monkeypatch,
        table=_fds((4, 2), (5, 2), (6, 2)),
        sockets={
            4: _socket(8000, bytes(4)),
            5: b"short",
            6: _socket(9999, b"\xc0\x00\x02\x01"),
        },
    )
    assert _answers(_running(_match(), _match(32, started_at=None), count_reason="not-looked-at")) == {
        "value": [
            {"port": 8000, "bound": "every-interface", "owner": "agent"},
            {"port": 9999, "bound": "network-address", "owner": "agent"},
        ],
        "strength": "exact",
        "basis": ["socket-table"],
        "coverage": "partial",
        "missing": ["not-looked-at", "unreadable"],
    }


@pytest.mark.happy
def test_snapshot_listeners_retains_owning_pid_and_specific_address_scope(monkeypatch):
    _api(
        monkeypatch,
        table=_fds((4, 2)),
        sockets={4: _socket(8123, b"\xc0\x00\x02\x01")},
        starts=(200, 200, 200, 200),
    )
    snapshot = exposure.snapshot_listeners(_running(_match(31), _match(32)))

    assert snapshot.listeners == (
        exposure.Listener(31, 8123, "specific-address"),
        exposure.Listener(32, 8123, "specific-address"),
    )
    assert snapshot.missing == ()


@pytest.mark.unhappy
def test_snapshot_listeners_keeps_unidentified_and_saturated_processes_unknown(monkeypatch):
    calls = _api(monkeypatch, table=b"", saturated=True, starts=(200,))

    snapshot = exposure.snapshot_listeners(_running(_match(), _match(32, started_at=None)))

    assert snapshot.listeners is None
    assert set(snapshot.missing) == {"unreadable", "not-looked-at"}
    assert calls == [(31, 3), (31, 1)]


@pytest.mark.happy
def test_snapshot_listeners_exposes_Listener_and_ListenerSnapshot_types(monkeypatch):
    _api(monkeypatch, table=_fds((4, 2)), sockets={4: _socket(80, bytes(4))})
    snapshot = exposure.snapshot_listeners(_running(_match()))
    assert isinstance(snapshot, exposure.ListenerSnapshot)
    assert snapshot.listeners == (exposure.Listener(31, 80, "every-interface"),)


@pytest.mark.happy
def test_listening_answers_uses_mocked_libproc_signatures(monkeypatch):
    from types import SimpleNamespace

    def pid_info(pid, flavor, arg, out, size):
        assert pid == 31 and arg == 0 and size in (136, 65536)
        assert pid_info.restype is ctypes.c_int
        assert pid_info.argtypes == (ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int)
        data = bytearray(136)
        struct.pack_into("=Q", data, 120, 200)
        data = data if flavor == 3 else _fds((4, 2))
        out[: len(data)] = bytes(data)
        return len(data)

    def fd_info(pid, fd, flavor, out, size):
        assert (pid, fd, flavor, size) == (31, 4, 3, 792)
        data = _socket(8080, b"\0" * 10 + b"\xff\xff\x7f\0\0\x01", family=30)
        assert fd_info.restype is ctypes.c_int
        assert fd_info.argtypes == (ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int)
        out[:] = data
        return size

    def load(path, *, use_errno):
        assert path.endswith("/libproc.dylib") and use_errno
        return SimpleNamespace(proc_pidinfo=pid_info, proc_pidfdinfo=fd_info)

    monkeypatch.setattr(ctypes, "CDLL", load)
    assert _answers(_running(_match()))["value"] == [
        {"port": 8080, "bound": "this-machine-only", "owner": "agent"},
    ]


@pytest.mark.unhappy
def test_snapshot_listeners_marks_missing_library_and_inherits_unknown_state(monkeypatch):
    def blocked():
        raise OSError

    monkeypatch.setattr(exposure, "_load_socket_api", blocked)
    unknown = RunState("unknown", "unknown", ("process-table",), reason="not-looked-at")
    assert exposure.snapshot_listeners(unknown) == exposure.ListenerSnapshot(None, ("not-looked-at",))
    assert exposure.snapshot_listeners(_running(_match())) == exposure.ListenerSnapshot(None, ("unreadable",))


@pytest.mark.unhappy
def test_snapshot_listeners_reports_invalid_Listener_rows_in_ListenerSnapshot(monkeypatch):
    _api(
        monkeypatch,
        table=_fds((-1, 2), (4, 2), (5, 2), (0, 2)),
        sockets={4: _socket(0, bytes(4)), 5: _socket(80, bytes(4), kind=1), 0: _socket(54000, bytes(4))},
    )
    assert exposure.snapshot_listeners(_running(_match())) == exposure.ListenerSnapshot(
        (exposure.Listener(31, 54000, "every-interface"),), ("unreadable",)
    )


@pytest.mark.unhappy
def test_listening_answers_preserves_the_reason_for_unattributed_processes(monkeypatch):
    _api(monkeypatch, table=b"")
    state = RunState("unknown", "unknown", ("process-table",), reason="cannot-be-known-from-disk")
    assert _answers(state) == {"value": None, "strength": "unknown", "reason": "cannot-be-known-from-disk"}


@pytest.mark.unhappy
def test_listening_answers_prefers_read_failure_over_an_unattributed_process(monkeypatch):
    _api(monkeypatch, table=None, starts=(200,))
    state = _running(_match(), count_reason="cannot-be-known-from-disk")
    assert _answers(state) == {"value": None, "strength": "unknown", "reason": "unreadable"}


@pytest.mark.happy
def test_listening_answers_marks_parent_matched_tool_servers_likely(monkeypatch):
    _api(
        monkeypatch,
        table=_fds((4, 2)),
        sockets={4: _socket(8123, bytes(4))},
        starts=(200, 200, 200, 200),
    )
    assert _answers(_running(_match(31), _match(32, via="parent"))) == {
        "value": [
            {
                "port": 8123,
                "bound": "every-interface",
                "owner": "agent",
                "strength": "exact",
                "basis": ["socket-table"],
            },
            {
                "port": 8123,
                "bound": "every-interface",
                "owner": "tool-server",
                "strength": "likely",
                "basis": ["socket-table"],
            },
        ],
        "strength": "likely",
        "basis": ["socket-table"],
        "coverage": "complete",
    }


@pytest.mark.happy
@pytest.mark.parametrize(
    ("family", "local"),
    [(2, b"\xc0\x00\x02\x01"), (30, b"\x20\x01\x0d\xb8" + bytes(11) + b"\x01")],
)
def test_listening_answers_writes_network_address_without_local_or_peer_values(monkeypatch, family, local):
    synthetic = bytearray(_socket(8123, local, family=family))
    # XNU includes foreign port and address fields in the raw socket structure.
    struct.pack_into(">H", synthetic, 264, 46000)
    synthetic[296:312] = b"\x20\x01\x0d\xb8" + bytes(11) + b"\x02"
    _api(monkeypatch, table=_fds((4, 2)), sockets={4: bytes(synthetic)})

    answer = _answers(_running(_match()))
    assert answer == {
        "value": [{"port": 8123, "bound": "network-address", "owner": "agent"}],
        "strength": "exact",
        "basis": ["socket-table"],
        "coverage": "complete",
    }
    item = example(1)
    item["exposure"]["listening"] = answer
    assert validate_line(json.dumps(item), known_server_names={"browser-driver"}) == []

"""Bounded macOS listener evidence from libproc, for matched processes only."""

from __future__ import annotations

import ctypes
import ipaddress
import struct
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from vigil.runstate import MatchedProcess, RunState

Scope = Literal["every-interface", "this-machine-only", "specific-address"]
_Owner = Literal["agent", "tool-server"]
_SocketCall = Callable[[int, int, int, bytearray, int], int]
_FIELD = "exposure.listening"

# Darwin LP64 layouts from sys/proc_info.h. Socket metadata offsets are within socket_fdinfo.
_LIST_FDS = 1
_BSD_INFO = 3
_SOCKET_FD_INFO = 3
_BSD_SIZE = 136
_START_SECONDS = 120
_FD = struct.Struct("=iI")
_FD_SOCKET = 2
_FD_LIMIT = 8192
_SOCKET_SIZE = 792
_PROTOCOL_AND_FAMILY = 180
_SOCKET_KIND = 256
_LOCAL_PORT = 268
_LOCAL_IPV6 = 312
_LOCAL_IPV4 = 324
_TCP_STATE = 344
_TCP_SOCKET_KIND = 2
_TCP = 6
_LISTEN = 1
_INET = 2
_INET6 = 30


@dataclass(frozen=True)
class Listener:
    """A matched process's listening port and local address scope."""

    pid: int
    port: int
    scope: Scope
    owner: _Owner = "agent"


@dataclass(frozen=True)
class ListenerSnapshot:
    """Listener evidence for one agent, with reasons for any missing observations."""

    listeners: tuple[Listener, ...] | None
    missing: tuple[str, ...] = ()


def _load_socket_api() -> tuple[_SocketCall, _SocketCall]:
    library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    pid_info = library.proc_pidinfo
    fd_info = library.proc_pidfdinfo
    pid_info.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int)
    fd_info.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int)
    pid_info.restype = fd_info.restype = ctypes.c_int

    def call_pid(pid: int, flavor: int, arg: int, buf: bytearray, size: int) -> int:
        return pid_info(pid, flavor, arg, (ctypes.c_char * size).from_buffer(buf), size)

    def call_fd(pid: int, fd: int, flavor: int, buf: bytearray, size: int) -> int:
        return fd_info(pid, fd, flavor, (ctypes.c_char * size).from_buffer(buf), size)

    return call_pid, call_fd


def _same_process(proc: MatchedProcess, pid_info: _SocketCall) -> bool:
    if proc.started_at is None:
        return False
    data = bytearray(_BSD_SIZE)
    return (
        pid_info(proc.pid, _BSD_INFO, 0, data, len(data)) == len(data)
        and struct.unpack_from("=Q", data, _START_SECONDS)[0] == proc.started_at
    )


def _listener(process: MatchedProcess, data: bytearray) -> Listener | None:
    protocol, family = struct.unpack_from("=ii", data, _PROTOCOL_AND_FAMILY)
    if protocol != _TCP or family not in (_INET, _INET6):
        return None
    if struct.unpack_from("=i", data, _SOCKET_KIND)[0] != _TCP_SOCKET_KIND:
        raise ValueError("unexpected TCP socket layout")
    if struct.unpack_from("=i", data, _TCP_STATE)[0] != _LISTEN:
        return None
    port = struct.unpack_from(">H", data, _LOCAL_PORT)[0]
    if not port:
        raise ValueError("invalid listening port")
    start, size = (_LOCAL_IPV4, 4) if family == _INET else (_LOCAL_IPV6, 16)
    address = ipaddress.ip_address(bytes(data[start : start + size]))
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    scope: Scope
    if address.is_unspecified:
        scope = "every-interface"
    elif address.is_loopback:
        scope = "this-machine-only"
    else:
        scope = "specific-address"
    owner = "tool-server" if process.via == "parent" else "agent"
    return Listener(process.pid, port, scope, owner)


def _read_process(proc: MatchedProcess, pid_info: _SocketCall, fd_info: _SocketCall) -> ListenerSnapshot:
    if not _same_process(proc, pid_info):
        return ListenerSnapshot(None, ("unreadable",))
    table = bytearray(_FD.size * _FD_LIMIT)
    ctypes.set_errno(0)
    size = pid_info(proc.pid, _LIST_FDS, 0, table, len(table))
    if size < 0 or size > len(table) or size % _FD.size or (size == 0 and ctypes.get_errno()):
        return ListenerSnapshot(None, ("unreadable",))
    if size == len(table):
        return ListenerSnapshot(None, ("not-looked-at",))

    listeners: list[Listener] = []
    failed = False
    for fd, kind in _FD.iter_unpack(memoryview(table)[:size]):
        if kind != _FD_SOCKET:
            continue
        data = bytearray(_SOCKET_SIZE)
        if fd < 0 or fd_info(proc.pid, fd, _SOCKET_FD_INFO, data, len(data)) != len(data):
            failed = True
            continue
        try:
            result = _listener(proc, data)
        except ValueError:
            failed = True
            continue
        if result is not None:
            listeners.append(result)
    if not _same_process(proc, pid_info):
        return ListenerSnapshot(None, ("unreadable",))
    return ListenerSnapshot(tuple(listeners), ("unreadable",) if failed else ())


def snapshot_listeners(state: RunState) -> ListenerSnapshot:
    """Collect local listening port, scope and owning PID without retaining peer data."""
    if state.state == "unknown":
        return ListenerSnapshot(None, (state.reason or "unreadable",))
    if state.state == "not-running":
        return ListenerSnapshot(())
    try:
        pid_info, fd_info = _load_socket_api()
    except (OSError, AttributeError):
        return ListenerSnapshot(None, ("unreadable",))

    missing = {state.count_reason} if state.count_reason is not None else set()
    listeners: list[Listener] = []
    inspected = False
    for process in state.processes or ():
        snapshot = _read_process(process, pid_info, fd_info)
        missing.update(snapshot.missing)
        if snapshot.listeners is not None:
            inspected = True
            listeners.extend(snapshot.listeners)
    return ListenerSnapshot(tuple(listeners) if inspected else None, tuple(sorted(missing)))


def listening_answers(state: RunState) -> dict[str, dict[str, object]]:
    """Project an agent's listening sockets into the current record vocabulary."""
    snapshot = snapshot_listeners(state)
    missing = set(snapshot.missing)
    if snapshot.listeners is None:
        reason = "unreadable" if "unreadable" in missing else next(iter(snapshot.missing), "not-looked-at")
        return {_FIELD: {"value": None, "strength": "unknown", "reason": reason}}
    bindings: set[tuple[int, Scope, _Owner]] = set()
    for listener in snapshot.listeners:
        if listener.scope == "specific-address":
            # Record v1 has no value for a listener bound to a specific non-loopback address.
            missing.add("cannot-be-known-from-disk")
        else:
            bindings.add((listener.port, listener.scope, listener.owner))
    owners = {owner for _, _, owner in bindings}
    basis = ["socket-table"]
    value = []
    for port, scope, owner in sorted(bindings):
        part: dict[str, object] = {"port": port, "bound": scope, "owner": owner}
        if len(owners) > 1:
            part.update(strength="likely" if owner == "tool-server" else "exact", basis=basis)
        value.append(part)
    answer: dict[str, object] = {
        "value": value,
        "strength": "likely" if "tool-server" in owners else "exact",
        "basis": basis,
        "coverage": "partial" if missing else "complete",
    }
    if missing:
        answer["missing"] = sorted(missing)
    return {_FIELD: answer}

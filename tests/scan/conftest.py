"""Scan tests never read a real process's sockets: the socket layer is stubbed to find no listener unless a test
says otherwise, and the raw socket calls fail the test if anything reaches them."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _no_real_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    from vigil.runstate import exposure

    def refused() -> None:
        raise AssertionError("a scan test reached the real socket table")

    monkeypatch.setattr(exposure, "_load_socket_api", refused)
    monkeypatch.setattr(exposure, "snapshot_listeners", lambda _state: exposure.ListenerSnapshot(()))

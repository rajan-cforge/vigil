from __future__ import annotations

import base64
import os
from contextlib import contextmanager
from pathlib import Path

import pytest

from vigil.readers.credentials.ssh import read_ssh_credentials_in_reach

_FIELD = "credentials.in_reach"
_BEGIN = b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
_MAGIC = b"openssh-key-v1\0"


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def _key(path: Path, cipher: bytes, *, wrap: int = 19, newline: bytes = b"\n") -> int:
    header = _MAGIC + len(cipher).to_bytes(4, "big") + cipher
    # Construct the fixture body at runtime. It contains no key material.
    kdf = b"none" if cipher == b"none" else b"bcrypt"
    body = len(kdf).to_bytes(4, "big") + kdf + bytes(range(256))
    data = base64.b64encode(header + body)
    protected = (len(header) * 8 + 5) // 6
    wraps_before = (protected - 1) // wrap
    path.write_bytes(_BEGIN + newline.join(data[i : i + wrap] for i in range(0, len(data), wrap)))
    return len(_BEGIN) + protected + wraps_before * len(newline)


def _guard_reads(monkeypatch: pytest.MonkeyPatch, limit: int) -> None:
    open_fd = os.fdopen

    class GuardedFile:
        def __init__(self, source):
            self.source = source

        def read(self, length):
            assert length == 1
            assert self.source.tell() + length <= limit
            return self.source.read(length)

    @contextmanager
    def guarded(fd, mode, buffering=-1):
        assert buffering == 0
        with open_fd(fd, mode, buffering=buffering) as source:
            yield GuardedFile(source)

    monkeypatch.setattr(os, "fdopen", guarded)


@pytest.mark.happy
@pytest.mark.parametrize(
    "cipher",
    [b"none", b"3des-cbc", b"aes256-ctr", b"aes128-gcm@openssh.com", b"chacha20-poly1305@openssh.com"],
)
def test_read_ssh_credentials_in_reach_only_reads_header(tmp_path, monkeypatch, cipher):
    path = tmp_path / "invented-key"
    limit = _key(path, cipher)
    _guard_reads(monkeypatch, limit)

    assert read_ssh_credentials_in_reach((path,)) == {
        _FIELD: {
            "value": [
                {
                    "kind": "ssh-private-key",
                    "count": 1,
                    "protection": "no-passphrase" if cipher == b"none" else "passphrase",
                    "loaded_in_agent": _unknown("cannot-be-known-from-disk"),
                }
            ],
            "strength": "exact",
            "basis": ["file-metadata"],
            "coverage": "partial",
            "missing": ["no-reader"],
        }
    }


@pytest.mark.happy
def test_read_ssh_credentials_in_reach_deduplicates_by_inode_and_reports_absence(tmp_path):
    path = tmp_path / "invented-key"
    _key(path, b"none")
    alias = tmp_path / "invented-alias"
    alias.hardlink_to(path)
    other_key = tmp_path / "invented-separate-key"
    _key(other_key, b"none", newline=b"\r\n")

    answer = read_ssh_credentials_in_reach((path, alias, other_key, tmp_path / "absent"))[_FIELD]

    assert len(answer["value"]) == 1
    assert answer["value"][0]["count"] == 2
    assert answer["missing"] == ["no-reader"]


@pytest.mark.unhappy
@pytest.mark.parametrize(
    "case", ["empty", "opaque", "truncated", "bad-length", "newline-limit", "directory", "fifo", "relative"]
)
def test_read_ssh_credentials_in_reach_reports_malformed_or_unreadable_inputs(tmp_path, case):
    path = tmp_path / "invented-key"
    if case == "directory":
        path.mkdir()
    elif case == "fifo":
        os.mkfifo(path)
    elif case == "relative":
        path = Path("invented-relative-key")
    else:
        data = {
            "empty": b"",
            "opaque": b"opaque fixture format",
            "truncated": _BEGIN + b"b3B",
            "bad-length": _BEGIN + base64.b64encode(_MAGIC + b"\xff" * 4),
            "newline-limit": _BEGIN + b"\n" * 300,
        }
        path.write_bytes(data[case])

    assert read_ssh_credentials_in_reach((path,)) == {_FIELD: _unknown("unreadable")}


@pytest.mark.unhappy
def test_read_ssh_credentials_in_reach_leaves_unprovided_paths_unknown():
    assert read_ssh_credentials_in_reach(None) == {_FIELD: _unknown("not-looked-at")}


@pytest.mark.happy
def test_read_ssh_credentials_in_reach_reports_empty_inventory_for_no_candidates():
    answer = read_ssh_credentials_in_reach(())[_FIELD]
    assert answer["value"] == []
    assert answer["missing"] == ["no-reader"]


@pytest.mark.unhappy
def test_read_ssh_credentials_in_reach_leaves_symlink_only_inventory_unknown(tmp_path):
    path = tmp_path / "invented-link"
    path.symlink_to(tmp_path / "invented-target")

    assert read_ssh_credentials_in_reach((path,)) == {_FIELD: _unknown("not-looked-at")}


@pytest.mark.unhappy
@pytest.mark.parametrize("cipher", [b"nonx", b"aes256-ctx"])
def test_read_ssh_credentials_in_reach_rejects_near_matches_at_the_boundary(tmp_path, monkeypatch, cipher):
    path = tmp_path / "invented-key"
    limit = _key(path, cipher)
    _guard_reads(monkeypatch, limit)

    assert read_ssh_credentials_in_reach((path,)) == {_FIELD: _unknown("unreadable")}


@pytest.mark.unhappy
def test_read_ssh_credentials_in_reach_preserves_known_key_after_a_gap(tmp_path):
    path = tmp_path / "invented-key"
    _key(path, b"none")
    broken = tmp_path / "invented-broken"
    broken.write_bytes(b"invalid fixture")
    link = tmp_path / "invented-link"
    link.symlink_to(path)

    answer = read_ssh_credentials_in_reach((broken, link, tmp_path / "absent", path))[_FIELD]

    assert answer["missing"] == ["no-reader", "not-looked-at", "unreadable"]
    assert answer["value"][0]["count"] == 1


@pytest.mark.unhappy
def test_read_ssh_credentials_in_reach_does_not_open_a_file_in_a_linked_directory(tmp_path):
    target = tmp_path / "invented-directory"
    target.mkdir()
    _key(target / "invented-key", b"none")
    alias = tmp_path / "invented-directory-link"
    alias.symlink_to(target, target_is_directory=True)

    answer = read_ssh_credentials_in_reach((alias / "invented-key",))[_FIELD]

    assert answer["value"] is None
    assert answer["strength"] == "unknown"


@pytest.mark.happy
def test_read_ssh_credentials_in_reach_real_scan_shape_skips_nonkeys(tmp_path, monkeypatch):
    import os

    from vigil.readers.credentials import ssh

    folder = tmp_path / ".ssh"
    folder.mkdir()
    names = ("config", "known_hosts", "id_fixture.pub", "allowed_signers")
    for name in names:
        (folder / name).write_text("invented fixture")
    (folder / "control").mkdir()
    real_open = os.open

    def guarded(path, *args, **kwargs):
        if path in names:
            pytest.fail("SSH administrative or public-key file was opened")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(ssh.os, "open", guarded)
    answer = read_ssh_credentials_in_reach(tuple(folder / name for name in names))[_FIELD]
    assert answer["value"] == []
    assert answer["missing"] == ["no-reader"]

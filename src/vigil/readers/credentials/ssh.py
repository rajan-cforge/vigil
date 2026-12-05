"""Classify OpenSSH key protection using only the unencrypted header."""

from __future__ import annotations

import base64
import errno
import os
import stat
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

_BEGIN = b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
_MAGIC = b"openssh-key-v1\0"
_MAX_ARMORED_HEADER_BYTES = 256
_FIELD = "credentials.in_reach"
_NON_KEYS = frozenset(
    {"config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", "allowed_signers"}
)

# Claims A15, OpenSSH PROTOCOL.key and the cipher table in cipher.c.
_CIPHERS = (
    b"none",
    b"3des-cbc",
    b"aes128-cbc",
    b"aes192-cbc",
    b"aes256-cbc",
    b"aes128-ctr",
    b"aes192-ctr",
    b"aes256-ctr",
    b"aes128-gcm@openssh.com",
    b"aes256-gcm@openssh.com",
    b"chacha20-poly1305@openssh.com",
)


def _cipher_prefix(cipher: bytes) -> bytes:
    header = _MAGIC + len(cipher).to_bytes(4, "big") + cipher
    # A final sextet can include zero high bits of the next field, the KDF-name length.
    encoded_length = (len(header) * 8 + 5) // 6
    return base64.b64encode(header + b"\x00")[:encoded_length]


def _protection(source: BinaryIO) -> str:
    for expected in _BEGIN:
        if source.read(1) != bytes((expected,)):
            raise ValueError("unrecognised OpenSSH armour")

    candidates = {_cipher_prefix(cipher): "no-passphrase" if cipher == b"none" else "passphrase" for cipher in _CIPHERS}
    position = 0
    for _ in range(_MAX_ARMORED_HEADER_BYTES):
        character = source.read(1)
        if character in (b"\r", b"\n"):
            continue
        candidates = {
            prefix: protection
            for prefix, protection in candidates.items()
            if prefix[position : position + 1] == character
        }
        if not candidates or not character:
            break
        position += 1
        for prefix, protection in candidates.items():
            if position == len(prefix):
                return protection
    raise ValueError("invalid or unsupported OpenSSH cipher header")


def _observe(path: Path) -> tuple[tuple[int, int, str] | None, str | None]:
    if not path.is_absolute():
        return None, "unreadable"
    try:
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(descriptor, "rb", buffering=0) as source:
                metadata = os.fstat(descriptor)
                if not stat.S_ISREG(metadata.st_mode):
                    return None, "unreadable"
                return (metadata.st_dev, metadata.st_ino, _protection(source)), None
        finally:
            os.close(parent)
    except FileNotFoundError:
        return None, None
    except OSError as error:
        return None, "not-looked-at" if error.errno == errno.ELOOP else "unreadable"
    except ValueError:
        return None, "unreadable"


def _unknown(reason: str) -> dict[str, object]:
    return {"value": None, "strength": "unknown", "reason": reason}


def read_ssh_credentials_in_reach(paths: Sequence[Path] | None) -> dict[str, dict[str, object]]:
    """Count supplied OpenSSH files by header protection and leave SSH agent state unknown."""
    if paths is None:
        return {_FIELD: _unknown("not-looked-at")}
    inspected = not paths
    missing = {"no-reader"}
    seen: set[tuple[int, int]] = set()
    counts: Counter[str] = Counter()
    for path in paths:
        if path.name in _NON_KEYS or path.suffix.lower() == ".pub":
            inspected = True
            continue
        observation, reason = _observe(path)
        if reason is not None:
            missing.add(reason)
            continue
        inspected = True
        if observation is None:
            continue
        device, inode, protection = observation
        identity = (device, inode)
        if identity not in seen:
            seen.add(identity)
            counts[protection] += 1

    if not inspected:
        return {_FIELD: _unknown("unreadable" if "unreadable" in missing else "not-looked-at")}

    return {
        _FIELD: {
            "value": [
                {
                    "kind": "ssh-private-key",
                    "count": count,
                    "protection": protection,
                    "loaded_in_agent": _unknown("cannot-be-known-from-disk"),
                }
                for protection, count in sorted(counts.items())
            ],
            "strength": "exact",
            "basis": ["file-metadata"],
            "coverage": "partial",
            "missing": sorted(missing),
        }
    }

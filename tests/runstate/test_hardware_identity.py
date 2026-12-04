from __future__ import annotations

import subprocess

import pytest

import vigil.runstate as runstate

_UUID = "12345678-abcd-4000-9234-000000000000"
_SERIAL = "FIXTURE0123"
_UUID_LINE = f'    "IOPlatformUUID" = "{_UUID}"\n'.encode()
_SERIAL_LINE = f'    "IOPlatformSerialNumber" = "{_SERIAL}"\n'.encode()
_COMMAND = ["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"]


@pytest.mark.happy
@pytest.mark.parametrize("pad_to_limit", [False, True])
def test_read_hardware_identity_runs_one_fixed_command_and_keeps_two_fields(monkeypatch, capsys, pad_to_limit):
    def fake_run(argv, **kwargs):
        assert type(argv) is list and argv == _COMMAND
        assert kwargs["timeout"] == 5
        assert kwargs.get("shell", False) is False
        assert kwargs["stdout"] == subprocess.PIPE
        assert kwargs["stderr"] == subprocess.DEVNULL
        assert kwargs["env"] == {"LC_ALL": "C"}
        sample = (
            b"+-o FixturePlatform  <class IOPlatformExpertDevice>\n  {\n"
            b'    "OtherProperty" = "fixture-private"\n'
            b'    "OtherIOPlatformUUID" = "ignored"\n' + _SERIAL_LINE + _UUID_LINE + b"  }\n"
        )
        if pad_to_limit:
            sample = sample.ljust(128 * 1024, b" ")
        return subprocess.CompletedProcess(argv, 0, sample)

    monkeypatch.setattr(runstate.subprocess, "run", fake_run)
    result = runstate.read_hardware_identity()

    assert result.hardware_uuid == _UUID
    assert result.serial_number == _SERIAL
    assert result.reason is None
    assert vars(result) == {"hardware_uuid": _UUID, "serial_number": _SERIAL, "reason": None}
    assert _UUID not in repr(result) and _SERIAL not in repr(result)
    assert capsys.readouterr() == ("", "")


@pytest.mark.unhappy
@pytest.mark.parametrize(
    ("output", "hardware_uuid", "serial"),
    [
        (b"", None, None),
        (b'    "OtherIOPlatformUUID" = "invented"\n', None, None),
        (_UUID_LINE, _UUID, None),
        (_SERIAL_LINE, None, _SERIAL),
        (_SERIAL_LINE + b'    "IOPlatformUUID" = "fixture-unknown"\n', None, _SERIAL),
        (_UUID_LINE + b'    "IOPlatformSerialNumber" = ["invalid"]\n', _UUID, None),
        (_UUID_LINE + b'    "IOPlatformSerialNumber" = "\xff"\n', _UUID, None),
        (_UUID_LINE + b'    "IOPlatformSerialNumber" = ""\n', _UUID, None),
        (_UUID_LINE + _SERIAL_LINE + _UUID_LINE, None, _SERIAL),
        (_UUID_LINE + _SERIAL_LINE + _SERIAL_LINE, _UUID, None),
        (_UUID_LINE + _SERIAL_LINE + b" " * (128 * 1024), None, None),
    ],
)
def test_read_hardware_identity_marks_missing_duplicate_or_invalid_properties(
    monkeypatch, output, hardware_uuid, serial
):
    monkeypatch.setattr(runstate, "_read_output", lambda _argv, **_kwargs: output)
    result = runstate.read_hardware_identity()

    assert (result.hardware_uuid, result.serial_number, result.reason) == (hardware_uuid, serial, "unreadable")


@pytest.mark.unhappy
@pytest.mark.parametrize("failure", ["missing", "timeout", "nonzero"])
def test_read_hardware_identity_returns_unknown_on_command_failure(monkeypatch, capsys, failure):
    def fake_run(argv, **kwargs):
        if failure == "missing":
            raise FileNotFoundError("fixture-private")
        if failure == "timeout":
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        return subprocess.CompletedProcess(argv, 1, _UUID_LINE + _SERIAL_LINE)

    monkeypatch.setattr(runstate.subprocess, "run", fake_run)
    result = runstate.read_hardware_identity()

    assert (result.hardware_uuid, result.serial_number, result.reason) == (None, None, "unreadable")
    assert capsys.readouterr() == ("", "")

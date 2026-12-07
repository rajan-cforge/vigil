from __future__ import annotations

import subprocess

import pytest

import vigil.runstate as runstate

_UUID = "12345678-abcd-4000-9234-000000000000"
_SERIAL = "FIXTURE0123"
_UUID_LINE = f'    "IOPlatformUUID" = "{_UUID}"\n'.encode()
_SERIAL_LINE = f'    "IOPlatformSerialNumber" = "{_SERIAL}"\n'.encode()
_COMMAND = ["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"]
_COMPUTER = ["/usr/sbin/scutil", "--get", "ComputerName"]
_LOCAL_HOST = ["/usr/sbin/scutil", "--get", "LocalHostName"]


@pytest.mark.happy
@pytest.mark.parametrize("pad_to_limit", [False, True])
def test_read_hardware_identity_runs_fixed_commands_and_keeps_only_identity_fields(monkeypatch, capsys, pad_to_limit):
    def fake_run(argv, **kwargs):
        assert type(argv) is list and argv in (_COMMAND, _COMPUTER, _LOCAL_HOST)
        assert kwargs["timeout"] == 5
        assert kwargs.get("shell", False) is False
        assert kwargs["stdout"] == subprocess.PIPE
        assert kwargs["stderr"] == subprocess.DEVNULL
        assert kwargs["env"] == {"LC_ALL": "C"}
        if argv == _COMPUTER:
            return subprocess.CompletedProcess(argv, 0, "Fixture Mac é\n".encode())
        if argv == _LOCAL_HOST:
            return subprocess.CompletedProcess(argv, 0, b"Fixture-Mac\n")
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
    assert result.computer_name == "Fixture Mac é"
    assert result.local_host_name == "Fixture-Mac"
    assert result.computer_name_reason is result.local_host_name_reason is None
    assert "Fixture Mac" not in repr(result) and "Fixture-Mac" not in repr(result)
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


@pytest.mark.unhappy
@pytest.mark.parametrize("invalid", [b"", b"fixture\nextra\n", b" \n", b"\xff\n", b"x" * 4097, None])
@pytest.mark.parametrize("name_command", [_COMPUTER, _LOCAL_HOST])
def test_read_hardware_identity_keeps_names_independent_after_a_failed_lookup(monkeypatch, invalid, name_command):
    def fake_run(argv, **kwargs):
        if argv == _COMMAND:
            return subprocess.CompletedProcess(argv, 1, b"")
        if argv == name_command:
            if invalid is None:
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
            return subprocess.CompletedProcess(argv, 0, invalid)
        return subprocess.CompletedProcess(argv, 0, b"Fixture\n")

    monkeypatch.setattr(runstate.subprocess, "run", fake_run)
    result = runstate.read_hardware_identity()
    assert (result.hardware_uuid, result.serial_number, result.reason) == (None, None, "unreadable")
    if name_command == _COMPUTER:
        assert (result.computer_name, result.computer_name_reason) == (None, "unreadable")
        assert (result.local_host_name, result.local_host_name_reason) == ("Fixture", None)
    else:
        assert (result.local_host_name, result.local_host_name_reason) == (None, "unreadable")
        assert (result.computer_name, result.computer_name_reason) == ("Fixture", None)

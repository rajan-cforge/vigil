"""The exception capture of the robustness harness: what it records, and on which Pythons it runs in every scan."""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Iterator

import pytest

from tests.robustness import harness


@contextlib.contextmanager
def _no_other_tracer() -> Iterator[None]:
    """On 3.11 the capture is a trace function, and a coverage tracer that is already running puts itself back in
    its place at the first call, so the capture sees nothing under `coverage run`. These tests check the capture
    itself, so they pause any tracer while they run."""
    previous = sys.gettrace()
    sys.settrace(None)
    try:
        yield
    finally:
        sys.settrace(previous)


def _raise_and_catch() -> None:
    try:
        raise ValueError("fixture text")
    except ValueError:
        pass


def _open_missing() -> None:
    try:
        open("/nonexistent-fixture-folder/fixture-file")  # noqa: PTH123, SIM115
    except OSError:
        pass


@pytest.mark.happy
def test_raised_records_each_exception_text_with_the_function_that_raised_it() -> None:
    with _no_other_tracer(), harness.Raised() as raised:
        _raise_and_catch()
        _raise_and_catch()
    assert ("ValueError: fixture text", "test_harness_capture.py:_raise_and_catch") in raised.texts


@pytest.mark.unhappy
def test_raised_takes_an_operating_system_errors_path_out_of_its_text() -> None:
    with _no_other_tracer(), harness.Raised() as raised:
        _open_missing()
    texts = {text for text, _where in raised.texts if text.startswith("FileNotFoundError")}
    assert texts and not any("fixture-file" in text for text in texts)


@pytest.mark.unhappy
def test_exceptions_are_captured_in_every_hostile_run_only_from_python_3_13() -> None:
    """On 3.12 the monitoring capture in every run made the campaign miss CI's time limit (test (3.12), PR #145):
    3.12 reports each generator's StopIteration and GeneratorExit, and runs the scans more slowly. There, as on
    3.11, the exception surface is captured in the no-repeat runs; 3.13 and 3.14 capture it in every run."""
    assert harness.EXCEPTIONS_IN_EVERY_RUN is (sys.version_info >= (3, 13))

"""Select existing answer payloads for assertions independent of provenance."""

from __future__ import annotations


def without_evidence(result: dict) -> dict:
    return {
        key: without_evidence(value) if isinstance(value, dict) else value
        for key, value in result.items()
        if key != "evidence"
    }

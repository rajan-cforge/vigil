"""Reduce documented approval and sandbox combinations to record modes."""

from __future__ import annotations

_APPROVALS = ("on-request", "never", "on-failure", "untrusted")


def _vendor_inferred_bypass(policy: str | None, sandbox: str | None) -> bool:
    return policy == "on-request" and sandbox == "full-access"


def _starting_mode(policy: str | None, sandbox: str | None) -> str | None:
    if sandbox is None:
        return None
    if _vendor_inferred_bypass(policy, sandbox):
        return "bypass"
    if policy == "untrusted":
        return "manual"
    if policy == "on-request":
        return "auto" if sandbox == "workspace-write" else "manual"
    if policy == "never":
        return "bypass" if sandbox == "full-access" else "dont-ask"
    return None

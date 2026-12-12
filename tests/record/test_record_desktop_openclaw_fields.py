"""Owner's ruling (2026-12-09): record fields for Claude Desktop and OpenClaw facts. Names, counts and switches only.

Claude Desktop: browser permission mode (widest seen), the most network domains one session allows, the browser-tools
and scheduled-tasks switches, remote-control pinned and granted folder counts. OpenClaw: gateway auth mode, configured
listeners (port and scope), Telegram group policy beside the DM policy.
"""

from __future__ import annotations

import copy
import json

import pytest

from tests.record import spec
from vigil.record import validate_line

LIKELY = {"strength": "likely", "basis": ["preferences-file"]}


def _line(**fields: object) -> dict:
    line = spec.example(1)
    for path, answer in fields.items():
        node = line
        *parents, last = path.split("__")
        for key in parents:
            node = node.setdefault(key, {})
        node[last] = copy.deepcopy(answer)
    return line


GOOD = {
    "permissions__agent__browser_mode": {"value": "skip-approvals", **LIKELY},
    "permissions__agent__network_domains": {"value": 23, **LIKELY},
    "connections__browser_tools": {"value": "yes", **LIKELY},
    "connections__scheduled_tasks": {"value": "no", **LIKELY},
    "connections__remote_folders": {"value": {"pinned": 6, "granted": 5}, **LIKELY},
    "exposure__gateway_auth": {"value": "none", "strength": "likely", "basis": ["settings-file"]},
    "exposure__configured": {
        "value": [{"port": 18791, "bound": "every-interface"}],
        "strength": "likely",
        "basis": ["settings-file"],
        "coverage": "complete",
    },
}


@pytest.mark.happy
def test_validate_line_accepts_the_new_desktop_and_openclaw_fields() -> None:
    line = _line(**GOOD)
    line["connections"]["remote_control"] = {
        "value": [{"channel": "telegram", "enabled": "yes", "dm_policy": "allowlist", "group_policy": "open"}],
        "strength": "likely",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    assert validate_line(json.dumps(line)) == []


BAD = [
    ("permissions__agent__browser_mode", {"value": "everything", **LIKELY}, "permissions.agent.browser_mode.value"),
    ("permissions__agent__network_domains", {"value": -1, **LIKELY}, "permissions.agent.network_domains.value"),
    ("permissions__agent__network_domains", {"value": "23", **LIKELY}, "permissions.agent.network_domains.value"),
    ("connections__browser_tools", {"value": "on", **LIKELY}, "connections.browser_tools.value"),
    ("connections__remote_folders", {"value": {"pinned": "x", "granted": 1}, **LIKELY}, "connections.remote_folders"),
    ("exposure__gateway_auth", {"value": "open", **LIKELY}, "exposure.gateway_auth.value"),
    (
        "exposure__configured",
        {"value": [{"port": 0, "bound": "every-interface"}], **LIKELY, "coverage": "complete"},
        "exposure.configured.value[].port",
    ),
    (
        "exposure__configured",
        {"value": [{"port": 80, "bound": "anywhere"}], **LIKELY, "coverage": "complete"},
        "exposure.configured.value[].bound",
    ),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("field", "answer", "path"), BAD, ids=[f"{f}-{p}" for f, _a, p in BAD])
def test_validate_line_rejects_the_new_fields_off_their_vocabularies(field: str, answer: dict, path: str) -> None:
    problems = validate_line(json.dumps(_line(**{field: answer})))
    assert any(problem.startswith(path) for problem in problems), problems


@pytest.mark.unhappy
def test_validate_line_rejects_a_telegram_group_policy_off_its_vocabulary() -> None:
    line = spec.example(1)
    line["connections"]["remote_control"] = {
        "value": [{"channel": "telegram", "enabled": "yes", "group_policy": "everyone"}],
        "strength": "likely",
        "basis": ["settings-file"],
        "coverage": "complete",
    }
    problems = validate_line(json.dumps(line))
    assert any(p.startswith("connections.remote_control.value[].group_policy") for p in problems), problems


SHAPES = [
    ("connections__remote_folders", {"value": {"pinned": None}, **LIKELY}),
    ("connections__remote_folders", {"value": {"pinned": None, "granted": 1}, **LIKELY}),
    ("connections__remote_folders", {"value": {"pinned": 1, "granted": -2}, **LIKELY}),
    ("connections__remote_folders", {"value": {"pinned": 1, "granted": 2, "named": 3}, **LIKELY}),
    ("connections__remote_folders", {"value": [1, 2], **LIKELY}),
    ("exposure__configured", {"value": [{"bound": "every-interface"}], **LIKELY, "coverage": "complete"}),
    ("exposure__configured", {"value": [{"port": 80}], **LIKELY, "coverage": "complete"}),
    ("exposure__configured", {"value": [80], **LIKELY, "coverage": "complete"}),
    ("exposure__configured", {"value": [{"port": 80, "bound": None}], **LIKELY, "coverage": "complete"}),
    ("exposure__configured", {"value": [{"port": None, "bound": "every-interface"}], **LIKELY, "coverage": "complete"}),
]


@pytest.mark.unhappy
@pytest.mark.parametrize(("field", "answer"), SHAPES)
def test_validate_line_requires_the_documented_shape_of_the_new_answers(field: str, answer: dict) -> None:
    """Codex's review of #125: a folder-count map needs both counts; a configured listener needs a port and a scope."""
    path = field.replace("__", ".")
    problems = validate_line(json.dumps(_line(**{field: answer})))
    assert any(problem.startswith(path) for problem in problems), problems


@pytest.mark.happy
def test_validate_line_accepts_a_vendor_relay_remote_control_channel() -> None:
    """Owner's ruling (2026-12-10): Claude Desktop's relay switch is a remote_control channel, vendor-relay."""
    line = spec.example(1)
    line["connections"]["remote_control"] = {
        "value": [{"channel": "vendor-relay", "enabled": "no"}],
        **LIKELY,
        "coverage": "complete",
    }
    assert validate_line(json.dumps(line)) == []

"""The machine report's data: one read record file as plain values, every one of them text or a whole number.

Every value comes from a line read_record has already checked, and is still treated as hostile text: the page places
it with textContent only (INV-B). An unknown answer reads "Unknown: <reason>", a field the record leaves out reads
"Not in this record", and nothing is ever blank or None (INV-C; design ruling 8).
"""

from __future__ import annotations

from collections.abc import Mapping

from vigil.record import INVALID, RecordFile

NOT_IN_RECORD = "Not in this record"
REASON_WORDS: Mapping[str, str] = {
    "not-looked-at-needs-consent": "Not looked at, it needs the user's consent",
    "not-looked-at-needs-full-disk-access": "Not looked at, it needs Full Disk Access",
    "not-looked-at": "Not looked at in this version",
    "held-in-vendor-account": "Held in the vendor's account, not on this Mac",
    "undocumented-by-vendor": "Not documented by the vendor",
    "unreadable": "Could not be read",
    "no-reader": "No reader yet",
    "cannot-be-known-from-disk": "Cannot be known from the disk",
    "no-independent-source": "No independent source",
    "shared-with-another-agent": "Shared with another agent, so it cannot be told apart",
    "not-set": "Not set, and the vendor's default for this version is not known",
}
WIDEST_WORDS: Mapping[str, str] = {
    "bypass-mode": "Anything, in bypass mode",
    "auto-mode": "Acts without asking; a vendor classifier or sandbox decides",
    "unrestricted-shell": "Any shell command",
    "interpreter-or-shell": "Any interpreter",
    "runs-other-commands": "Commands that run other commands",
    "package-runner-or-installer": "Package runners and installers",
    "file-rule-on-home-or-credential-location": "Files in the home or a credential folder",
    "destructive-privileged-or-network": "Destructive, privileged or network commands",
    "cloud-cluster-or-source-control": "Cloud, cluster or source-control commands",
    "system-control": "System control",
    "whole-tool-server": "A whole tool server",
    "bare-tool-name": "A whole tool",
    "narrow-rules-only": "Narrow rules only",
    "no-allow-rules": "Asks before every action",
}
CREDENTIAL_WORDS: Mapping[str, str] = {
    "signed-in-web-sessions": "Signed-in web sessions",
    "aws-long-lived-key": "AWS long-lived key",
    "aws-sso-profile": "AWS SSO profile",
    "ssh-private-key": "SSH private key",
    "gcloud-config": "Google Cloud configuration",
    "github-cli-login": "GitHub CLI login",
    "kube-context": "Kubernetes context",
    "docker-login": "Docker login",
    "package-registry-token": "Package registry token",
    "netrc-entry": "Netrc entry",
    "agent-login-file": "Agent login file",
    "project-env-file": "Project .env file",
    "token-shaped-in-settings": "Token in a settings file",
    "password-like-in-settings": "Password in a settings file",
    "other": "Other credential",
}
BOUND_WORDS: Mapping[str, str] = {
    "every-interface": "Every interface",
    "network-address": "A network address",
    "this-machine-only": "This Mac only",
}
SIGNAL_WORDS: Mapping[str, str] = {
    "tool-server-config": "A tool-server configuration",
    "known-vendor-signature": "A known vendor's signature",
    "background-service": "A background service",
}
_NARROW = frozenset({"narrow-rules-only", "no-allow-rules"})


def _dig(node: object, dotted: str) -> object:
    for key in dotted.split("."):
        if not isinstance(node, Mapping) or key not in node:
            return None
        node = node[key]
    return node


def _text(value: object) -> str:
    return value if isinstance(value, str) and value else NOT_IN_RECORD


def _reason(reason: object) -> str:
    words = (REASON_WORDS.get(reason) if isinstance(reason, str) else None) or "No reason given"
    return words[0].lower() + words[1:]


def _missing(answer: Mapping) -> str:
    missing = answer.get("missing")
    names = [_reason(reason) for reason in missing] if isinstance(missing, list) else []
    return f" (partial: {', '.join(names)})" if answer.get("coverage") == "partial" and names else ""


def _shown(answer: object, words: Mapping[str, str]) -> str:
    """An answer's value in words: the word table's, or invalid, unrecognised, unknown or not in the record."""
    if answer == INVALID:
        return "Invalid value"
    if not isinstance(answer, Mapping):
        return NOT_IN_RECORD
    if answer.get("strength") == "unknown":
        return f"Unknown: {_reason(answer.get('reason'))}"
    value = answer.get("value")
    if value == INVALID:
        return "Invalid value"
    if isinstance(value, Mapping) and value.get("vigil_reader") == "unrecognised value":
        return "Unrecognised value" + _missing(answer)
    found = words.get(value) if isinstance(value, str) else None
    return (found or (value if isinstance(value, str) and not words else "Invalid value")) + _missing(answer)


def _in_force(item: Mapping) -> object:
    """What applies: the widest group in force over the running sessions; with none, the install-wide answer.

    Sessions that could not all be listed leave the answer partial, with their reasons: a session not listed could
    be wider (Codex's review of 3347de6)."""
    listed = _dig(item, "run.instances")
    sessions = _dig(listed, "value")
    answers = (
        [_dig(s, "widest_in_force") for s in sessions if isinstance(s, Mapping)] if isinstance(sessions, list) else []
    )
    if not answers:
        # With no session listed: the install-wide answer (#81, #88), then the whole-install starting mode, then the
        # rules. An unknown mode is shown as unknown, never as the rules: it could be bypass (gate P1, 2026-12-07).
        starting = _dig(item, "permissions.agent.starting_mode")
        mode = _dig(starting, "value")
        found = _dig(item, "permissions.agent.widest_in_force")
        if found is None:
            if isinstance(starting, Mapping) and _why(starting) is not None:
                found = starting
            elif mode in ("bypass", "auto"):
                found = {"value": f"{mode}-mode", "strength": "likely"}
            else:
                found = _dig(item, "permissions.agent.widest_configured")
    else:
        unknown = [answer for answer in answers if _why(answer) is not None]
        order = list(WIDEST_WORDS)
        found = (
            unknown[0]
            if unknown
            else min(answers, key=lambda a: order.index(a.get("value")) if a.get("value") in order else 0)
        )
    gaps = _gaps(listed)
    if not gaps or _why(found) is not None:
        return found
    earlier = found.get("missing") if found.get("coverage") == "partial" else []  # type: ignore[union-attr]
    earlier = [reason for reason in earlier if isinstance(reason, str)] if isinstance(earlier, list) else []
    return {**found, "coverage": "partial", "missing": list(dict.fromkeys([*earlier, *gaps]))}  # type: ignore[arg-type]


def _gaps(answer: object) -> list[str]:
    """The reasons an answer was not read in full: its own reason when unknown, its missing list when partial."""
    if answer == INVALID or not isinstance(answer, Mapping):
        return ["unreadable"]
    if answer.get("strength") == "unknown":
        return [answer.get("reason") if isinstance(answer.get("reason"), str) else "unreadable"]
    missing = answer.get("missing") if answer.get("coverage") == "partial" else []
    return [reason for reason in missing if isinstance(reason, str)] if isinstance(missing, list) else []


def _why(answer: object) -> str | None:
    """Why an answer's value cannot be counted, in words; None when it can."""
    if answer == INVALID or (isinstance(answer, Mapping) and answer.get("value") == INVALID):
        return "invalid value"
    if not isinstance(answer, Mapping):
        return "not in this record"
    if answer.get("strength") == "unknown":
        return _reason(answer.get("reason"))
    value = answer.get("value")
    if isinstance(value, Mapping):
        return "unrecognised value" if value.get("vigil_reader") == "unrecognised value" else "invalid value"
    return None


def _tally(parts: list[tuple[int, list[str]]]) -> dict[str, object]:
    """A count with its unknown part: never a bare number when part of it is unknown."""
    known = sum(count for count, _reasons in parts)
    unknown = sum(1 for _count, reasons in parts if reasons)
    text = f"{known}, and {unknown} unknown" if unknown else str(known)
    reasons = list(dict.fromkeys(reason for _count, found in parts for reason in found))
    return {"text": text, "known": known, "unknown": unknown, "reasons": reasons}


def _parts(answer: object, count: int) -> tuple[int, list[str]]:
    why = _why(answer)
    if why is not None:
        return 0, [why]
    missing = answer.get("missing") if answer.get("coverage") == "partial" else []  # type: ignore[union-attr]
    return count, [_reason(reason) for reason in missing] if isinstance(missing, list) else []


def _widest_parts(answer: object) -> tuple[int, list[str]]:
    value = _dig(answer, "value")
    if _why(answer) is None and not (isinstance(value, str) and value in WIDEST_WORDS):
        return 0, ["invalid value"]
    return _parts(answer, int(isinstance(value, str) and value not in _NARROW))


def _entries(answer: Mapping) -> tuple[list[Mapping], bool]:
    """A credential answer's well-formed entries, and whether anything in its value was not one."""
    value = answer.get("value")
    if not isinstance(value, list):
        return [], True
    entries = [
        e for e in value if isinstance(e, Mapping) and isinstance(e.get("kind"), str) and e["kind"] in CREDENTIAL_WORDS
    ]
    return entries, len(entries) != len(value)


def _credentials(answer: object) -> str:
    if _why(answer) is not None:
        return _shown(answer, {})
    entries, bad = _entries(answer)  # type: ignore[arg-type]
    kinds = [CREDENTIAL_WORDS[entry["kind"]] for entry in entries] + (["Invalid value"] if bad else [])
    return (", ".join(dict.fromkeys(kinds)) or "None found") + _missing(answer)  # type: ignore[arg-type]


def _credential_parts(answer: object) -> tuple[int, list[str]]:
    if _why(answer) is not None:
        return _parts(answer, 0)
    entries, bad = _entries(answer)  # type: ignore[arg-type]
    counts = [e.get("count") for e in entries]
    valid = [n for n in counts if type(n) is int and n >= 0]
    count, reasons = _parts(answer, sum(valid))
    return count, ["invalid value", *reasons] if bad or len(valid) != len(counts) else reasons


def _agent(item: Mapping) -> dict[str, object]:
    is_app = item.get("record_type") == "ai_app"
    last = _dig(item, "run.last_active_at") or _dig(item, "run.last_active_on")
    return {
        "name": _text(_dig(item, "ai_agent.name")),
        "version": _text(_dig(item, "ai_agent.version")),
        "type": "AI app" if is_app else "Agent",
        "status": _shown(_dig(item, "run.running"), {"yes": "Running", "no": "Stopped"}),
        "without_asking": "Not applicable to an AI app" if is_app else _shown(_in_force(item), WIDEST_WORDS),
        "credentials": "Not applicable to an AI app" if is_app else _credentials(_dig(item, "credentials.in_reach")),
        "last_active": _shown(last, {}),
    }


def _listed(answer: object, render: object) -> str:
    """A list answer in words: each entry by render, which gives None for an entry of the wrong shape; 'None found'
    only for a known empty list; unknown and invalid as such, with any partial reasons."""
    if _why(answer) is not None:
        return _shown(answer, {})
    value = answer.get("value")  # type: ignore[union-attr]
    texts = (
        [render(entry) if isinstance(entry, Mapping) else None for entry in value]
        if isinstance(value, list)
        else [None]
    )
    shown = [text for text in texts if text is not None] + (["Invalid value"] if None in texts else [])
    return (", ".join(shown) or "None found") + _missing(answer)  # type: ignore[arg-type]


def _whole(value: object) -> bool:
    return type(value) is int and value >= 0


def _port(entry: Mapping) -> str | None:
    bound, owner = BOUND_WORDS.get(str(entry.get("bound"))), entry.get("owner")
    ok = _whole(entry.get("port")) and bound and owner in ("agent", "tool-server")
    return f"{entry['port']} ({bound}, {owner})" if ok else None


def _use(entry: Mapping) -> str | None:
    kind, count, last = CREDENTIAL_WORDS.get(str(entry.get("kind"))), entry.get("count"), entry.get("last_used_at")
    return f"{kind}, {count} times, last {last}" if kind and _whole(count) and isinstance(last, str) else None


def _unread(answer: object) -> str | None:
    """As _why, for an answer whose value may be a map (tool uses by kind, a plugin summary): only the reader's
    unrecognised-value marker is a map that cannot be counted."""
    value = _dig(answer, "value")
    if isinstance(value, Mapping) and value.get("vigil_reader") is None and _why(answer) == "invalid value":
        return None
    return _why(answer)


def _counted(answer: object, key: str, noun: str) -> str:
    """A count in words: the sum of each entry's key for a list, or the value's own key for a map."""
    if _unread(answer) is not None:
        return _shown(answer, {})
    value = answer.get("value")  # type: ignore[union-attr]
    counts = [e.get(key) for e in value if isinstance(e, Mapping)] if isinstance(value, list) else [_dig(value, key)]
    if not counts or not all(_whole(n) for n in counts) or (isinstance(value, list) and len(counts) != len(value)):
        return ("None found" if value == [] else "Invalid value") + _missing(answer)  # type: ignore[arg-type]
    return f"{sum(counts)} {noun}" + _missing(answer)  # type: ignore[arg-type,arg-type]


def _activity(item: Mapping) -> str:
    uses, days = _dig(item, "activity.tool_uses"), _dig(item, "activity.active_days")
    for answer in (uses, days):
        if _unread(answer) is not None:
            return _shown(answer, {})
    counts, active = _dig(uses, "value"), _dig(days, "value")
    if not isinstance(counts, Mapping) or not all(_whole(n) for n in counts.values()) or not _whole(active):
        return "Invalid value"
    return f"{sum(counts.values())} tool uses on {active} of 7 days" + _missing(uses) + _missing(days)  # type: ignore[arg-type]


def _details(item: Mapping) -> dict[str, str]:
    """The rest of the six questions for one item: connections, listening ports, credentials used and activity."""
    return {
        "name": _text(_dig(item, "ai_agent.name")),
        "tool_servers": _listed(
            _dig(item, "connections.tool_servers"), lambda e: e.get("name") if isinstance(e.get("name"), str) else None
        ),
        "hooks": _counted(_dig(item, "connections.hooks"), "count", "hooks"),
        "plugins": _counted(_dig(item, "connections.plugins"), "count", "plugins"),
        "listening": _listed(_dig(item, "exposure.listening"), _port),
        "credentials_used": _listed(_dig(item, "credentials.used"), _use),
        "activity": _activity(item),
    }


def _possible(entry: Mapping) -> str | None:
    name, signal = entry.get("name"), SIGNAL_WORDS.get(str(entry.get("signal")))
    return f"{name} ({signal})" if isinstance(name, str) and name and signal else None


def _readers(scan: Mapping) -> list[dict[str, str]]:
    readers = _dig(scan, "scan_coverage.readers")
    rows = []
    for name, state in readers.items() if isinstance(readers, Mapping) else []:
        status = state.get("state") if isinstance(state, Mapping) else None
        reason = _reason(state.get("reason")) if isinstance(state, Mapping) else ""
        shown = {"ran": "Ran", "skipped": f"Skipped: {reason}", "failed": f"Failed: {reason}"}.get(str(status))
        rows.append({"name": _text(name), "state": shown or "Invalid value"})
    return rows


def _not_found(names: list[str], answer: object) -> str:
    """The products looked for and not found; only a complete, empty list reads 'none'."""
    if _why(answer) is not None or not isinstance(_dig(answer, "value"), list):
        return _shown(answer if _why(answer) is not None else INVALID, {})
    return (", ".join(names) or "none") + _missing(answer)  # type: ignore[arg-type]


def _products(count: object, names: list[str], answer: object) -> object:
    """How many known products were looked for: a number only when the not-found list was read."""
    if _why(answer) is not None or not isinstance(_dig(answer, "value"), list):
        return _not_found(names, answer)
    if type(count) is not int:
        return NOT_IN_RECORD
    partial = _missing(answer)  # type: ignore[arg-type]
    return f"Checked for {count + len(names)} known AI products{partial}" if partial else count + len(names)


def _findings(items: list) -> list[dict]:
    from vigil.report.findings import machine_findings  # findings reads this module's helpers

    return machine_findings(items)


def machine_view(found: RecordFile) -> dict[str, object]:
    """Return the machine report's data for one read record file, every value text or a whole number."""
    scan = found.scan or {}
    items = list(found.items)
    agents = [_agent(item) for item in items]
    looked_for = scan.get("not_installed")
    not_found = _dig(looked_for, "value")
    not_found = [name for name in not_found if isinstance(name, str)] if isinstance(not_found, list) else []
    count = scan.get("item_count")
    refused = scan.get("item_refused")
    tools = [item for item in items if item.get("record_type") != "ai_app"]
    in_force = [_in_force(item) for item in tools]
    return {
        "refused": found.refused,
        "machine": {
            "computer": _text(_dig(scan, "machine.computer_name")),
            "local_host": _text(_dig(scan, "machine.local_host_name")),
            "host": _text(_dig(scan, "machine.host_name")),
            "user": _text(_dig(scan, "scan.account_name")),
            "serial": _text(_dig(scan, "machine.serial_number")),
            "os_version": _text(_dig(scan, "machine.os_version")),
            "scanned_at": _text(scan.get("observed_at")),
            "vigil_version": _text(_dig(scan, "scan.tool_version")),
            "registry_version": _text(_dig(scan, "scan.registry_version")),
        },
        "counts": {
            "agents": sum(1 for row in agents if row["type"] == "Agent"),
            "ai_apps": sum(1 for row in agents if row["type"] == "AI app"),
            "running": _tally(
                [_parts(a, int(_dig(a, "value") == "yes")) for a in (_dig(i, "run.running") for i in items)]
            ),
            "act_without_asking": _tally([_widest_parts(answer) for answer in in_force]),
            "credentials_in_reach": _tally([_credential_parts(_dig(item, "credentials.in_reach")) for item in tools]),
        },
        "agents": agents,
        "findings": _findings(items),
        "details": [_details(item) for item in items],
        "checked": {
            "products": _products(count, not_found, looked_for) if found.scan else NOT_IN_RECORD,
            "not_found": _not_found(not_found, looked_for),
            "readers": _readers(scan),
            "possible_tools": _listed(scan.get("possible_tools"), _possible),
        },
        "problems": {
            "rejected_lines": found.rejected_lines,
            "invalid_values": found.invalid_values,
            "unrecognised_values": found.unrecognised_values,
            "item_refused": [name for name in refused if isinstance(name, str)] if isinstance(refused, list) else [],
        },
    }

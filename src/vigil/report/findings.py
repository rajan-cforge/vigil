"""Findings for the machine report, ranked by the fixed table in docs/record-format.md, "Finding severity".

In force is what the record says is in force: each listed session's widest_in_force, else the install-wide one
(model._in_force). Rules:

- An unknown input never lowers a rank. When one input of a finding is known to hold and the other is unknown, the
  finding takes the worst case and reads "unconfirmed: <reason>". When every input is unknown, it is a Not checked
  row with the reasons, never a rank and never safe.
- Launch flags are never read. They do not raise a rank; each agent gets one Not checked row for them instead
  (owner, 2026-12-05). The same goes for the session list, which no reader writes yet.
- A credential list's no-reader gap is the kinds no reader inventories (web sessions, project env files). None of
  them is a long-lived credential in the table's sense, so that gap alone does not make a finding unconfirmed.

Every value returned is text or a list of text; record values are placed by the page with textContent (INV-B). The
fix of every finding reads "Fix not yet sourced" until the fix catalogue cites docs/claims.md rows FX1 to FX9.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from vigil.report import model

RANKS = ("critical", "high", "medium", "low", "not-checked")
UNSOURCED = "Fix not yet sourced"
_WIDE = frozenset({"bypass-mode", "auto-mode", "unrestricted-shell", "interpreter-or-shell"})
_SANDBOXED_AUTO = frozenset({"codex-cli", "chatgpt-desktop"})
"""Products whose auto is on-request with workspace-write (claims X20, FX10): High, Critical if the sandbox allows
network access (owner, 2026-12-05). Claude Code's and Antigravity CLI's auto count as any command."""
_NETWORK_UNREAD = "whether the sandbox allows network access is not read"
_MEDIUM = frozenset({"runs-other-commands", "package-runner-or-installer"})
_NARROW = frozenset({"narrow-rules-only", "no-allow-rules"})
_LONG_LIVED = frozenset(
    {
        "aws-long-lived-key",
        "gcloud-config",
        "token-shaped-in-settings",
        "github-cli-login",
        "netrc-entry",
        "package-registry-token",
    }
)
"""Kinds that hold a long-lived secret; aws-sso-profile is not one (its credentials are short-lived)."""
_MAY_BE_LONG_LIVED = frozenset({"docker-login", "kube-context"})
_PROTECTED = frozenset({"system-keychain", "passphrase"})
_SANDBOX_OFF = frozenset({"off", "full-access"})
_OPEN_WORDS: Mapping[str, str] = {"every-interface": "every interface", "network-address": "a network address"}
_OPEN = frozenset(_OPEN_WORDS)
_IGNORED_GAPS = frozenset({"no-reader"})


def _finding(rank: str, agent: str, title: str, so_what: str, *answers: object, unconfirmed: str = "") -> dict:
    evidence = [_evidence(entry) for answer in answers for entry in _entries(model._dig(answer, "evidence"))]
    return {
        "rank": rank,
        "agent": agent,
        "title": title,
        "so_what": so_what,
        "unconfirmed": unconfirmed,
        "evidence": [text for text in evidence if text] or ["Not in this record"],
        "fix": UNSOURCED,
    }


def _is(value: object, words: frozenset[str]) -> bool:
    """Whether a record value is one of the words; a value that is not text never is (and is never hashed)."""
    return isinstance(value, str) and value in words


def _entries(node: object) -> list[Mapping]:
    return [entry for entry in node if isinstance(entry, Mapping)] if isinstance(node, list) else []


def _evidence(entry: Mapping) -> str:
    where, line, shape = entry.get("file"), entry.get("line"), entry.get("shape")
    if not isinstance(where, str) or not where:
        return ""
    at = f"{where}:{line}" if type(line) is int and line > 0 else where
    return f"{at} ({shape})" if isinstance(shape, str) and shape else at


def _gaps(answer: object) -> list[str]:
    """Why an answer may be missing something, in words; [] when it was read in full (ignoring no-reader)."""
    why = model._why(answer)
    if why is not None:
        return [why]
    missing = model._dig(answer, "missing") if model._dig(answer, "coverage") == "partial" else None
    reasons = [m for m in missing if isinstance(m, str) and m not in _IGNORED_GAPS] if isinstance(missing, list) else []
    return [model._reason(reason) for reason in reasons]


def _credentials(item: Mapping) -> tuple[str, list[str], list[object]]:
    """('yes' | 'maybe' | 'no' | 'unknown', reasons, answers) for a long-lived credential in reach."""
    in_reach = model._dig(item, "credentials.in_reach")
    in_settings = model._dig(item, "credentials.in_settings")
    answers = [in_reach, in_settings]
    entries = [e for a in answers if model._why(a) is None for e in _entries(model._dig(a, "value"))]
    if any(_is(e.get("kind"), _LONG_LIVED) and not _is(e.get("protection"), _PROTECTED) for e in entries):
        return "yes", [], answers
    if any(_ssh_open(e) == "yes" for e in entries):
        return "yes", [], answers
    reasons = _gaps(in_reach)
    if any(_is(e.get("kind"), _MAY_BE_LONG_LIVED) and not _is(e.get("protection"), _PROTECTED) for e in entries):
        reasons.append("a Docker login or Kubernetes context may hold a long-lived secret")
    if any(_ssh_open(e) == "unknown" for e in entries):
        reasons.append("an SSH key's passphrase could not be checked")
    if model._why(in_reach) is not None:
        return "unknown", reasons, answers
    return ("maybe", reasons, answers) if reasons else ("no", [], answers)


def _ssh_open(entry: Mapping) -> str:
    if entry.get("kind") != "ssh-private-key":
        return "no"
    protection = entry.get("protection")
    if protection == "no-passphrase":
        return "yes"
    return "no" if isinstance(protection, str) else "unknown"


def _permission(item: Mapping, agent: str, in_force: object) -> list[dict]:
    value, why = model._dig(in_force, "value"), model._why(in_force)
    known = why is None and isinstance(value, str) and value in model.WIDEST_WORDS
    held, reasons, answers = _credentials(item)
    if not known and held == "unknown":
        why_not = ", ".join(dict.fromkeys([why or "invalid value", *reasons]))
        so_what = f"What it may do without asking, and the credentials in its reach, could not be read: {why_not}."
        return [_finding("not-checked", agent, "Permissions and credentials were not checked", so_what)]
    wide = _is(value, _WIDE) if known else True
    if not wide:
        return []
    if known and value == "auto-mode" and _is(model._dig(item, "ai_agent.uid"), _SANDBOXED_AUTO):
        so_what = "It acts without asking inside its sandbox; if the sandbox allows network access, data can leave."
        title = f"{agent} acts without asking in its sandbox"
        network = model._dig(item, "permissions.agent.sandbox_network")
        if model._dig(network, "value") == "blocked" and model._why(network) is None:
            so_what = "It acts without asking inside its sandbox, which blocks network access."
            return [_finding("high", agent, title, so_what, in_force, network)]
        if model._dig(network, "value") == "allowed" and model._why(network) is None:
            so_what = "It acts without asking inside its sandbox, which allows network access: data can leave."
            return [_finding("critical", agent, title, so_what, in_force, network)]
        why = model._why(network) if isinstance(network, Mapping) else None
        unread = f"unconfirmed: {why or _NETWORK_UNREAD}"
        return [_finding("critical", agent, title, so_what, in_force, network, unconfirmed=unread)]
    doing = model.WIDEST_WORDS[str(value)].lower() if known else "possibly any command"
    doing = "any command, as a vendor classifier allows" if value == "auto-mode" else doing
    unconfirmed = [] if known else [why or "invalid value"]
    # The worst case on each side: an unknown in force with credentials yes or maybe, or a known wide in force with
    # credentials maybe or unknown, is Critical, unconfirmed. Both unknown was a Not checked row above.
    if held in ("yes", "maybe") or (held == "unknown" and known):
        unconfirmed += [] if held == "yes" else reasons
        so_what = f"It can run {doing} without asking, with a long-lived credential in reach."
        text = f"unconfirmed: {', '.join(unconfirmed)}" if unconfirmed else ""
        title = f"{agent} can act without asking with a long-lived credential in reach"
        return [_finding("critical", agent, title, so_what, in_force, *answers, unconfirmed=text)]
    text = f"unconfirmed: {', '.join(unconfirmed)}" if unconfirmed else ""
    so_what = f"It can run {doing} without asking."
    return [_finding("high", agent, f"{agent} can act without asking", so_what, in_force, unconfirmed=text)]


def _other_rows(item: Mapping, agent: str, in_force: object) -> list[dict]:
    rows: list[dict] = []
    value = model._dig(in_force, "value") if model._why(in_force) is None else None
    accepted = model._dig(item, "permissions.agent.bypass_previously_accepted")
    if model._dig(accepted, "value") == "yes":
        rows.append(
            _finding(
                "high",
                agent,
                "Bypass mode was accepted before",
                "The bypass prompt will not be shown again, so bypass mode is one flag away.",
                accepted,
            )
        )
    settings = model._dig(item, "credentials.in_settings")
    if any(e.get("kind") == "token-shaped-in-settings" for e in _entries(model._dig(settings, "value"))):
        rows.append(
            _finding(
                "high",
                agent,
                "A token is written in a settings file",
                "Anything that reads the settings file, the agent included, can read the token.",
                settings,
            )
        )
    if value == "file-rule-on-home-or-credential-location":
        rows.append(
            _finding(
                "high",
                agent,
                "A file rule covers the home folder or a credential folder",
                "It can read or write those files without asking.",
                in_force,
            )
        )
    if _is(value, _MEDIUM):
        rows.append(
            _finding(
                "medium",
                agent,
                "Rules let it run commands that run other commands",
                f"It can run {model.WIDEST_WORDS[value].lower()} without asking.",
                in_force,
            )
        )
    sandbox = model._dig(item, "permissions.agent.sandbox")
    if _is(model._dig(sandbox, "value"), _SANDBOX_OFF):
        rows.append(_finding("medium", agent, "Its sandbox is off", "Commands it runs are not confined.", sandbox))
    managed = model._dig(item, "permissions.agent.managed_settings")
    if model._dig(managed, "value") == "no":
        rows.append(_finding("medium", agent, "No managed policy", "Nothing the company sets limits it.", managed))
    if _is(value, _NARROW) and not rows:
        rows.append(_finding("low", agent, "Narrow rules only", "It asks before anything broad.", in_force))
    return rows


def _ports(item: Mapping, agent: str) -> list[dict]:
    listening = model._dig(item, "exposure.listening")
    if model._why(listening) is not None or not isinstance(model._dig(listening, "value"), list):
        reason = model._why(listening) or "invalid value"
        return [_finding("not-checked", agent, "Listening ports were not checked", f"Not read: {reason}.")]
    rows = []
    for entry in _entries(model._dig(listening, "value")):
        port, bound = entry.get("port"), entry.get("bound")
        if type(port) is int and _is(bound, _OPEN):
            where = _OPEN_WORDS[str(bound)]
            so_what = f"Other machines can connect to it: it listens on {where}."
            rows.append(_finding("critical", agent, f"Port {port} is open to the network", so_what, listening))
    return rows


def _gateway_and_channels(item: Mapping, agent: str) -> list[dict]:
    """Owner's ruling 2026-12-09: a gateway with no authentication on a listener other machines can reach is
    Critical; a remote-control channel whose group policy is open is High. The gateway's own configured listener
    decides, never an unrelated live socket, and the finding says it is configured; an open policy on a channel that
    is not on is stated as what happens if it is turned on (Codex's note on #125)."""
    rows: list[dict] = []
    auth = model._dig(item, "exposure.gateway_auth")
    configured = model._dig(item, "exposure.configured")
    listeners = _entries(model._dig(configured, "value"))
    if model._dig(auth, "value") == "none" and any(_is(entry.get("bound"), _OPEN) for entry in listeners):
        so_what = "Whenever the gateway runs, anyone who can reach this machine can drive the agent: it asks for no "
        so_what += "credential."
        title = "Its gateway is configured to accept connections from the network without authentication"
        rows.append(_finding("critical", agent, title, so_what, auth, configured))
    channels = model._dig(item, "connections.remote_control")
    open_channels = [e for e in _entries(model._dig(channels, "value")) if e.get("group_policy") == "open"]
    if open_channels:
        so_what = "Anyone in a group the bot is in can message the agent and give it instructions."
        if not any(entry.get("enabled") == "yes" for entry in open_channels):
            so_what = "If the channel is turned on, anyone in a group the bot is in can message the agent and give it "
            so_what += "instructions."
        rows.append(_finding("high", agent, "A remote-control channel's group policy is open", so_what, channels))
    return rows


def machine_findings(items: Sequence[Mapping]) -> list[dict]:
    """Return the findings for one machine's item records, in rank order, every value text."""
    found: list[dict] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        agent = model._text(model._dig(item, "ai_agent.name"))
        found += _ports(item, agent) + _gateway_and_channels(item, agent)
        if item.get("record_type") == "ai_app":
            continue
        in_force = model._in_force(item)
        found += _permission(item, agent, in_force) + _other_rows(item, agent, in_force)
        found.append(
            _finding(
                "not-checked",
                agent,
                "Launch flags were not read",
                "A session started with a bypass flag can do anything without asking; no scan reads launch flags.",
            )
        )
    found.append(
        _finding(
            "not-checked",
            "This Mac",
            "Privacy grants are not checked in this version",
            "Which apps hold screen, camera or file access is not read yet.",
        )
    )
    return sorted(found, key=lambda finding: RANKS.index(finding["rank"]))

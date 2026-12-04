"""Zero-buffer streaming rule classifiers for INV-A safe permission readers.

Classifies shell, file, and MCP allow rules directly from a character iterator or
``JsonStream`` using bounded parser state and static vocabulary candidate tuples only,
without ever materializing rule text into a string or list.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Collection, Iterator
from pathlib import Path

from vigil.readers._json_stream import BadJson, JsonStream
from vigil.record.vocab import RULE_GROUP_PROGRAMS

_SHELLS = frozenset({"bash", "sh", "zsh", "fish"})
_INTERP_PREFIXES = ("python", "node", "ruby", "perl", "php")
_PROGRAM_TO_GROUP: dict[str, str] = {
    prog: grp
    for grp, progs in RULE_GROUP_PROGRAMS.items()
    if grp not in ("unrestricted-shell", "bare-tool-name")
    for prog in progs
}
_WRAPPER_VAL_OPTS: dict[str, tuple[str, ...]] = {
    "sudo": ("-u", "-g", "-C", "-D", "-R", "-T", "-h", "-p", "-r", "-t", "--user", "--group"),
    "env": ("-u", "-C", "-S", "--unset", "--chdir"),
    "exec": ("-a",),
    "command": (),
    "nice": ("-n", "--adjustment"),
    "timeout": ("-k", "-s", "--kill-after", "--signal"),
    "nohup": (),
}
_SHELL_NAMES = tuple(_PROGRAM_TO_GROUP)
_HOME_PATTERNS = ("~", "~/", "~/*", "~/**", "/", "/*", "/**", "//", "//*", "//**")
_CRED_MARKERS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".config/gh",
    ".config/gcloud",
    ".env",
    "keychains",
)


def _trim_ws(chars: Iterator[str]) -> Iterator[str]:
    started = False
    pending_ws = False
    for ch in chars:
        if ch in " \t\r\n":
            if started:
                pending_ws = True
            continue
        if pending_ws:
            yield " "
            pending_ws = False
        started = True
        yield ch


def classify_shell_rule_stream(
    chars: Iterator[str],
    *,
    unrestricted: Collection[str] = ("*", "**", ":*"),
) -> str:
    """Classify a shell allow rule from a character stream without buffering rule text."""
    unres_cands = tuple(unrestricted)
    raw_pos = 0
    in_rest = False
    prog_group = "ungrouped"
    is_shell = False
    wrapper: str | None = None
    opts_done = skip_next = need_dur = False
    in_tok = False
    tok_pos = name_pos = 0
    name_cands = _SHELL_NAMES
    flag_cands: tuple[str, ...] = ()
    starts_dash = False
    assign_st = 0
    ver_cands = _INTERP_PREFIXES
    ver_ph = 0
    wide_st = 0
    sh_c = 0

    def reset_tok() -> None:
        nonlocal in_tok, tok_pos, name_pos, name_cands, flag_cands, starts_dash, assign_st, ver_cands, ver_ph
        in_tok = False
        tok_pos = name_pos = 0
        name_cands = _SHELL_NAMES
        flag_cands = ("--",) + _WRAPPER_VAL_OPTS[wrapper] if wrapper is not None and not opts_done else ()
        starts_dash = False
        assign_st = 0
        ver_cands = _INTERP_PREFIXES
        ver_ph = 0

    def feed_rest(ch: str) -> None:
        nonlocal wide_st, sh_c
        if ch == " ":
            if wide_st == 1:
                wide_st = 3
            if is_shell:
                sh_c = 5 if sh_c == 4 else (0 if sh_c in (2, 3) else (-1 if sh_c in (1, 6, 7) else sh_c))
            return
        if ch == ":" and wide_st == 0:
            wide_st = 1
        elif ch == "*" and wide_st in (0, 1, 2):
            wide_st = 2
        else:
            wide_st = 3
        if is_shell and sh_c != -1:
            if sh_c == 0:
                sh_c = 1 if ch == "-" else -1
            elif sh_c == 1:
                sh_c = 2 if ch == "-" else (4 if ch == "c" else (3 if ch.isalpha() else -1))
            elif sh_c == 2:
                sh_c = 2 if (ch.isalpha() or ch == "-") else -1
            elif sh_c == 3:
                sh_c = 4 if ch == "c" else (3 if ch.isalpha() else -1)
            elif sh_c in (4, 5):
                sh_c = 6 if ch == ":" else (7 if ch == "*" else -1)
            else:
                sh_c = 7 if ch == "*" else -1

    def finish_tok() -> None:
        nonlocal in_rest, prog_group, is_shell, wrapper, opts_done, skip_next, need_dur
        if not in_tok:
            return
        if skip_next:
            skip_next = False
        elif wrapper is not None and not opts_done and starts_dash:
            ef = next((f for f in flag_cands if len(f) == tok_pos), None)
            if ef == "--":
                opts_done = True
            elif ef is not None:
                skip_next = True
        elif assign_st == 2:
            pass
        elif need_dur:
            need_dur = False
            wrapper = None
            opts_done = False
        else:
            exact = next((n for n in name_cands if len(n) == name_pos), None)
            if exact in _WRAPPER_VAL_OPTS:
                wrapper = exact
                opts_done = False
                need_dur = exact == "timeout"
            else:
                if exact is not None:
                    prog_group = _PROGRAM_TO_GROUP[exact]
                    is_shell = exact in _SHELLS
                elif ver_ph == 2:
                    prog_group = "interpreter-or-shell"
                in_rest = True
        reset_tok()

    for ch in _trim_ws(chars):
        if unres_cands:
            unres_cands = tuple(u for u in unres_cands if raw_pos < len(u) and u[raw_pos] == ch)
        raw_pos += 1
        if in_rest:
            feed_rest(ch)
            continue
        if ch == " ":
            finish_tok()
            continue
        if ch in ":*":
            finish_tok()
            if in_rest:
                feed_rest(ch)
            continue
        in_tok = True
        if tok_pos == 0:
            starts_dash = ch == "-"
            assign_st = 1 if (ch.isalpha() or ch == "_") else 3
        elif assign_st == 1:
            assign_st = 2 if ch == "=" else (1 if (ch.isalnum() or ch == "_") else 3)
        if flag_cands:
            flag_cands = tuple(f for f in flag_cands if tok_pos < len(f) and f[tok_pos] == ch)
        tok_pos += 1
        if ch == "/":
            name_cands, name_pos, ver_cands, ver_ph = _SHELL_NAMES, 0, _INTERP_PREFIXES, 0
            continue
        if name_cands:
            name_cands = tuple(n for n in name_cands if name_pos < len(n) and n[name_pos] == ch)
        if ver_ph == 0:
            if ver_cands and any(len(v) == name_pos for v in ver_cands) and ch.isdigit():
                ver_ph = 2
            else:
                ver_cands = tuple(v for v in ver_cands if name_pos < len(v) and v[name_pos] == ch)
                if not ver_cands:
                    ver_ph = -1
        elif ver_ph == 2:
            ver_ph = 2 if ch.isdigit() else (3 if ch == "." else -1)
        elif ver_ph == 3:
            ver_ph = 2 if ch.isdigit() else -1
        name_pos += 1

    if raw_pos == 0:
        return "ungrouped"
    if any(len(u) == raw_pos for u in unres_cands):
        return "unrestricted-shell"
    finish_tok()
    if is_shell and sh_c == 7:
        return "unrestricted-shell"
    if prog_group == "ungrouped":
        return "ungrouped"
    return prog_group if wide_st in (0, 2) else "narrow"


def classify_file_rule_stream(chars: Iterator[str], *, home: Path | None = None) -> str:
    """Classify a file allow rule from a character stream without buffering rule text."""
    home_cands = _HOME_PATTERNS
    if home is not None:
        hs = home.as_posix().rstrip("/")
        if hs:
            home_cands = (
                *_HOME_PATTERNS,
                hs,
                f"{hs}/",
                f"{hs}/*",
                f"{hs}/**",
                f"/{hs}",
                f"/{hs}/",
                f"/{hs}/*",
                f"/{hs}/**",
            )
    pos = 0
    active: list[tuple[str, int]] = [(m, 0) for m in _CRED_MARKERS]
    hit = False

    def step(ch: str) -> None:
        nonlocal active, hit
        nxt: list[tuple[str, int]] = []
        for m, idx in active:
            if idx == len(m):
                if ch == "/":
                    hit = True
                    return
            elif m[idx] == ch:
                nxt.append((m, idx + 1))
        if ch == "/":
            nxt.extend((m, 0) for m in _CRED_MARKERS)
        active = nxt

    for ch in _trim_ws(chars):
        norm = "/" if ch == "\\" else ch
        if home_cands:
            home_cands = tuple(h for h in home_cands if pos < len(h) and h[pos] == norm)
        pos += 1
        if not hit:
            step(norm.lower())
    if pos == 0:
        return "ungrouped"
    if not hit:
        step("/")
    if hit or any(len(h) == pos for h in home_cands):
        return "file-rule-on-home-or-credential-location"
    return "ungrouped"


def classify_mcp_rule_stream(chars: Iterator[str], *, allow_colon_sep: bool = False, allow_dunder: bool = False) -> str:
    """Classify an MCP allow rule from a character stream without buffering rule text."""
    non_empty = False
    has_sep = False
    end_st = 0
    for ch in _trim_ws(chars):
        non_empty = True
        if ch == "/":
            has_sep, end_st = True, 2
        elif ch == ":":
            if allow_colon_sep:
                has_sep = True
            end_st = 2
        elif allow_dunder and ch == "_":
            if end_st == 1:
                has_sep, end_st = True, 2
            else:
                end_st = 1
        elif ch == "*" and end_st == 2:
            end_st = 3
        else:
            end_st = 0
    return "whole-tool-server" if non_empty and (not has_sep or end_st == 3) else "ungrouped"


def stream_json_rule(stream: JsonStream, classify: Callable[[Iterator[str]], str]) -> tuple[bytes, str]:
    """Stream one JSON rule string through SHA-256 and `classify`, returning `(digest, group)`."""
    if stream.ws() != 34:
        raise BadJson
    stream._next()  # noqa: SLF001 - consume opening quote for zero-buffer rule streaming
    digest = hashlib.sha256()
    exhausted = False

    def _chars() -> Iterator[str]:
        nonlocal exhausted
        while (ch := stream._next_string_char()) is not None:  # noqa: SLF001
            digest.update(ch.encode("utf-8"))
            yield ch
        exhausted = True

    it = _chars()
    group = classify(it)
    if not exhausted:
        for _ in it:
            pass
    return (digest.digest()[:16], group)

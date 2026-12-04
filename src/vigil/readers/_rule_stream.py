"""Single zero-buffer streaming rule classifier for all INV-A safe permission readers."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Collection, Iterator
from pathlib import Path

from vigil.readers._json_stream import BadJson, JsonStream
from vigil.record.vocab import RULE_GROUP_PROGRAMS

_SHELLS = frozenset({"bash", "sh", "zsh", "fish"})
_INTERP_PREFIXES = ("python", "node", "ruby", "perl", "php")
_BARE_TOOLS = tuple(RULE_GROUP_PROGRAMS["bare-tool-name"])
_PROGRAM_TO_GROUP: dict[str, str] = {
    p: g for g, ps in RULE_GROUP_PROGRAMS.items() if g not in ("unrestricted-shell", "bare-tool-name") for p in ps
}
_WRAPPER_SPEC = (
    "sudo:-u,-g,-C,-D,-R,-T,-h,-p,-r,-t,--user,--group env:-u,-C,-S,--unset,--chdir "
    "exec:-a command: nice:-n,--adjustment timeout:-k,-s,--kill-after,--signal nohup:"
)
_WRAPPER_VAL_OPTS: dict[str, tuple[str, ...]] = {
    k: tuple(v.split(",")) if v else () for k, v in (item.split(":") for item in _WRAPPER_SPEC.split())
}
_SHELL_VAL_OPTS = ("-o", "+o", "-O", "+O", "--rcfile", "--init-file")
_SHELL_NAMES = tuple(_PROGRAM_TO_GROUP)
_HOME_PATTERNS = ("~", "~/", "~/*", "~/**", "//", "//*", "//**")
_ROOT_PATTERNS = ("/", "/*", "/**")
_CRED_MARKERS = tuple(
    ".ssh .aws .gnupg .kube .docker .netrc .npmrc .pypirc .config/gh .config/gcloud .env keychains".split()
)


class _NoCloseParen(Exception):
    """Raised internally when a parenthesized rule stream has no closing parenthesis."""


def _filt(cands: tuple[str, ...], pos: int, ch: str) -> tuple[str, ...]:
    return tuple(c for c in cands if pos < len(c) and c[pos] == ch) if cands else ()


def _trim_ws(chars: Iterator[str]) -> Iterator[str]:
    started = pending_ws = False
    for ch in chars:
        if ch in " \t\r\n":
            pending_ws = started
            continue
        if pending_ws:
            yield " "
            pending_ws = False
        started = True
        yield ch


def _paren_inner_chars(chars: Iterator[str]) -> Iterator[str]:
    pending = 0
    for ch in chars:
        if ch in " \t\r\n":
            yield ch
        elif ch == ")":
            pending += 1
        else:
            yield from ")" * pending
            pending = 0
            yield ch
    if pending == 0:
        raise _NoCloseParen
    yield from ")" * (pending - 1)


def classify_shell_rule_stream(chars: Iterator[str], *, unrestricted: Collection[str] = ("*", "**", ":*")) -> str:
    """Classify a shell allow rule from a character stream without buffering rule text."""
    unres_cands, raw_pos, in_rest, prog_group, is_shell = tuple(unrestricted), 0, False, "ungrouped", False
    wrapper: str | None = None
    last_wrapper: str | None = None
    wrapper_had_args = opts_done = skip_next = need_dur = in_tok = starts_dash = sc_skip = sc_minus = False
    tok_pos = name_pos = assign_st = ver_ph = wide_st = sc_mode = sc_tok_pos = sc_kind = sc_wild = 0
    name_cands, flag_cands, ver_cands, sc_val_cands, quote = _SHELL_NAMES, (), _INTERP_PREFIXES, _SHELL_VAL_OPTS, ""

    def reset_tok() -> None:
        nonlocal in_tok, tok_pos, name_pos, name_cands, flag_cands, starts_dash, assign_st, quote, ver_cands, ver_ph
        in_tok, starts_dash, tok_pos, name_pos, assign_st, ver_ph, quote = False, False, 0, 0, 0, 0, ""
        name_cands, ver_cands = _SHELL_NAMES, _INTERP_PREFIXES
        flag_cands = ("--", *_WRAPPER_VAL_OPTS[wrapper]) if wrapper is not None and not opts_done else ()

    def feed_shell_c(ch: str) -> None:
        nonlocal sc_mode, sc_skip, sc_tok_pos, sc_val_cands, sc_kind, sc_minus, sc_wild
        if sc_mode == 1:
            if ch == ":" and sc_wild == 0:
                sc_wild = 1
            else:
                sc_wild, sc_mode = (2, 1) if (ch == "*" and sc_wild in (0, 1, 2)) else (sc_wild, -1)
            return
        if ch == " ":
            if sc_skip:
                sc_skip = False
            elif any(len(v) == sc_tok_pos for v in sc_val_cands):
                sc_skip = True
            elif sc_kind == 4:
                sc_mode = 1
            elif sc_kind not in (2, 3, 5):
                sc_mode = -1
            sc_tok_pos, sc_val_cands, sc_kind = 0, _SHELL_VAL_OPTS, 0
            return
        if ch in ":*":
            ok = sc_tok_pos and not sc_skip and sc_kind == 4
            sc_mode, sc_tok_pos, sc_wild = (1, 0, 1 if ch == ":" else 2) if ok else (-1, sc_tok_pos, sc_wild)
            return
        if not sc_skip:
            sc_val_cands = _filt(sc_val_cands, sc_tok_pos, ch)
            if sc_tok_pos == 0:
                sc_minus, sc_kind = ch == "-", 1 if ch in "-+" else -1
            elif sc_kind == 1:
                c = 4 if (ch == "c" and sc_minus) else (3 if ch.isalpha() else -1)
                sc_kind = 2 if (ch == "-" and sc_minus) else c
            elif sc_kind == 2:
                sc_kind = 5 if ch == "=" else (2 if (ch.isalpha() or ch == "-") else -1)
            elif sc_kind == 3:
                sc_kind = 4 if (ch == "c" and sc_minus) else (3 if ch.isalpha() else -1)
            elif sc_kind == 4 and not ch.isalpha():
                sc_kind = -1
        sc_tok_pos += 1

    def feed_rest(ch: str) -> None:
        nonlocal wide_st
        if is_shell and sc_mode != -1:
            feed_shell_c(ch)
        if ch == " ":
            wide_st = 3 if wide_st == 1 else wide_st
        elif ch == ":" and wide_st == 0:
            wide_st = 1
        else:
            wide_st = 2 if (ch == "*" and wide_st in (0, 1, 2)) else 3

    def finish_tok() -> None:
        nonlocal in_rest, prog_group, is_shell, wrapper, last_wrapper, wrapper_had_args, opts_done, skip_next, need_dur
        if not in_tok:
            return
        if skip_next:
            skip_next, wrapper_had_args = False, True
        elif wrapper is not None and not opts_done and starts_dash:
            wrapper_had_args = True
            ef = next((f for f in flag_cands if len(f) == tok_pos), None)
            opts_done, skip_next = opts_done or ef == "--", skip_next or (ef is not None and ef != "--")
        elif assign_st == 2:
            pass
        elif need_dur:
            need_dur, opts_done, wrapper, wrapper_had_args = False, False, None, True
        else:
            exact = next((n for n in name_cands if len(n) == name_pos), None)
            if exact in _WRAPPER_VAL_OPTS:
                wrapper = last_wrapper = exact
                wrapper_had_args, opts_done, need_dur = False, False, exact == "timeout"
            else:
                if exact is not None:
                    prog_group, is_shell = _PROGRAM_TO_GROUP[exact], exact in _SHELLS
                elif ver_ph == 2:
                    prog_group = "interpreter-or-shell"
                in_rest = True
        reset_tok()

    for ch in _trim_ws(chars):
        unres_cands, raw_pos = _filt(unres_cands, raw_pos, ch), raw_pos + 1
        if in_rest:
            feed_rest(ch)
            continue
        if quote:
            quote = "" if ch == quote else quote
            continue
        if assign_st == 2 and ch in ("'", '"'):
            quote = ch
            continue
        if ch == " ":
            finish_tok()
            continue
        if ch in ":*":
            finish_tok()
            if not in_rest:
                if last_wrapper is not None:
                    prog_group, is_shell = _PROGRAM_TO_GROUP[last_wrapper], False
                in_rest = True
            feed_rest(ch)
            continue
        in_tok = True
        if tok_pos == 0:
            starts_dash, assign_st = ch == "-", 1 if (ch.isalpha() or ch == "_") else 3
        elif assign_st == 1:
            assign_st = 2 if ch == "=" else (1 if (ch.isalnum() or ch == "_") else 3)
        flag_cands, tok_pos = _filt(flag_cands, tok_pos, ch), tok_pos + 1
        if ch == "/":
            name_cands, name_pos, ver_cands, ver_ph = _SHELL_NAMES, 0, _INTERP_PREFIXES, 0
            continue
        name_cands = _filt(name_cands, name_pos, ch)
        if ver_ph == 0:
            if ver_cands and any(len(v) == name_pos for v in ver_cands) and ch.isdigit():
                ver_ph = 2
            else:
                ver_cands = _filt(ver_cands, name_pos, ch)
                ver_ph = 0 if ver_cands else -1
        elif ver_ph == 2:
            ver_ph = 2 if ch.isdigit() else (3 if ch == "." else -1)
        elif ver_ph == 3:
            ver_ph = 2 if ch.isdigit() else -1
        name_pos += 1

    if any(len(u) == raw_pos for u in unres_cands):
        return "unrestricted-shell"
    finish_tok()
    if not in_rest and last_wrapper is not None:
        return "narrow" if wrapper_had_args else _PROGRAM_TO_GROUP[last_wrapper]
    if is_shell and sc_mode == 1 and sc_wild == 2:
        return "unrestricted-shell"
    return "ungrouped" if prog_group == "ungrouped" else (prog_group if wide_st in (0, 2) else "narrow")


def classify_file_rule_stream(
    chars: Iterator[str], *, home: Path | None = None, allow_single_slash_root: bool = False
) -> str:
    """Classify a file allow rule from a character stream without buffering rule text."""
    home_cands = (*_HOME_PATTERNS, *_ROOT_PATTERNS) if allow_single_slash_root else _HOME_PATTERNS
    if home is not None and (hs := home.as_posix().strip("/")):
        p2 = ("//{}", "//{}/", "//{}/*", "//{}/**")
        pats = ("/{}", "/{}/", "/{}/*", "/{}/**", *p2) if allow_single_slash_root else p2
        home_cands = (*home_cands, *(p.format(hs) for p in pats))
    pos, active, hit = 0, [(m, 0) for m in _CRED_MARKERS], False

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
        active = [*nxt, *((m, 0) for m in _CRED_MARKERS)] if ch == "/" else nxt

    for ch in _trim_ws(chars):
        norm = "/" if ch == "\\" else ch
        home_cands, pos = _filt(home_cands, pos, norm), pos + 1
        if not hit:
            step(norm.lower())
    if not hit:
        step("/")
    ok = hit or any(len(h) == pos for h in home_cands)
    return "file-rule-on-home-or-credential-location" if ok else "ungrouped"


def classify_mcp_rule_stream(
    chars: Iterator[str], *, allow_colon_sep: bool = False, allow_dunder: bool = False, non_empty_first: bool = False
) -> str:
    """Classify an MCP allow rule from a character stream without buffering rule text."""
    non_empty = has_sep = saw_first_seg = False
    end_st = 0
    for ch in _trim_ws(chars):
        non_empty = True
        if ch in "/:":
            has_sep, end_st = has_sep or ch == "/" or allow_colon_sep, 2
        elif allow_dunder and ch == "_":
            if end_st == 1:
                if non_empty_first and not saw_first_seg:
                    return "ungrouped"
                has_sep, end_st = True, 2
            else:
                end_st = 1
        elif ch == "*" and end_st == 2:
            end_st = 3
        else:
            saw_first_seg, end_st = saw_first_seg or not has_sep, 0
    return "whole-tool-server" if non_empty and (not has_sep or end_st == 3) else "ungrouped"


def classify_claude_allow_rule_stream(
    chars: Iterator[str], *, home: Path | None = None, shell_only: bool = False
) -> str:
    """Classify a Claude Code allow rule directly from a character stream without buffering text."""
    it = _trim_ws(chars)
    bare_cands = ("Bash",) if shell_only else ("Bash", *_BARE_TOOLS)
    pref_cands = ("Bash(",) if shell_only else ("Bash(", "Read(", "Edit(", "Write(", "mcp__")
    pos = 0
    for ch in it:
        bare_cands, pref_cands = _filt(bare_cands, pos, ch), _filt(pref_cands, pos, ch)
        hit = next((p for p in pref_cands if len(p) == pos + 1), None)
        if hit == "mcp__":
            return classify_mcp_rule_stream(it, allow_dunder=True, non_empty_first=True)
        if hit is not None:
            try:
                inner = _paren_inner_chars(it)
                return (
                    classify_shell_rule_stream(inner) if hit == "Bash(" else classify_file_rule_stream(inner, home=home)
                )
            except _NoCloseParen:
                return "ungrouped"
        pos += 1
        if not bare_cands and not pref_cands:
            return "ungrouped"
    exact = next((b for b in bare_cands if len(b) == pos), None)
    return "unrestricted-shell" if exact == "Bash" else ("bare-tool-name" if exact is not None else "ungrouped")


def stream_json_rule(stream: JsonStream, classify: Callable[[Iterator[str]], str]) -> tuple[bytes, str]:
    """Stream one JSON rule string through SHA-256 and `classify`, returning `(digest, group)`."""
    if stream.ws() != 34:
        raise BadJson
    stream._next()  # noqa: SLF001 - consume opening quote for zero-buffer rule streaming
    digest = hashlib.sha256()

    def _chars() -> Iterator[str]:
        while (ch := stream._next_string_char()) is not None:  # noqa: SLF001
            digest.update(ch.encode("utf-8"))
            yield ch

    it = _chars()
    group = classify(it)
    any(False for _ in it)
    return (digest.digest()[:16], group)

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

_TOKEN_PATTERNS = (
    re.compile(r"sk-(?:ant|proj)-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\b(?:gh[pousr]|npm|hf)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgl(?:pat|ptt|dt|rt|oas)-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bya29\.[A-Za-z0-9._-]{20,}"),
    re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)
_ARMOR_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_BASE64_BODY_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")
_ESCAPED_NEWLINE_RE = re.compile(r"\\[rn]")
_ARMOR_LOOKAHEAD = 5
_ASSIGN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\"([^\"\n]+)\"|'([^'\n]+)'|([^\s#\"'`]+))")
_CRED_NAME_RE = re.compile(
    r"(?:^|_)(?:API_KEY|API_TOKEN|ACCESS_KEY|AUTH_TOKEN|CLIENT_SECRET|PRIVATE_KEY"
    r"|SECRET_KEY|WEBHOOK_SECRET|PASSWORD|PASSWD|TOKEN|SECRET)(?:$|_)",
    re.IGNORECASE,
)
_HOME_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:/[Uu]sers/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:[\\/][Uu]sers[\\/][A-Za-z0-9._-]+)"
)
_HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_PLACEHOLDERS = ("example", "placeholder", "changeme", "redacted", "dummy", "fake", "your_", "xxx")
_SKIP_DIRS = frozenset({".git", ".pytest_cache", ".ruff_cache", "__pycache__"})


def _looks_like_credential_value(value: str, *, quoted: bool) -> bool:
    if len(value) < 12 or value.startswith(("$", "<", "{", "os.", "env.", "args.", "http://", "https://")):
        return False
    if not quoted and any(ch in value for ch in "()[]{}"):
        return False
    lower = value.lower()
    if any(word in lower for word in _PLACEHOLDERS):
        return False
    classes = sum((any(c.isdigit() for c in value), any(c.isupper() for c in value), any(c.islower() for c in value)))
    return classes >= 2


def load_denylist(path: Path) -> list[str]:
    """Load non-empty, non-comment terms from a local denylist file."""
    if not path.is_file():
        raise ValueError(f"denylist file not found: {path}")
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def parse_diff_added_lines(diff_text: str) -> list[tuple[str, int, str]]:
    """Extract (file_path, new_line_number, line_text) tuples for added lines in a unified diff."""
    results: list[tuple[str, int, str]] = []
    current_file: str | None = None
    line_no = old_rem = new_rem = 0
    for line in diff_text.splitlines():
        if old_rem == 0 and new_rem == 0:
            if line.startswith("+++ "):
                target = line[4:].strip()
                current_file = None if target == "/dev/null" else (target[2:] if target.startswith("b/") else target)
            elif line.startswith("@@ "):
                match = _HUNK_RE.match(line)
                if match is not None:
                    old_rem = int(match.group(1)) if match.group(1) is not None else 1
                    line_no = int(match.group(2))
                    new_rem = int(match.group(3)) if match.group(3) is not None else 1
            continue
        if line.startswith("+"):
            if current_file is not None:
                results.append((current_file, line_no, line[1:]))
            line_no += 1
            new_rem = max(0, new_rem - 1)
        elif line.startswith("-"):
            old_rem = max(0, old_rem - 1)
        elif line.startswith(" "):
            line_no += 1
            old_rem = max(0, old_rem - 1)
            new_rem = max(0, new_rem - 1)
    return results


def _has_armor_with_body(lines: list[tuple[int, str]], index: int) -> bool:
    match = _ARMOR_RE.search(lines[index][1])
    if match is None:
        return False
    tail = _ESCAPED_NEWLINE_RE.sub(" ", lines[index][1][match.end() :])
    if _BASE64_BODY_RE.search(tail):
        return True
    return any(
        _BASE64_BODY_RE.search(_ESCAPED_NEWLINE_RE.sub(" ", next_text))
        for _, next_text in lines[index + 1 : index + 1 + _ARMOR_LOOKAHEAD]
    )


def scan_lines(file_label: str, lines: list[tuple[int, str]], denylist: list[str] | None = None) -> list[str]:
    """Tripwire scanning numbered lines for known INV-A shapes (not a guarantee); reports file, line, and kind only."""
    deny_lower = [term.lower() for term in (denylist or [])]
    findings: list[str] = []
    for index, (lineno, text) in enumerate(lines):
        if any(pat.search(text) for pat in _TOKEN_PATTERNS) or _has_armor_with_body(lines, index):
            findings.append(f"{file_label}:{lineno}: token-shaped-string")
        for match in _ASSIGN_RE.finditer(text):
            quoted = match.group(2) is not None or match.group(3) is not None
            val = match.group(2) or match.group(3) or match.group(4) or ""
            if _CRED_NAME_RE.search(match.group(1)) and _looks_like_credential_value(val, quoted=quoted):
                findings.append(f"{file_label}:{lineno}: credential-assignment")
                break
        if _HOME_PATH_RE.search(text):
            findings.append(f"{file_label}:{lineno}: absolute-home-path")
        if deny_lower and any(term in text.lower() for term in deny_lower):
            findings.append(f"{file_label}:{lineno}: denylist-term")
    return findings


def check_no_values(paths: list[Path], *, denylist: list[str] | None = None) -> list[str]:
    """Tripwire for known credential-shaped values and paths (INV-A), not a guarantee; never reports matched text."""
    targets: list[Path] = []
    for item in paths:
        if item.is_file():
            targets.append(item)
        elif item.is_dir():
            targets.extend(p for p in sorted(item.rglob("*")) if p.is_file() and not _SKIP_DIRS.intersection(p.parts))

    findings: list[str] = []
    for path in targets:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        findings.extend(scan_lines(str(path), list(enumerate(text.splitlines(), start=1)), denylist=denylist))
    return findings


def _git_diff(repo_root: Path, base_ref: str) -> str:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise ValueError("git executable not found on PATH")
    result = subprocess.run(  # noqa: S603 -- fixed git binary with list arguments and timeout
        [git_bin, "diff", "--unified=0", f"{base_ref}...HEAD"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        raise ValueError(f"git diff failed for base '{base_ref}': {result.stderr.strip()}")
    return result.stdout


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for scanning a git diff or paths for INV-A credential/value leaks."""
    parser = argparse.ArgumentParser(description="Check changes for credential-shaped values (INV-A).")
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--base", type=str, default=None)
    parser.add_argument("--paths", type=Path, nargs="*", default=None)
    parser.add_argument("--denylist", type=Path, default=None)
    args = parser.parse_args(argv)

    denylist_path = args.denylist
    if denylist_path is None:
        env_path = os.environ.get("VIGIL_DENYLIST_FILE")
        if env_path and Path(env_path).is_file():
            denylist_path = Path(env_path)

    try:
        denylist = load_denylist(denylist_path) if denylist_path is not None else []
        if args.base:
            by_file: dict[str, list[tuple[int, str]]] = {}
            for file_path, lineno, line_text in parse_diff_added_lines(_git_diff(args.root, args.base)):
                by_file.setdefault(file_path, []).append((lineno, line_text))
            findings = [f for fp, lines in by_file.items() for f in scan_lines(fp, lines, denylist=denylist)]
        else:
            findings = check_no_values(args.paths or [args.root], denylist=denylist)
    except ValueError as exc:
        print(str(exc))
        return 1

    for item in findings:
        print(item)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())

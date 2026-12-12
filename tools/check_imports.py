from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

SRC_STDLIB_ALLOWLIST = frozenset(
    (
        "__future__ abc argparse base64 bisect calendar collections collections.abc configparser "
        "contextlib copy csv dataclasses datetime decimal difflib enum errno fnmatch functools glob "
        "hashlib heapq hmac html io ipaddress itertools json logging math operator os os.path pathlib "
        "platform plistlib posixpath pprint pwd re secrets stat string struct sys tempfile textwrap time "
        "tomllib types typing unicodedata uuid"
    ).split()
)
RUNSTATE_ONLY_MODULES = frozenset({"subprocess", "ctypes"})
SQLITE_OPENER = "vigil/readers/_sqlite.py"
"""The one src/ file that may import sqlite3 (owner, 2026-12-11): a read-only opener the readers share."""
FORBIDDEN_SRC_AREAS = frozenset({"tools", "tests"})
FORBIDDEN_TOOLS_AREAS = frozenset({"src", "vigil", "tests"})
FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__"})
FORBIDDEN_OS_ATTRS = frozenset({"system", "popen", "fork", "forkpty"})
NO_PROC_ENV_PACKAGES = frozenset({"vigil.discovery", "vigil.readers", "vigil.report"})
FORBIDDEN_ENV_OS_ATTRS = frozenset({"environ", "environb", "getenv", "getenvb", "get_exec_path"})
FORBIDDEN_ENV_PATH_ATTRS = frozenset({"expandvars", "expanduser"})
PATHLIB_HOME_CLASSES = frozenset({"Path", "PosixPath", "WindowsPath"})
FORBIDDEN_ARGV_SYS_ATTRS = frozenset({"argv", "orig_argv"})
VIGIL_ALLOWED_IMPORTS: dict[str, frozenset[str]] = {
    "vigil.registry": frozenset({"vigil.registry"}),
    "vigil.record": frozenset({"vigil.record"}),
    "vigil.runstate": frozenset({"vigil.runstate", "vigil.registry"}),
    "vigil.discovery": frozenset({"vigil.discovery", "vigil.registry"}),
    "vigil.readers": frozenset({"vigil.readers", "vigil.registry", "vigil.record.vocab"}),
    "vigil.scan": frozenset({"vigil"}),
    "vigil.report": frozenset({"vigil.report", "vigil.record"}),
}


def _is_forbidden_os_attr(name: str) -> bool:
    return name in FORBIDDEN_OS_ATTRS or name.startswith(("exec", "spawn", "posix_spawn"))


def _module_package_parts(path: Path, root: Path) -> list[str]:
    parts = list(path.relative_to(root).with_suffix("").parts)
    return parts[:-1]


def _vigil_subpackage(path: Path, root: Path) -> str | None:
    parts = path.relative_to(root).with_suffix("").parts
    return f"vigil.{parts[1]}" if len(parts) >= 2 and parts[0] == "vigil" else None


def _resolve_relative(package_parts: list[str], level: int, module: str | None) -> str | None:
    if level == 0:
        return module
    drop = level - 1
    if drop > len(package_parts):
        return None
    base = package_parts[: len(package_parts) - drop]
    return ".".join([*base, *module.split(".")]) if module else ".".join(base)


def _iter_import_targets(tree: ast.Module, package_parts: list[str]) -> list[tuple[int, str, bool]]:
    targets: list[tuple[int, str, bool]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                targets.append((node.lineno, alias.name, True))
        elif isinstance(node, ast.ImportFrom):
            resolved = _resolve_relative(package_parts, node.level, node.module)
            if resolved is None:
                targets.append((node.lineno, "<invalid-relative-import>", False))
            elif resolved in {"vigil", "vigil.record"}:
                for alias in node.names:
                    targets.append((node.lineno, f"{resolved}.{alias.name}", False))
            elif resolved:
                targets.append((node.lineno, resolved, False))
            else:
                for alias in node.names:
                    targets.append((node.lineno, alias.name, False))
    return targets


def _check_src_target(rel: Path, lineno: int, target: str, current_pkg: str | None, *, is_plain: bool) -> str | None:
    if target == "<invalid-relative-import>":
        return f"{rel}:{lineno}: relative import escapes package root"
    parts = target.split(".")
    top = parts[0]
    if top in FORBIDDEN_SRC_AREAS:
        return f"{rel}:{lineno}: src/ may not import '{top}'"
    if top == "sqlite3":
        return (
            None if rel.as_posix() == SQLITE_OPENER else f"{rel}:{lineno}: 'sqlite3' is only allowed in {SQLITE_OPENER}"
        )
    if target in RUNSTATE_ONLY_MODULES:
        return (
            None if current_pkg == "vigil.runstate" else f"{rel}:{lineno}: '{target}' is only allowed in vigil.runstate"
        )
    if top == "vigil":
        if is_plain and current_pkg != "vigil.scan":
            return f"{rel}:{lineno}: plain 'import {target}' is forbidden outside vigil.scan; use 'from ... import'"
        if current_pkg not in VIGIL_ALLOWED_IMPORTS:
            return f"{rel}:{lineno}: unlisted vigil subpackage '{current_pkg or 'vigil'}' may not import '{target}'"
        allowed = VIGIL_ALLOWED_IMPORTS[current_pkg]
        if not any(target == entry or target.startswith(f"{entry}.") for entry in allowed):
            return f"{rel}:{lineno}: '{current_pkg}' may not import '{target}'"
        return None
    if target not in SRC_STDLIB_ALLOWLIST:
        return f"{rel}:{lineno}: module '{target}' is not in the src/ stdlib allowlist"
    return None


def _check_tools_target(rel: Path, lineno: int, target: str) -> str | None:
    if target == "<invalid-relative-import>":
        return f"{rel}:{lineno}: relative import escapes package root"
    top = target.split(".")[0]
    if top in FORBIDDEN_TOOLS_AREAS:
        return f"{rel}:{lineno}: tools/ may not import '{top}'"
    # tools/ uses the running interpreter's stdlib set (CI pins Python 3.11, the minimum).
    if top != "tools" and top not in sys.stdlib_module_names:
        return f"{rel}:{lineno}: non-stdlib import '{target}' in tools/"
    return None


def _check_src_ast_calls(rel: Path, tree: ast.Module, current_pkg: str | None) -> list[str]:
    os_aliases = {"os"}
    os_path_aliases = {"posixpath"}
    pathlib_aliases = {"pathlib"}
    path_cls_aliases: dict[str, str] = {}
    sys_aliases = {"sys"}
    importlib_aliases = {"importlib"}
    builtins_aliases = {"builtins"}
    no_proc_env = current_pkg in NO_PROC_ENV_PACKAGES
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "os":
                    os_aliases.add(bound)
                elif alias.name == "os.path":
                    if alias.asname:
                        os_path_aliases.add(alias.asname)
                    else:
                        os_aliases.add("os")
                elif alias.name == "posixpath":
                    os_path_aliases.add(bound)
                elif alias.name == "pathlib":
                    pathlib_aliases.add(bound)
                elif alias.name == "sys":
                    sys_aliases.add(bound)
                elif alias.name == "importlib":
                    importlib_aliases.add(bound)
                elif alias.name == "builtins":
                    builtins_aliases.add(bound)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "os":
            for alias in node.names:
                if _is_forbidden_os_attr(alias.name):
                    violations.append(f"{rel}:{node.lineno}: forbidden os import 'os.{alias.name}' in src/")
                elif no_proc_env and alias.name in FORBIDDEN_ENV_OS_ATTRS:
                    violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read 'os.{alias.name}'")
                elif alias.name == "path":
                    os_path_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module in {"os.path", "posixpath"}:
            for alias in node.names:
                if no_proc_env and alias.name in FORBIDDEN_ENV_PATH_ATTRS:
                    violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read '{node.module}.{alias.name}'")
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "pathlib":
            for alias in node.names:
                if alias.name in PATHLIB_HOME_CLASSES:
                    path_cls_aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "sys":
            for alias in node.names:
                if no_proc_env and alias.name in FORBIDDEN_ARGV_SYS_ATTRS:
                    violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read 'sys.{alias.name}'")
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "logging":
            for alias in node.names:
                if alias.name in {"handlers", "config"}:
                    violations.append(
                        f"{rel}:{node.lineno}: module 'logging.{alias.name}' is not in the src/ stdlib allowlist"
                    )

    for node in ast.walk(tree):
        if no_proc_env and isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name):
                base, attr = node.value.id, node.attr
                if base in os_aliases and attr in FORBIDDEN_ENV_OS_ATTRS:
                    violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read 'os.{attr}'")
                elif base in os_path_aliases and attr in FORBIDDEN_ENV_PATH_ATTRS:
                    violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read 'os.path.{attr}'")
                elif base in path_cls_aliases and attr == "home":
                    violations.append(
                        f"{rel}:{node.lineno}: '{current_pkg}' may not read 'pathlib.{path_cls_aliases[base]}.home'"
                    )
                elif base in sys_aliases and attr in FORBIDDEN_ARGV_SYS_ATTRS:
                    violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read 'sys.{attr}'")
                elif attr == "expanduser":
                    violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read 'expanduser'")
            elif isinstance(node.value, ast.Attribute) and isinstance(node.value.value, ast.Name):
                root_name, mid_attr, attr = node.value.value.id, node.value.attr, node.attr
                if root_name in os_aliases and mid_attr == "path" and attr in FORBIDDEN_ENV_PATH_ATTRS:
                    violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read 'os.path.{attr}'")
                elif root_name in pathlib_aliases and mid_attr in PATHLIB_HOME_CLASSES and attr == "home":
                    violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read 'pathlib.{mid_attr}.home'")
                elif attr == "expanduser":
                    violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read 'expanduser'")
            elif node.attr == "expanduser":
                violations.append(f"{rel}:{node.lineno}: '{current_pkg}' may not read 'expanduser'")
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALLS:
            violations.append(f"{rel}:{node.lineno}: forbidden call '{func.id}' in src/")
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            base, attr = func.value.id, func.attr
            if base in builtins_aliases and attr in FORBIDDEN_CALLS:
                violations.append(f"{rel}:{node.lineno}: forbidden call 'builtins.{attr}' in src/")
            elif base in importlib_aliases and attr == "import_module":
                violations.append(f"{rel}:{node.lineno}: forbidden call 'importlib.import_module' in src/")
            elif base in os_aliases and _is_forbidden_os_attr(attr):
                violations.append(f"{rel}:{node.lineno}: forbidden call 'os.{attr}' in src/")
    return violations


def check_file_imports(path: Path, root: Path, *, area: str) -> list[str]:
    """Return import boundary violations for a single Python file in the given area ('src' or 'tools')."""
    if area not in {"src", "tools"}:
        raise ValueError(f"area must be 'src' or 'tools', got {area!r}")
    rel = path.relative_to(root)
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as exc:
        return [f"{rel}:{exc.lineno}: syntax error: {exc.msg}"]

    targets = _iter_import_targets(tree, _module_package_parts(path, root))
    violations: list[str] = []
    if area == "src":
        current_pkg = _vigil_subpackage(path, root)
        if current_pkg is not None and current_pkg not in VIGIL_ALLOWED_IMPORTS:
            violations.append(f"{rel}:1: unlisted vigil subpackage '{current_pkg}' is not in VIGIL_ALLOWED_IMPORTS")
        for lineno, target, is_plain in targets:
            msg = _check_src_target(rel, lineno, target, current_pkg, is_plain=is_plain)
            if msg is not None:
                violations.append(msg)
        violations.extend(_check_src_ast_calls(rel, tree, current_pkg))
    else:
        for lineno, target, _ in targets:
            msg = _check_tools_target(rel, lineno, target)
            if msg is not None:
                violations.append(msg)
    return violations


def check_imports(src_dir: Path, tools_dir: Path) -> list[str]:
    """Return all import boundary violations found across src_dir and tools_dir."""
    violations: list[str] = []
    if src_dir.exists():
        for path in sorted(src_dir.rglob("*.py")):
            violations.extend(check_file_imports(path, src_dir, area="src"))
    if tools_dir.exists():
        for path in sorted(tools_dir.rglob("*.py")):
            violations.extend(check_file_imports(path, tools_dir, area="tools"))
    return violations


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for checking import boundaries across src/ and tools/."""
    parser = argparse.ArgumentParser(description="Check import boundaries defined in AGENTS.md.")
    parser.add_argument("--src", type=Path, default=Path("src"), help="Source directory to inspect.")
    parser.add_argument("--tools", type=Path, default=Path("tools"), help="Tools directory to inspect.")
    args = parser.parse_args(argv)

    violations = check_imports(args.src, args.tools)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

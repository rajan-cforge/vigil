from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

FORBIDDEN_SRC_MODULES = frozenset({"socket", "http", "urllib", "ssl", "pickle", "_pickle"})
FORBIDDEN_SRC_AREAS = frozenset({"tools", "tests"})
FORBIDDEN_TOOLS_AREAS = frozenset({"src", "vigil", "tests"})
FORBIDDEN_CALLS = frozenset({"eval", "exec"})
SUBPROCESS_ALLOWED_PACKAGES = frozenset({"vigil.runstate"})
VIGIL_ALLOWED_IMPORTS: dict[str, frozenset[str]] = {
    "vigil.registry": frozenset({"vigil.registry"}),
    "vigil.record": frozenset({"vigil.record"}),
    "vigil.runstate": frozenset({"vigil.runstate", "vigil.registry"}),
}


def _module_package_parts(path: Path, root: Path) -> list[str]:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        return parts[:-1]
    return parts[:-1]


def _vigil_subpackage(path: Path, root: Path) -> str | None:
    rel = path.relative_to(root).with_suffix("")
    parts = rel.parts
    if len(parts) >= 2 and parts[0] == "vigil":
        return f"vigil.{parts[1]}"
    return None


def _resolve_relative(package_parts: list[str], level: int, module: str | None) -> str | None:
    if level == 0:
        return module
    drop = level - 1
    if drop > len(package_parts):
        return None
    base = package_parts[: len(package_parts) - drop]
    if module:
        return ".".join([*base, *module.split(".")])
    return ".".join(base)


def _iter_import_targets(tree: ast.Module, package_parts: list[str]) -> list[tuple[int, str]]:
    targets: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                targets.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            resolved = _resolve_relative(package_parts, node.level, node.module)
            if resolved is None:
                targets.append((node.lineno, "<invalid-relative-import>"))
                continue
            if resolved == "vigil":
                for alias in node.names:
                    targets.append((node.lineno, f"vigil.{alias.name}"))
            elif resolved:
                targets.append((node.lineno, resolved))
            else:
                for alias in node.names:
                    targets.append((node.lineno, alias.name))
    return targets


def _check_src_target(rel: Path, lineno: int, target: str, current_pkg: str | None) -> str | None:
    if target == "<invalid-relative-import>":
        return f"{rel}:{lineno}: relative import escapes package root"
    parts = target.split(".")
    top = parts[0]
    if top in FORBIDDEN_SRC_AREAS:
        return f"{rel}:{lineno}: src/ may not import '{top}'"
    if top in FORBIDDEN_SRC_MODULES:
        return f"{rel}:{lineno}: forbidden module '{target}' in src/"
    if top == "subprocess" and current_pkg not in SUBPROCESS_ALLOWED_PACKAGES:
        return f"{rel}:{lineno}: 'subprocess' is only allowed in vigil.runstate"
    if top == "vigil":
        if current_pkg in VIGIL_ALLOWED_IMPORTS:
            allowed = VIGIL_ALLOWED_IMPORTS[current_pkg]
            target_pkg = f"vigil.{parts[1]}" if len(parts) >= 2 else "vigil"
            if target_pkg not in allowed:
                return f"{rel}:{lineno}: '{current_pkg}' may not import '{target}'"
        return None
    if top not in sys.stdlib_module_names:
        return f"{rel}:{lineno}: non-stdlib import '{target}' in src/"
    return None


def _check_tools_target(rel: Path, lineno: int, target: str) -> str | None:
    if target == "<invalid-relative-import>":
        return f"{rel}:{lineno}: relative import escapes package root"
    top = target.split(".")[0]
    if top in FORBIDDEN_TOOLS_AREAS:
        return f"{rel}:{lineno}: tools/ may not import '{top}'"
    if top != "tools" and top not in sys.stdlib_module_names:
        return f"{rel}:{lineno}: non-stdlib import '{target}' in tools/"
    return None


def _check_forbidden_calls(rel: Path, tree: ast.Module) -> list[str]:
    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALLS:
            violations.append(f"{rel}:{node.lineno}: forbidden call '{func.id}' in src/")
        elif (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "builtins"
            and func.attr in FORBIDDEN_CALLS
        ):
            violations.append(f"{rel}:{node.lineno}: forbidden call 'builtins.{func.attr}' in src/")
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

    package_parts = _module_package_parts(path, root)
    targets = _iter_import_targets(tree, package_parts)
    violations: list[str] = []
    if area == "src":
        current_pkg = _vigil_subpackage(path, root)
        for lineno, target in targets:
            msg = _check_src_target(rel, lineno, target, current_pkg)
            if msg is not None:
                violations.append(msg)
        violations.extend(_check_forbidden_calls(rel, tree))
    else:
        for lineno, target in targets:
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

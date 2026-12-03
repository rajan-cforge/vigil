from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

REQUIRED_MARKERS = ("happy", "unhappy")


def _extract_marker_name(expr: ast.expr) -> str | None:
    node = expr.func if isinstance(expr, ast.Call) else expr
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name) and node.value.id == "mark":
            return node.attr
        if (
            isinstance(node.value, ast.Attribute)
            and node.value.attr == "mark"
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id == "pytest"
        ):
            return node.attr
    return None


def _markers_from_decorators(decorators: list[ast.expr]) -> set[str]:
    markers: set[str] = set()
    for dec in decorators:
        name = _extract_marker_name(dec)
        if name is not None:
            markers.add(name)
    return markers


def _markers_from_pytestmark(tree: ast.Module) -> set[str]:
    markers: set[str] = set()
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in node.targets):
            continue
        values = node.value.elts if isinstance(node.value, ast.List | ast.Tuple) else [node.value]
        for val in values:
            name = _extract_marker_name(val)
            if name is not None:
                markers.add(name)
    return markers


def _parse_python_file(path: Path) -> ast.Module:
    source = path.read_text(encoding="utf-8")
    try:
        return ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        raise ValueError(f"{path}: syntax error at line {exc.lineno}: {exc.msg}") from exc


def find_public_functions(src_dir: Path) -> list[tuple[Path, int, str]]:
    """Return sorted (path, lineno, name) tuples for all public top-level functions under src_dir."""
    if not src_dir.exists():
        return []
    found: list[tuple[Path, int, str]] = []
    for path in sorted(src_dir.rglob("*.py")):
        tree = _parse_python_file(path)
        for node in tree.body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and not node.name.startswith("_"):
                found.append((path, node.lineno, node.name))
    return found


def find_test_cases(tests_dir: Path) -> list[tuple[str, frozenset[str]]]:
    """Return (test_name, markers) pairs for all test functions found under tests_dir."""
    if not tests_dir.exists():
        return []
    cases: list[tuple[str, frozenset[str]]] = []
    for path in sorted(tests_dir.rglob("*.py")):
        tree = _parse_python_file(path)
        module_markers = _markers_from_pytestmark(tree)
        for node in tree.body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith("test_"):
                markers = module_markers | _markers_from_decorators(node.decorator_list)
                cases.append((node.name, frozenset(markers)))
            elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
                class_markers = module_markers | _markers_from_decorators(node.decorator_list)
                for item in node.body:
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef) and item.name.startswith("test_"):
                        markers = class_markers | _markers_from_decorators(item.decorator_list)
                        cases.append((item.name, frozenset(markers)))
    return cases


def check_test_names(src_dir: Path, tests_dir: Path) -> list[str]:
    """Return violation messages for public functions in src_dir lacking named happy and unhappy tests."""
    try:
        functions = find_public_functions(src_dir)
    except ValueError as exc:
        return [str(exc)]
    if not functions:
        return []
    try:
        test_cases = find_test_cases(tests_dir)
    except ValueError as exc:
        return [str(exc)]

    violations: list[str] = []
    for path, lineno, fn_name in functions:
        rel = path.relative_to(src_dir)
        pattern = re.compile(rf"(?:^|_){re.escape(fn_name)}(?:$|_)")
        matching = [markers for test_name, markers in test_cases if pattern.search(test_name)]
        if not matching:
            violations.append(f"{rel}:{lineno}: {fn_name}: no test whose name contains '{fn_name}'")
            continue
        present = set().union(*matching)
        missing = [marker for marker in REQUIRED_MARKERS if marker not in present]
        if missing:
            missing_text = ", ".join(missing)
            violations.append(f"{rel}:{lineno}: {fn_name}: missing required test marker(s): {missing_text}")
    return violations


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for checking public function test names and markers."""
    parser = argparse.ArgumentParser(
        description="Check that every public function in src/ has happy and unhappy tests."
    )
    parser.add_argument("--src", type=Path, default=Path("src"), help="Source directory to inspect.")
    parser.add_argument("--tests", type=Path, default=Path("tests"), help="Tests directory to inspect.")
    args = parser.parse_args(argv)

    violations = check_test_names(args.src, args.tests)
    for item in violations:
        print(item)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

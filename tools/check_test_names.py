from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

REQUIRED_MARKERS = ("happy", "unhappy")


def _camel_to_snake(name: str) -> str:
    step1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step1).lower()


def _symbol_patterns(name: str) -> tuple[re.Pattern[str], ...]:
    variants = {name.lower(), _camel_to_snake(name)}
    return tuple(re.compile(rf"(?:^|_){re.escape(v)}(?:$|_)", re.IGNORECASE) for v in sorted(variants))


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


def _markers_from_param_call(call: ast.Call) -> set[str]:
    markers: set[str] = set()
    for node in ast.walk(call):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        is_param = (isinstance(func, ast.Name) and func.id == "param") or (
            isinstance(func, ast.Attribute) and func.attr == "param"
        )
        if not is_param:
            continue
        for kw in node.keywords:
            if kw.arg != "marks":
                continue
            vals = kw.value.elts if isinstance(kw.value, ast.List | ast.Tuple) else [kw.value]
            for val in vals:
                name = _extract_marker_name(val)
                if name is not None:
                    markers.add(name)
    return markers


def _markers_from_decorators(decorators: list[ast.expr]) -> set[str]:
    markers: set[str] = set()
    for dec in decorators:
        name = _extract_marker_name(dec)
        if name is not None:
            markers.add(name)
        if name == "parametrize" and isinstance(dec, ast.Call):
            markers.update(_markers_from_param_call(dec))
    return markers


def _parse_python_file(path: Path) -> ast.Module:
    source = path.read_text(encoding="utf-8")
    try:
        return ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        raise ValueError(f"{path}: syntax error at line {exc.lineno}: {exc.msg}") from exc


def find_public_symbols(src_dir: Path) -> list[tuple[Path, int, str]]:
    """Return sorted (path, lineno, name) tuples for public functions, classes, and methods in src_dir."""
    if not src_dir.exists():
        return []
    found: list[tuple[Path, int, str]] = []
    for path in sorted(src_dir.rglob("*.py")):
        tree = _parse_python_file(path)
        for node in tree.body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and not node.name.startswith("_"):
                found.append((path, node.lineno, node.name))
            elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                found.append((path, node.lineno, node.name))
                for item in node.body:
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef) and not item.name.startswith("_"):
                        found.append((path, item.lineno, item.name))
    return found


def find_test_cases(tests_dir: Path) -> list[tuple[str, frozenset[str]]]:
    """Return (test_name, markers) pairs for test functions under tests_dir, ignoring module-level pytestmark."""
    if not tests_dir.exists():
        return []
    cases: list[tuple[str, frozenset[str]]] = []
    for path in sorted(tests_dir.rglob("*.py")):
        tree = _parse_python_file(path)
        for node in tree.body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith("test_"):
                cases.append((node.name, frozenset(_markers_from_decorators(node.decorator_list))))
            elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
                class_markers = _markers_from_decorators(node.decorator_list)
                for item in node.body:
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef) and item.name.startswith("test_"):
                        markers = class_markers | _markers_from_decorators(item.decorator_list)
                        cases.append((item.name, frozenset(markers)))
    return cases


def check_test_names(src_dir: Path, tests_dir: Path) -> list[str]:
    """Return violations for public functions and classes in src_dir lacking named happy and unhappy tests."""
    try:
        symbols = find_public_symbols(src_dir)
    except ValueError as exc:
        return [str(exc)]
    if not symbols:
        return []
    try:
        test_cases = find_test_cases(tests_dir)
    except ValueError as exc:
        return [str(exc)]

    violations: list[str] = []
    for path, lineno, symbol_name in symbols:
        rel = path.relative_to(src_dir)
        patterns = _symbol_patterns(symbol_name)
        matching = [markers for test_name, markers in test_cases if any(p.search(test_name) for p in patterns)]
        if not matching:
            violations.append(f"{rel}:{lineno}: {symbol_name}: no test whose name contains '{symbol_name}'")
            continue
        present = set().union(*matching)
        missing = [marker for marker in REQUIRED_MARKERS if marker not in present]
        if missing:
            missing_text = ", ".join(missing)
            violations.append(f"{rel}:{lineno}: {symbol_name}: missing required test marker(s): {missing_text}")
    return violations


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for checking public symbol test names and markers."""
    parser = argparse.ArgumentParser(
        description="Check that every public function and class in src/ has happy and unhappy tests."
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

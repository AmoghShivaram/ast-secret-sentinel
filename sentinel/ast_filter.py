"""AST Context Filter for Python source files.

Parses Python files with `ast.parse()` and inspects parent AST nodes of
every `detect-secrets` finding to classify whether the literal lives inside:
- `tests/` or test files (`test_*.py`, `*_test.py`)
- a `mock` / `fixture` function or class
- a docstring (`Expr(Constant(str))` as first statement of module/class/func)
- production config/code

This reduces false positives by tagging each finding with a `context` and
`confidence` (`LOW`, `MEDIUM`, `HIGH`).
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

ContextType = Literal["test_file", "mock_fixture", "docstring", "production"]
ConfidenceLevel = Literal["LOW", "MEDIUM", "HIGH"]


@dataclass(frozen=True)
class ASTContextResult:
    """Classification result for a secret finding's AST context."""

    context: ContextType
    confidence: ConfidenceLevel
    reason: str
    is_false_positive_likely: bool


def _is_test_path(file_path: str) -> bool:
    p = Path(file_path)
    parts = [part.lower() for part in p.parts]
    name = p.name.lower()
    return (
        "tests" in parts
        or "test" in parts
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
    )


def _is_docstring_node(node: ast.AST, parent: ast.AST | None) -> bool:
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return False
    if not isinstance(parent, ast.Expr):
        return False
    return True


def _has_mock_or_fixture_ancestor(ancestors: list[ast.AST]) -> str | None:
    for anc in ancestors:
        if isinstance(anc, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name_lower = anc.name.lower()
            if "mock" in name_lower or "fixture" in name_lower or "fake" in name_lower or "dummy" in name_lower:
                return f"Inside function '{anc.name}'"
            for dec in anc.decorator_list:
                dec_str = ast.unparse(dec).lower() if hasattr(ast, "unparse") else ""
                if "fixture" in dec_str or "mock" in dec_str or "patch" in dec_str:
                    return f"Decorated with '@{dec_str}'"
        elif isinstance(anc, ast.ClassDef):
            name_lower = anc.name.lower()
            if "mock" in name_lower or "fake" in name_lower or "test" in name_lower:
                return f"Inside class '{anc.name}'"
    return None


def classify_finding_context(
    file_path: str,
    line_number: int,
    source_code: str | None = None,
) -> ASTContextResult:
    """Classify the AST context of a finding at `file_path:line_number`."""
    if _is_test_path(file_path):
        return ASTContextResult(
            context="test_file",
            confidence="LOW",
            reason="Located inside test directory or test file",
            is_false_positive_likely=True,
        )

    if source_code is None:
        try:
            source_code = Path(file_path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ASTContextResult(
                context="production",
                confidence="HIGH",
                reason="Unable to read file for AST inspection; defaulting to production",
                is_false_positive_likely=False,
            )

    if not file_path.endswith(".py"):
        return ASTContextResult(
            context="production",
            confidence="HIGH",
            reason="Non-Python file treated as production config/code",
            is_false_positive_likely=False,
        )

    try:
        tree = ast.parse(source_code, filename=file_path)
    except SyntaxError:
        return ASTContextResult(
            context="production",
            confidence="MEDIUM",
            reason="Python syntax error prevented AST parsing",
            is_false_positive_likely=False,
        )

    # Build parent map and find nodes on the target line
    parent_map: dict[int, ast.AST] = {}
    target_nodes: list[ast.AST] = []

    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent_map[id(child)] = node
        if getattr(node, "lineno", None) == line_number:
            target_nodes.append(node)

    for node in target_nodes:
        parent = parent_map.get(id(node))
        # Check docstring: Expr(Constant(str))
        if _is_docstring_node(node, parent):
            return ASTContextResult(
                context="docstring",
                confidence="LOW",
                reason="Literal appears inside a docstring or standalone string expression",
                is_false_positive_likely=True,
            )

        # Walk ancestors
        ancestors: list[ast.AST] = []
        curr: ast.AST | None = node
        while curr is not None:
            p = parent_map.get(id(curr))
            if p is not None:
                ancestors.append(p)
            curr = p

        mock_reason = _has_mock_or_fixture_ancestor(ancestors)
        if mock_reason:
            return ASTContextResult(
                context="mock_fixture",
                confidence="LOW",
                reason=mock_reason,
                is_false_positive_likely=True,
            )

    return ASTContextResult(
        context="production",
        confidence="HIGH",
        reason="Active production code or configuration",
        is_false_positive_likely=False,
    )

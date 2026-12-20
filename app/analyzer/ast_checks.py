"""Python AST-based quality, bug-risk, and complexity checks."""

from __future__ import annotations

import ast
from collections.abc import Iterable

from app.schemas import CodeMetrics, Finding

SHADOWED_BUILTINS = {"id", "list", "dict", "set", "str", "int", "type", "input", "filter", "map"}
MUTABLE_DEFAULTS = (ast.List, ast.Dict, ast.Set)
BRANCH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.ExceptHandler,
    ast.With,
    ast.AsyncWith,
    ast.IfExp,
)
NESTING_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)


def _line_snippet(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:140]
    return ""


def _cyclomatic_complexity(node: ast.AST) -> int:
    """Compute simplified McCabe cyclomatic complexity for a function node."""
    complexity = 1
    for child in ast.walk(node):
        if isinstance(child, BRANCH_NODES):
            complexity += 1
        elif isinstance(child, ast.BoolOp):
            complexity += max(0, len(child.values) - 1)
        elif isinstance(child, ast.comprehension):
            complexity += 1 + len(child.ifs)
    return complexity


def _max_nesting_depth(node: ast.AST, depth: int = 0) -> int:
    max_depth = depth
    for child in ast.iter_child_nodes(node):
        next_depth = depth + 1 if isinstance(child, NESTING_NODES) else depth
        # Treat elif chains as the same logical nesting level as their parent if
        if (
            isinstance(node, ast.If)
            and isinstance(child, ast.If)
            and child in node.orelse
            and len(node.orelse) == 1
        ):
            next_depth = depth
        child_depth = _max_nesting_depth(child, next_depth)
        max_depth = max(max_depth, child_depth)
    return max_depth


def _collect_loaded_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            # Track root module attribute references (e.g., os.path)
            root = node
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name):
                names.add(root.id)
    return names


def _check_unused_imports(tree: ast.AST, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    used_names = _collect_loaded_names(tree)
    # Also respect __all__ exports if defined
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id == "__all__"
                    and isinstance(node.value, (ast.List, ast.Tuple, ast.Set))
                ):
                    for elt in node.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            used_names.add(elt.value)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                if bound not in used_names and not bound.startswith("_"):
                    findings.append(
                        Finding(
                            rule_id="PY-007",
                            title=f"Unused import '{alias.name}'",
                            severity="low",
                            category="maintainability",
                            line=node.lineno,
                            snippet=_line_snippet(lines, node.lineno),
                            explanation="Unused imports add noise, slow startup slightly, and obscure actual dependencies.",
                            suggestion=f"Remove unused import '{alias.name}' or export it via __all__ if intentional.",
                        )
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            for alias in node.names:
                if alias.name == "*":
                    findings.append(
                        Finding(
                            rule_id="PY-008",
                            title="Wildcard import obscures namespace",
                            severity="medium",
                            category="maintainability",
                            line=node.lineno,
                            snippet=_line_snippet(lines, node.lineno),
                            explanation="Wildcard imports pull unknown symbols into scope and can silently shadow names.",
                            suggestion="Import only the explicit symbols needed from this module.",
                        )
                    )
                    continue
                bound = alias.asname or alias.name
                if bound not in used_names and not bound.startswith("_"):
                    findings.append(
                        Finding(
                            rule_id="PY-007",
                            title=f"Unused import '{alias.name}'",
                            severity="low",
                            category="maintainability",
                            line=node.lineno,
                            snippet=_line_snippet(lines, node.lineno),
                            explanation="Unused imports add noise and make dependency reviews harder.",
                            suggestion=f"Remove unused import '{alias.name}' if it is no longer required.",
                        )
                    )
    return findings


def _check_function_nodes(
    funcs: Iterable[ast.FunctionDef | ast.AsyncFunctionDef], lines: list[str]
) -> tuple[list[Finding], list[int], int]:
    findings: list[Finding] = []
    complexities: list[int] = []
    deepest_nesting = 0

    for fn in funcs:
        cc = _cyclomatic_complexity(fn)
        complexities.append(cc)
        nesting = _max_nesting_depth(fn)
        deepest_nesting = max(deepest_nesting, nesting)
        end_line = getattr(fn, "end_lineno", fn.lineno)
        span = max(1, end_line - fn.lineno + 1)

        if cc >= 15:
            findings.append(
                Finding(
                    rule_id="PY-001",
                    title=f"Very high cyclomatic complexity ({cc}) in '{fn.name}'",
                    severity="high",
                    category="maintainability",
                    line=fn.lineno,
                    snippet=_line_snippet(lines, fn.lineno),
                    explanation=f"Function '{fn.name}' has {cc} independent execution paths, making it hard to reason about and test thoroughly.",
                    suggestion="Decompose branching logic into smaller, single-purpose helper functions or a lookup map.",
                )
            )
        elif cc >= 10:
            findings.append(
                Finding(
                    rule_id="PY-001",
                    title=f"High cyclomatic complexity ({cc}) in '{fn.name}'",
                    severity="medium",
                    category="maintainability",
                    line=fn.lineno,
                    snippet=_line_snippet(lines, fn.lineno),
                    explanation=f"Function '{fn.name}' has {cc} branches; functions above 10 are typically harder to maintain.",
                    suggestion="Extract cohesive sub-steps into helper functions and use early returns to flatten branches.",
                )
            )

        if span > 60:
            findings.append(
                Finding(
                    rule_id="PY-002",
                    title=f"Long function '{fn.name}' ({span} lines)",
                    severity="medium",
                    category="maintainability",
                    line=fn.lineno,
                    snippet=_line_snippet(lines, fn.lineno),
                    explanation="Long functions mix multiple responsibilities and make code reviews and unit testing slower.",
                    suggestion="Split into focused helper functions with clear names and inputs/outputs.",
                )
            )

        if nesting >= 4:
            findings.append(
                Finding(
                    rule_id="PY-003",
                    title=f"Deep control-flow nesting ({nesting}) in '{fn.name}'",
                    severity="medium",
                    category="maintainability",
                    line=fn.lineno,
                    snippet=_line_snippet(lines, fn.lineno),
                    explanation="Deeply nested loops and conditionals raise cognitive load and hide edge-case bugs.",
                    suggestion="Invert conditions into guard clauses with early returns or extract inner blocks.",
                )
            )

        # Mutable default arguments
        all_defaults = list(fn.args.defaults) + [d for d in fn.args.kw_defaults if d is not None]
        for default in all_defaults:
            if isinstance(default, MUTABLE_DEFAULTS):
                findings.append(
                    Finding(
                        rule_id="PY-004",
                        title=f"Mutable default argument in '{fn.name}'",
                        severity="high",
                        category="bug",
                        line=default.lineno,
                        snippet=_line_snippet(lines, default.lineno),
                        explanation="Default lists, dicts, or sets are evaluated once at definition time and shared across every call.",
                        suggestion="Use None as the default value and initialize a new container inside the function body.",
                    )
                )

        # Check argument count
        arg_count = len(fn.args.args) + len(fn.args.kwonlyargs)
        if fn.args.args and fn.args.args[0].arg in {"self", "cls"}:
            arg_count -= 1
        if arg_count > 6:
            findings.append(
                Finding(
                    rule_id="PY-009",
                    title=f"Too many parameters ({arg_count}) in '{fn.name}'",
                    severity="low",
                    category="maintainability",
                    line=fn.lineno,
                    snippet=_line_snippet(lines, fn.lineno),
                    explanation="Long parameter lists increase the risk of positional argument mistakes at call sites.",
                    suggestion="Group related parameters into a dataclass or Pydantic model.",
                )
            )

        # Public function missing docstring or type annotations
        if not fn.name.startswith("_") and not ast.get_docstring(fn):
            findings.append(
                Finding(
                    rule_id="PY-010",
                    title=f"Missing docstring on public function '{fn.name}'",
                    severity="low",
                    category="style",
                    line=fn.lineno,
                    snippet=_line_snippet(lines, fn.lineno),
                    explanation="Clear docstrings speed up onboarding, reviews, and API documentation.",
                    suggestion="Add a concise one-line docstring describing purpose, inputs, and return value.",
                )
            )

        if not fn.name.startswith("_"):
            missing_hints = [
                a.arg for a in fn.args.args if a.arg not in {"self", "cls"} and a.annotation is None
            ]
            if missing_hints or fn.returns is None:
                findings.append(
                    Finding(
                        rule_id="PY-011",
                        title=f"Incomplete type hints on '{fn.name}'",
                        severity="low",
                        category="style",
                        line=fn.lineno,
                        snippet=_line_snippet(lines, fn.lineno),
                        explanation="Type annotations help catch contract mismatches early via static checkers and IDEs.",
                        suggestion="Add parameter and return type annotations (e.g., -> dict[str, Any]).",
                    )
                )

    return findings, complexities, deepest_nesting


def analyze_python_ast(code: str, lines: list[str], base_metrics: CodeMetrics) -> tuple[list[Finding], CodeMetrics]:
    """Run AST analysis and enrich metrics. Gracefully reports syntax errors."""
    findings: list[Finding] = []
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        err_line = max(1, exc.lineno or 1)
        findings.append(
            Finding(
                rule_id="PY-000",
                title=f"Python syntax error: {exc.msg}",
                severity="critical",
                category="bug",
                line=err_line,
                snippet=_line_snippet(lines, err_line),
                explanation="The file cannot be parsed or executed by the Python interpreter until this syntax error is fixed.",
                suggestion="Inspect punctuation, indentation, and matching brackets on or just before this line.",
            )
        )
        return findings, base_metrics

    funcs = [
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    classes = [node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)]

    fn_findings, complexities, deepest_nesting = _check_function_nodes(funcs, lines)
    findings.extend(fn_findings)
    findings.extend(_check_unused_imports(tree, lines))

    for node in ast.walk(tree):
        # Bare or silent exception handling
        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                findings.append(
                    Finding(
                        rule_id="PY-005",
                        title="Bare 'except:' clause catches system exits",
                        severity="high",
                        category="bug",
                        line=node.lineno,
                        snippet=_line_snippet(lines, node.lineno),
                        explanation="Bare except catches KeyboardInterrupt, SystemExit, and typos, masking real failures.",
                        suggestion="Catch specific exception classes (e.g., except ValueError as exc:) and log context.",
                    )
                )
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(
                    Finding(
                        rule_id="PY-006",
                        title="Exception silently swallowed with 'pass'",
                        severity="high",
                        category="bug",
                        line=node.lineno,
                        snippet=_line_snippet(lines, node.lineno),
                        explanation="Silently discarding errors hides root causes and causes hard-to-trace corrupted state.",
                        suggestion="Log the exception, re-raise it, or return a clear fallback error response.",
                    )
                )

        # Equality comparison to None / True / False
        if isinstance(node, ast.Compare):
            for op, comp in zip(node.ops, node.comparators):
                if (
                    isinstance(op, (ast.Eq, ast.NotEq))
                    and isinstance(comp, ast.Constant)
                    and comp.value is None
                ):
                    findings.append(
                        Finding(
                            rule_id="PY-012",
                            title="Use 'is None' / 'is not None' instead of == / !=",
                            severity="low",
                            category="style",
                            line=node.lineno,
                            snippet=_line_snippet(lines, node.lineno),
                            explanation="Custom __eq__ overrides can produce unexpected results when comparing to None.",
                            suggestion="Replace '== None' with 'is None' and '!= None' with 'is not None'.",
                        )
                    )

        # Shadowing Python builtins in variable assignment
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in SHADOWED_BUILTINS:
                    findings.append(
                        Finding(
                            rule_id="PY-013",
                            title=f"Variable '{target.id}' shadows a Python built-in",
                            severity="low",
                            category="maintainability",
                            line=node.lineno,
                            snippet=_line_snippet(lines, node.lineno),
                            explanation=f"Rebinding built-in '{target.id}' can cause subtle TypeErrors later in the same scope.",
                            suggestion=f"Rename '{target.id}' to a descriptive domain name (e.g., user_{target.id} or items).",
                        )
                    )

        # Range(len(...)) anti-pattern
        if (
            isinstance(node, ast.For)
            and isinstance(node.iter, ast.Call)
            and isinstance(node.iter.func, ast.Name)
            and node.iter.func.id == "range"
            and len(node.iter.args) == 1
            and isinstance(node.iter.args[0], ast.Call)
            and isinstance(node.iter.args[0].func, ast.Name)
            and node.iter.args[0].func.id == "len"
        ):
            findings.append(
                Finding(
                    rule_id="PY-014",
                    title="Prefer enumerate() over range(len(...))",
                    severity="low",
                    category="style",
                    line=node.lineno,
                    snippet=_line_snippet(lines, node.lineno),
                    explanation="Direct iteration with enumerate() is cleaner, more Pythonic, and avoids index-mismatch bugs.",
                    suggestion="Rewrite as 'for idx, item in enumerate(items):'.",
                )
            )

    max_cc = max(complexities, default=0)
    avg_cc = round(sum(complexities) / len(complexities), 2) if complexities else 0.0
    enriched = base_metrics.model_copy(
        update={
            "functions": len(funcs),
            "classes": len(classes),
            "max_cyclomatic_complexity": max_cc,
            "avg_cyclomatic_complexity": avg_cc,
            "max_nesting_depth": deepest_nesting,
        }
    )
    return findings, enriched

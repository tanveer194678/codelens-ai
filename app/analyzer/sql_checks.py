"""Dedicated SQL static reviewer for safety, performance, and maintainability."""

from __future__ import annotations

import re

from app.analyzer.security_checks import redact_secrets
from app.schemas import CodeMetrics, Finding

STATEMENT_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|TRUNCATE|WITH)\b", re.IGNORECASE)


def _safe_snippet(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        safe, _ = redact_secrets(lines[line_no - 1].strip())
        return safe[:140]
    return ""


def _strip_sql_comments(sql: str) -> str:
    """Replace comments with spaces while preserving exact character offsets & newlines."""
    no_block = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), sql, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), no_block)


def _line_of(text: str, char_offset: int) -> int:
    return text.count("\n", 0, max(0, char_offset)) + 1


def _find_line(cleaned: str, stmt_start: int, stmt: str, pattern: re.Pattern[str], fallback: int) -> int:
    match = pattern.search(stmt)
    if match:
        return _line_of(cleaned, stmt_start + match.start())
    return fallback


def analyze_sql(code: str, lines: list[str], base_metrics: CodeMetrics) -> tuple[list[Finding], CodeMetrics]:
    findings: list[Finding] = []
    cleaned = _strip_sql_comments(code)

    # Split statements preserving exact character offset in `cleaned`
    statements: list[tuple[int, int, str]] = []
    for chunk_match in re.finditer(r"[^;]+", cleaned):
        raw_chunk = chunk_match.group(0)
        lstripped = raw_chunk.lstrip()
        if not lstripped.strip():
            continue
        leading_ws = len(raw_chunk) - len(lstripped)
        stmt_start = chunk_match.start() + leading_ws
        stmt = lstripped.rstrip()
        start_line = _line_of(cleaned, stmt_start)
        statements.append((stmt_start, start_line, stmt))

    statement_count = sum(1 for _, _, s in statements if STATEMENT_RE.search(s))

    for stmt_start, start_line, stmt in statements:
        # Normalized whitespace copy only for multi-line clause checks
        upper = re.sub(r"\s+", " ", stmt).upper()

        # SQL-001: DELETE / UPDATE without WHERE clause
        if re.match(r"^(DELETE|UPDATE)\b", upper) and " WHERE " not in upper:
            verb = upper.split()[0]
            findings.append(
                Finding(
                    rule_id="SQL-001",
                    title=f"{verb} statement missing WHERE clause",
                    severity="critical",
                    category="bug",
                    line=start_line,
                    snippet=_safe_snippet(lines, start_line),
                    explanation=f"An unfiltered {verb} modifies or deletes every row in the target table.",
                    suggestion="Add a selective WHERE predicate and verify affected rows inside a transaction first.",
                )
            )

        # SQL-002: SELECT *
        select_star_re = re.compile(r"\bSELECT\s+(?:DISTINCT\s+)?\*(?:\s|,|$)", re.IGNORECASE)
        if select_star_re.search(stmt):
            ln = _find_line(cleaned, stmt_start, stmt, select_star_re, start_line)
            findings.append(
                Finding(
                    rule_id="SQL-002",
                    title="Avoid 'SELECT *' in production queries",
                    severity="medium",
                    category="performance",
                    line=ln,
                    snippet=_safe_snippet(lines, ln),
                    explanation="Fetching every column increases I/O, network traffic, memory use, and breaks consumers when schemas evolve.",
                    suggestion="Explicitly list only the required columns (e.g., SELECT id, name, created_at FROM ...).",
                )
            )

        # SQL-003: Leading wildcard LIKE
        like_re = re.compile(r"\bLIKE\s+['\"]%[^'\"]+['\"]", re.IGNORECASE)
        if like_re.search(stmt):
            ln = _find_line(cleaned, stmt_start, stmt, like_re, start_line)
            findings.append(
                Finding(
                    rule_id="SQL-003",
                    title="Leading-wildcard LIKE prevents B-tree index usage",
                    severity="medium",
                    category="performance",
                    line=ln,
                    snippet=_safe_snippet(lines, ln),
                    explanation="Patterns starting with '%' force full table or index scans on large datasets.",
                    suggestion="Use prefix matching ('term%'), full-text search (GIN/FTS), or trigram indexes where appropriate.",
                )
            )

        # SQL-004: ORDER BY RAND() / RANDOM()
        rand_re = re.compile(r"\bORDER\s+BY\s+RAND(?:OM)?\s*\(\s*\)", re.IGNORECASE)
        if rand_re.search(stmt):
            ln = _find_line(cleaned, stmt_start, stmt, rand_re, start_line)
            findings.append(
                Finding(
                    rule_id="SQL-004",
                    title="ORDER BY RAND()/RANDOM() triggers expensive full sort",
                    severity="medium",
                    category="performance",
                    line=ln,
                    snippet=_safe_snippet(lines, ln),
                    explanation="Random sorting scores every matching row in memory or disk before returning a subset.",
                    suggestion="Use TABLESAMPLE, randomized indexed ID ranges, or application-side sampling.",
                )
            )

        # SQL-005: Destructive DDL
        if re.match(r"^(DROP|TRUNCATE)\b", upper):
            findings.append(
                Finding(
                    rule_id="SQL-005",
                    title="Destructive DDL statement detected (DROP/TRUNCATE)",
                    severity="high",
                    category="security",
                    line=start_line,
                    snippet=_safe_snippet(lines, start_line),
                    explanation="DROP/TRUNCATE permanently removes schema objects or table data with minimal rollback options.",
                    suggestion="Guard migrations behind explicit review, backups, and transactional/soft-delete strategies.",
                )
            )

        # SQL-006: Unbounded SELECT without LIMIT / TOP / aggregate
        is_select = upper.startswith("SELECT") or upper.startswith("WITH")
        has_bound = bool(re.search(r"\b(LIMIT|FETCH\s+FIRST|TOP\s+\d+)\b", upper))
        has_agg_only = bool(re.search(r"\b(COUNT|SUM|AVG|MIN|MAX)\s*\(", upper)) and "GROUP BY" not in upper
        if is_select and " FROM " in upper and not has_bound and not has_agg_only:
            findings.append(
                Finding(
                    rule_id="SQL-006",
                    title="SELECT query has no row limit (LIMIT / FETCH FIRST)",
                    severity="low",
                    category="performance",
                    line=start_line,
                    snippet=_safe_snippet(lines, start_line),
                    explanation="Unbounded queries can return unexpectedly large result sets and spike database or API memory.",
                    suggestion="Add pagination (LIMIT/OFFSET or keyset cursor) for user-facing and API queries.",
                )
            )

        # SQL-007: NOT IN subquery NULL pitfall
        not_in_re = re.compile(r"\bNOT\s+IN\s*\(\s*SELECT\b", re.IGNORECASE)
        if not_in_re.search(stmt):
            ln = _find_line(cleaned, stmt_start, stmt, not_in_re, start_line)
            findings.append(
                Finding(
                    rule_id="SQL-007",
                    title="NOT IN (SELECT ...) fails silently if subquery returns NULL",
                    severity="high",
                    category="bug",
                    line=ln,
                    snippet=_safe_snippet(lines, ln),
                    explanation="In SQL three-valued logic, a single NULL in a NOT IN subquery causes the predicate to return zero rows.",
                    suggestion="Rewrite using NOT EXISTS or a LEFT JOIN ... WHERE right_key IS NULL.",
                )
            )

        # SQL-008: Function wrapped around column in WHERE (non-sargable)
        nonsarg_re = re.compile(
            r"\bWHERE\b[^;]*?\b(LOWER|UPPER|YEAR|MONTH|DATE|SUBSTRING)\s*\(\s*[A-Z_][A-Z0-9_.]*\s*\)\s*(?:=|!=|<>|<|>|LIKE\b|IN\b)",
            re.IGNORECASE,
        )
        ns_match = nonsarg_re.search(stmt)
        if ns_match:
            fn_offset = stmt_start + ns_match.start(1)
            ln = _line_of(cleaned, fn_offset)
            findings.append(
                Finding(
                    rule_id="SQL-008",
                    title="Non-sargable function call inside WHERE predicate",
                    severity="medium",
                    category="performance",
                    line=ln,
                    snippet=_safe_snippet(lines, ln),
                    explanation="Wrapping an indexed column in a function often disables index seeks and triggers full scans.",
                    suggestion="Use range predicates (e.g., created_at >= '2026-01-01' AND created_at < '2027-01-01') or functional indexes.",
                )
            )

        # SQL-009: String concatenation / template injection markers
        interp_re = re.compile(r"(\{\{.*?\}\}|\$\{.*?\}|'\s*\+\s*\w+|\|\|\s*\$)")
        if interp_re.search(stmt):
            ln = _find_line(cleaned, stmt_start, stmt, interp_re, start_line)
            findings.append(
                Finding(
                    rule_id="SQL-009",
                    title="Unparameterized interpolation detected inside SQL text",
                    severity="critical",
                    category="security",
                    line=ln,
                    snippet=_safe_snippet(lines, ln),
                    explanation="Dynamic string interpolation in SQL exposes queries to SQL injection attacks.",
                    suggestion="Replace interpolated variables with bound query parameters ($1, ?, or :param).",
                    cwe="CWE-89",
                )
            )

        # SQL-010: Comma join (implicit cross join risk)
        comma_join_re = re.compile(
            r"\bFROM\s+[A-Z0-9_.]+(?:\s+(?:AS\s+)?[A-Z_][A-Z0-9_]*)?\s*,\s*[A-Z0-9_.]+",
            re.IGNORECASE,
        )
        if comma_join_re.search(stmt) and "JOIN" not in upper:
            ln = _find_line(cleaned, stmt_start, stmt, comma_join_re, start_line)
            findings.append(
                Finding(
                    rule_id="SQL-010",
                    title="Implicit comma-separated join in FROM clause",
                    severity="low",
                    category="maintainability",
                    line=ln,
                    snippet=_safe_snippet(lines, ln),
                    explanation="Comma joins mix join predicates with filters and increase the chance of accidental Cartesian products.",
                    suggestion="Use explicit INNER JOIN / LEFT JOIN ... ON (...) syntax.",
                )
            )

    enriched = base_metrics.model_copy(update={"sql_statements": statement_count})
    return findings, enriched

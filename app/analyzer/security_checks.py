"""Security static checks and Responsible-AI secret redaction gate."""

from __future__ import annotations

import re

from app.schemas import Finding

# Ordered patterns used BOTH for secret detection and pre-LLM redaction.
SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("SEC-101", "AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SEC-102", "GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("SEC-103", "API Key (sk-...)", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("SEC-104", "Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    (
        "SEC-105",
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "SEC-106",
        "Hardcoded Credential Assignment",
        re.compile(
            r"""(?i)\b(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|db_password)\s*[:=]\s*(['"])([^'"\n]{6,})\1"""
        ),
    ),
]

PLACEHOLDER_VALUES = {
    "changeme",
    "your_api_key",
    "your-api-key",
    "example",
    "placeholder",
    "redacted",
    "password",
    "test_password",
    "dummy",
    "xxxxxx",
}


def redact_secrets(code: str) -> tuple[str, int]:
    """
    Mask detected sensitive tokens/credentials BEFORE storing previews or sending
    content to any optional external LLM provider (Responsible AI safeguard).
    """
    redacted = code
    redaction_count = 0

    for _rule_id, label, pattern in SECRET_PATTERNS:
        if _rule_id == "SEC-106":
            def _mask_assignment(match: re.Match[str]) -> str:
                nonlocal redaction_count
                value = match.group(2)
                if value.strip().lower() in PLACEHOLDER_VALUES or value.strip().startswith("${"):
                    return match.group(0)
                redaction_count += 1
                quote = match.group(1)
                prefix = match.group(0)[: match.start(2) - match.start(0)]
                return f"{prefix}[REDACTED_SECRET]{quote}"

            redacted = pattern.sub(_mask_assignment, redacted)
        else:
            matches = pattern.findall(redacted)
            if matches:
                redaction_count += len(matches)
                token = f"[REDACTED_{label.upper().replace(' ', '_').replace('(', '').replace(')', '').replace('.', '')}]"
                redacted = pattern.sub(token, redacted)

    return redacted, redaction_count


def _strip_quoted_strings(line: str) -> str:
    """Strip single/double-quoted string literals so prose descriptions do not trigger code-call rules."""
    return re.sub(r"""(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")""", '""', line)


def _line_snippet(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        # Always redact snippet before exposing in findings!
        safe_line, _ = redact_secrets(lines[line_no - 1].strip())
        return safe_line[:140]
    return ""


# Python security regex checks (complementing AST checks)
PYTHON_SECURITY_RULES: list[dict] = [
    {
        "rule_id": "SEC-001",
        "title": "Dynamic code execution via eval()/exec()",
        "severity": "critical",
        "cwe": "CWE-94",
        "pattern": re.compile(r"\b(?:eval|exec)\s*\("),
        "explanation": "Executing dynamically constructed strings enables arbitrary code execution if input is untrusted.",
        "suggestion": "Use ast.literal_eval() for literals, explicit dispatch tables, or safe parsers instead.",
    },
    {
        "rule_id": "SEC-002",
        "title": "Potential SQL injection via formatted/concatenated query",
        "severity": "critical",
        "cwe": "CWE-89",
        "pattern": re.compile(
            r"""(?i)(?:execute|executemany|read_sql)\s*\(\s*(?:f['"]|['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE).*['"]\s*(?:\+|%|\.format\())"""
        ),
        "explanation": "Interpolating variables directly into SQL strings allows attackers to alter query structure.",
        "suggestion": "Use parameterized queries (e.g., cursor.execute('... WHERE id = ?', (user_id,))).",
    },
    {
        "rule_id": "SEC-003",
        "title": "Subprocess invoked with shell=True",
        "severity": "high",
        "cwe": "CWE-78",
        "pattern": re.compile(r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\([^)]*shell\s*=\s*True"),
        "explanation": "Passing shell=True invokes a system shell and exposes the call to command-injection attacks.",
        "suggestion": "Pass an argument list with shell=False (e.g., subprocess.run(['ls', path], shell=False)).",
    },
    {
        "rule_id": "SEC-004",
        "title": "OS command execution via os.system()",
        "severity": "high",
        "cwe": "CWE-78",
        "pattern": re.compile(r"\bos\.system\s*\("),
        "explanation": "os.system passes a raw string to the shell, risking command injection and poor error handling.",
        "suggestion": "Replace with subprocess.run([...], shell=False, check=True).",
    },
    {
        "rule_id": "SEC-005",
        "title": "Unsafe pickle deserialization",
        "severity": "critical",
        "cwe": "CWE-502",
        "pattern": re.compile(r"\bpickle\.(?:load|loads)\s*\("),
        "explanation": "Unpickling untrusted data can execute arbitrary Python code during deserialization.",
        "suggestion": "Use JSON for data exchange, or only load verified local artifacts signed with a checksum.",
    },
    {
        "rule_id": "SEC-006",
        "title": "Unsafe yaml.load() without SafeLoader",
        "severity": "high",
        "cwe": "CWE-502",
        "pattern": re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)"),
        "explanation": "yaml.load() with the default loader can instantiate arbitrary Python objects.",
        "suggestion": "Use yaml.safe_load() to parse configuration safely.",
    },
    {
        "rule_id": "SEC-007",
        "title": "Weak cryptographic hash (MD5 / SHA-1)",
        "severity": "medium",
        "cwe": "CWE-328",
        "pattern": re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("),
        "explanation": "MD5 and SHA-1 are vulnerable to collisions and unsafe for passwords or integrity signatures.",
        "suggestion": "Use SHA-256+ for checksums, and Argon2/bcrypt/scrypt for password hashing.",
    },
    {
        "rule_id": "SEC-008",
        "title": "TLS certificate verification disabled (verify=False)",
        "severity": "high",
        "cwe": "CWE-295",
        "pattern": re.compile(r"\bverify\s*=\s*False\b"),
        "explanation": "Disabling TLS verification allows man-in-the-middle attackers to intercept sensitive traffic.",
        "suggestion": "Keep verify=True and configure a proper CA bundle for internal certificates.",
    },
    {
        "rule_id": "SEC-009",
        "title": "Debug mode enabled in web server",
        "severity": "medium",
        "cwe": "CWE-489",
        "pattern": re.compile(r"\.run\([^)]*debug\s*=\s*True"),
        "explanation": "Running Flask/web servers with debug=True can expose interactive debuggers and stack traces.",
        "suggestion": "Control debug mode via an environment variable defaulting to False in production.",
    },
    {
        "rule_id": "SEC-010",
        "title": "Insecure temporary file creation via tempfile.mktemp()",
        "severity": "medium",
        "cwe": "CWE-377",
        "pattern": re.compile(r"\btempfile\.mktemp\s*\("),
        "explanation": "mktemp() creates a race condition (TOCTOU) between generating the name and creating the file.",
        "suggestion": "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp() instead.",
    },
]


def analyze_security(code: str, lines: list[str], language: str) -> list[Finding]:
    """Detect secrets (always redacted in snippets) and OWASP-aligned code risks."""
    findings: list[Finding] = []

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "--")):
            continue

        # Secret checks apply to both Python and SQL
        for rule_id, label, pattern in SECRET_PATTERNS:
            match = pattern.search(raw_line)
            if not match:
                continue
            if rule_id == "SEC-106":
                val = match.group(2).strip().lower()
                if val in PLACEHOLDER_VALUES or val.startswith("${"):
                    continue
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=f"Potential exposed secret: {label}",
                    severity="critical",
                    category="security",
                    line=line_no,
                    snippet=_line_snippet(lines, line_no),
                    explanation="Hardcoding credentials risks leaking sensitive access via version control, logs, or external tools.",
                    suggestion="Move this secret into environment variables or a secrets manager, and rotate it immediately if committed.",
                    cwe="CWE-798",
                )
            )

        if language == "python":
            code_only = _strip_quoted_strings(raw_line)
            for rule in PYTHON_SECURITY_RULES:
                # SQL injection check must inspect formatted SQL strings; code-call rules check non-string code.
                haystack = raw_line if rule["rule_id"] == "SEC-002" else code_only
                if rule["pattern"].search(haystack):
                    findings.append(
                        Finding(
                            rule_id=rule["rule_id"],
                            title=rule["title"],
                            severity=rule["severity"],
                            category="security",
                            line=line_no,
                            snippet=_line_snippet(lines, line_no),
                            explanation=rule["explanation"],
                            suggestion=rule["suggestion"],
                            cwe=rule["cwe"],
                        )
                    )

    return findings

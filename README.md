# CodeLens AI — Automated Code Review, Security & Quality Platform

An automated **Python & SQL code review platform** built with **FastAPI**, **Python AST analysis**, **OWASP-aligned static security checks**, **SQLite persistence**, and a **Responsible-AI secret redaction gate** that masks credentials before storing previews or calling an optional LLM reviewer.

---

## Architecture

```mermaid
flowchart LR
    UI["Web Workbench UI\n(HTML / CSS / JS)"] --> API["FastAPI REST API\nPydantic v2 + OpenAPI"]
    API --> ENG["Analyzer Engine\n(Language Detection + Scoring)"]
    ENG --> SEC["Security & Secret Redaction\n(CWE-798, CWE-89, CWE-94, CWE-502)"]
    ENG --> AST["Python AST Analyzer\n(Complexity, Nesting, Bug Risks)"]
    ENG --> SQL["SQL Static Reviewer\n(Safety, Indexing, Performance)"]
    SEC --> REV["Review Provider Strategy\n(Offline Deterministic | Optional LLM)"]
    AST --> REV
    SQL --> REV
    REV --> DB["SQLite Repository\n(Parameterized SQL, Redacted Previews)"]
```

## Key Features

- **Python AST Code Quality:** Cyclomatic complexity, nesting depth, long functions, mutable default arguments, bare/silent `except`, shadowed built-ins, unused imports, missing docstrings/type hints.
- **Security Static Analysis (OWASP / CWE-mapped):** Detects `eval`/`exec`, SQL string interpolation, `subprocess(..., shell=True)`, `os.system`, unsafe `pickle`/`yaml.load`, weak hashes (`MD5`/`SHA-1`), TLS `verify=False`, debug mode, and hardcoded secrets.
- **SQL Query Reviewer:** Flags `DELETE`/`UPDATE` missing `WHERE`, `SELECT *`, leading-wildcard `LIKE '%...'`, `ORDER BY RAND()`, `NOT IN (SELECT ...)`, destructive DDL, non-sargable `WHERE` functions, implicit comma joins, and unbounded `SELECT`.
- **Responsible AI Safeguard:** Automatically redacts detected API keys, AWS keys, GitHub tokens, private keys, and hardcoded password literals **before** persisting code previews or sending context to any optional LLM provider.
- **Pluggable Reviewer Strategy:** Works **100% offline** with deterministic, evidence-backed review summaries by default; optionally connects to any OpenAI-compatible LLM via environment variables with safe fallback.
- **Quality Analytics & PR Export:** Persists review history in SQLite, computes aggregate metrics (avg score, findings, secrets redacted), and exports pull-request-ready **Markdown reports**.

## API Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Health check (DB status + LLM mode) |
| `POST` | `/api/reviews` | Analyze pasted Python or SQL code |
| `POST` | `/api/reviews/upload` | Upload `.py`, `.sql`, or `.txt` file for review |
| `GET` | `/api/reviews` | List recent reviews |
| `GET` | `/api/reviews/{id}` | Fetch full report for one review |
| `GET` | `/api/reviews/{id}/markdown` | Export PR-ready Markdown report |
| `DELETE` | `/api/reviews/{id}` | Delete a stored review |
| `GET` | `/api/analytics` | Aggregate score, language, category & secret stats |
| `GET` | `/docs` | Interactive Swagger / OpenAPI docs |

## Quick Start (Local)

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000` (Web UI) or `http://127.0.0.1:8000/docs` (Swagger API).

## Run Automated Tests

```bash
# Works with Python standard library (zero extra test deps):
python -m unittest discover -s tests -v

# Or with pytest (used in CI):
pytest -v
```

## Run with Docker

```bash
docker compose up --build
```

## Project Structure

```text
codelens-ai/
├── app/
│   ├── main.py                 # FastAPI routes, file upload, Markdown export
│   ├── config.py               # Environment configuration
│   ├── schemas.py              # Pydantic v2 contracts
│   ├── database.py             # Parameterized SQLite repository
│   ├── analyzer/
│   │   ├── engine.py           # Pipeline orchestration & weighted scoring
│   │   ├── ast_checks.py       # Python AST & complexity analyzer
│   │   ├── security_checks.py  # Secret redaction gate & CWE security rules
│   │   ├── sql_checks.py       # SQL safety & performance reviewer
│   │   └── reviewer.py         # Strategy pattern: deterministic / optional LLM
│   └── static/                 # Zero-build interactive web dashboard
├── tests/                      # Unit + FastAPI TestClient integration tests
├── .github/workflows/ci.yml    # GitHub Actions: ruff, pytest matrix, docker build
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

## Honest Notes & Limitations

- Static pattern and AST checks complement — not replace — full taint analysis, runtime testing, and human peer review.
- The optional LLM summary is disabled unless `CODELENS_LLM_API_KEY` is explicitly configured in `.env`.
- Default SQLite storage is ideal for single-node demos; swap `ReviewRepository` to PostgreSQL (e.g., via `psycopg`/SQLAlchemy) for multi-instance production deployments.

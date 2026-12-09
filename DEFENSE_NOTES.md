# Defense Notes — `ast-secret-sentinel`

## 1. Problem & Motivation
Standard regex/entropy secret scanners (like `detect-secrets`) flag every high-entropy string equally, flooding CI/CD with false positives from unit tests, mock fixtures, and docstrings.

## 2. Architecture & Design Choices
- **AST Context Filter (`sentinel/ast_filter.py`)**: Uses Python's stdlib `ast.parse()` to build a parent-node map and walk ancestors of each finding's line number. This avoids fragile regex heuristics and accurately detects docstrings (`Expr(Constant(str))`) and `@pytest.fixture` / `mock_*` functions.
- **Risk Scorer (`sentinel/scorer.py`)**: Combines pattern criticality (e.g., Private Key / AWS Access Key vs. generic hex) with Shannon entropy, then applies a 0.35x dampening factor when AST context indicates a likely false positive.
- **SARIF 2.1.0 (`sentinel/sarif_export.py`)**: Suppressed findings are excluded from SARIF output so GitHub Code Scanning only alerts on actionable, triaged secrets.
- **FastAPI + Tailwind UI (`sentinel/web/app.py`)**: Provides instant local/zip scanning, severity filtering, false-positive toggling, and one-click SARIF download.

## 3. Trade-offs
- AST parsing is Python-specific; non-Python files default to `production` with `HIGH` confidence so no real secrets in `.env` or `.yaml` files are missed.

# Upstream Attribution & Notice

`ast-secret-sentinel` builds on top of:
- **Yelp/detect-secrets** (https://github.com/Yelp/detect-secrets), licensed under the Apache License 2.0, installed as a standard Python dependency (`detect-secrets`).

## What Was Engineered on Top
- `sentinel/ast_filter.py`: Python `ast.parse()` context classifier distinguishing `test_file`, `mock_fixture`, `docstring`, and `production` literals.
- `sentinel/scorer.py`: Shannon entropy + secret pattern risk scorer (0-100) and severity tiering (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
- `sentinel/sarif_export.py`: GitHub SARIF 2.1.0 exporter compatible with `github/codeql-action/upload-sarif`.
- `sentinel/web/app.py` & `sentinel/web/templates/index.html`: FastAPI + Tailwind CSS interactive security triage dashboard.

# AST Secret Sentinel

Context-aware secret scanner built on top of `Yelp/detect-secrets` with Python AST false-positive filtering, Shannon entropy risk scoring, GitHub SARIF 2.1.0 export, and a FastAPI + Tailwind Security Triage UI.

## Quickstart
```bash
pip install -r requirements.txt
pytest -v
uvicorn sentinel.web.app:app --reload
```

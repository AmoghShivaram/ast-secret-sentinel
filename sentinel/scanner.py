"""Scanner wrapper around Yelp/detect-secrets + AST Context Filter + Scorer."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from detect_secrets.core.secrets_collection import SecretsCollection
from detect_secrets.settings import default_settings

from sentinel.ast_filter import classify_finding_context
from sentinel.scorer import score_finding


def _read_snippet(file_path: Path, line_number: int, context_lines: int = 2) -> list[dict[str, Any]]:
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    start = max(1, line_number - context_lines)
    end = min(len(lines), line_number + context_lines)
    return [
        {"line": idx, "text": lines[idx - 1], "highlight": idx == line_number}
        for idx in range(start, end + 1)
    ]


def scan_directory(target_dir: str | Path) -> list[dict[str, Any]]:
    """Scan all files in `target_dir` using detect-secrets, then enrich with AST & risk score."""
    root = Path(target_dir).resolve()
    secrets = SecretsCollection()

    if root.is_file():
        files_to_scan = [str(root)]
        base_dir = root.parent
    else:
        files_to_scan = [
            str(p)
            for p in root.rglob("*")
            if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts
        ]
        base_dir = root

    with default_settings():
        for file_path in files_to_scan:
            secrets.scan_file(file_path)

    findings: list[dict[str, Any]] = []
    idx = 1
    for filename, secret_set in secrets.data.items():
        p = Path(filename)
        try:
            rel_path = str(p.resolve().relative_to(base_dir)).replace("\\", "/")
        except ValueError:
            rel_path = str(p).replace("\\", "/")

        source_code = None
        if rel_path.endswith(".py"):
            try:
                source_code = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                source_code = None

        for secret in secret_set:
            ctx = classify_finding_context(rel_path, secret.line_number, source_code=source_code)
            sc = score_finding(
                secret_type=secret.type,
                secret_value=getattr(secret, "secret_value", "") or "",
                is_false_positive_likely=ctx.is_false_positive_likely,
            )
            findings.append(
                {
                    "id": idx,
                    "filename": rel_path,
                    "line_number": secret.line_number,
                    "type": secret.type,
                    "hashed_secret": secret.secret_hash,
                    "context": ctx.context,
                    "confidence": ctx.confidence,
                    "context_reason": ctx.reason,
                    "is_false_positive_likely": ctx.is_false_positive_likely,
                    "suppressed": ctx.is_false_positive_likely,
                    "entropy": sc.entropy,
                    "risk_score": sc.risk_score,
                    "severity": sc.severity,
                    "snippet": _read_snippet(p, secret.line_number),
                }
            )
            idx += 1

    findings.sort(key=lambda x: x["risk_score"], reverse=True)
    return findings

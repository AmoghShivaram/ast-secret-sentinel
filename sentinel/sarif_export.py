"""GitHub SARIF 2.1.0 Exporter.

Outputs valid SARIF 2.1.0 JSON ready for `github/codeql-action/upload-sarif`.
"""

from __future__ import annotations

import json
from typing import Any

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def export_sarif(findings: list[dict[str, Any]], tool_version: str = "0.1.0") -> dict[str, Any]:
    """Convert a list of sentinel findings into a SARIF 2.1.0 dictionary."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.get("suppressed"):
            continue
        rule_id = f.get("type", "GenericSecret").replace(" ", "")
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f.get("type", "Generic Secret"),
                "shortDescription": {"text": f"Potential {f.get('type', 'secret')} detected"},
                "defaultConfiguration": {
                    "level": SEVERITY_TO_SARIF_LEVEL.get(f.get("severity", "MEDIUM"), "warning")
                },
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(f.get("severity", "MEDIUM"), "warning"),
                "message": {
                    "text": (
                        f"{f.get('type', 'Secret')} detected "
                        f"(context={f.get('context', 'production')}, "
                        f"risk_score={f.get('risk_score', 50)}, "
                        f"severity={f.get('severity', 'MEDIUM')})."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f.get("filename", "")).replace("\\", "/")},
                            "region": {"startLine": max(1, int(f.get("line_number", 1)))},
                        }
                    }
                ],
                "properties": {
                    "risk_score": f.get("risk_score", 50),
                    "severity": f.get("severity", "MEDIUM"),
                    "context": f.get("context", "production"),
                    "confidence": f.get("confidence", "HIGH"),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ast-secret-sentinel",
                        "version": tool_version,
                        "informationUri": "https://github.com/AmoghShivaram/ast-secret-sentinel",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def export_sarif_json(findings: list[dict[str, Any]], indent: int = 2) -> str:
    """Serialize findings to a SARIF 2.1.0 JSON string."""
    return json.dumps(export_sarif(findings), indent=indent)

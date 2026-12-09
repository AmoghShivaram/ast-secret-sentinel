"""Tests for SARIF 2.1.0 exporter and FastAPI triage endpoints."""

from fastapi.testclient import TestClient

from sentinel.sarif_export import export_sarif
from sentinel.web.app import app


def test_export_sarif_structure():
    findings = [
        {
            "id": 1,
            "filename": "src/config.py",
            "line_number": 12,
            "type": "AWS Access Key",
            "context": "production",
            "confidence": "HIGH",
            "risk_score": 95,
            "severity": "CRITICAL",
            "suppressed": False,
        },
        {
            "id": 2,
            "filename": "tests/test_config.py",
            "line_number": 4,
            "type": "AWS Access Key",
            "context": "test_file",
            "confidence": "LOW",
            "risk_score": 25,
            "severity": "LOW",
            "suppressed": True,
        },
    ]
    sarif = export_sarif(findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["level"] == "error"
    assert results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 12


def test_fastapi_health_and_index():
    client = TestClient(app)
    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_index = client.get("/")
    assert r_index.status_code == 200
    assert "AST Secret Sentinel" in r_index.text

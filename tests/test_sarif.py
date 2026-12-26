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


def test_scan_directory_and_api_triage(tmp_path):
    # Put the repo inside a folder named 'tests' to ensure ancestor dirs do not affect relative AST context.
    repo = tmp_path / "tests" / "sample_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "prod.py").write_text(
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n',
        encoding="utf-8",
    )
    (repo / "tests" / "test_keys.py").write_text(
        'TEST_KEY = "AKIAIOSFODNN7EXAMPLE"\n',
        encoding="utf-8",
    )

    client = TestClient(app)
    r_scan = client.post("/api/scan", data={"path": str(repo)})
    assert r_scan.status_code == 200
    payload = r_scan.json()
    assert payload["count"] == 2
    by_file = {f["filename"]: f for f in payload["findings"]}
    assert by_file["src/prod.py"]["context"] == "production"
    assert by_file["src/prod.py"]["suppressed"] is False
    assert by_file["tests/test_keys.py"]["context"] == "test_file"
    assert by_file["tests/test_keys.py"]["suppressed"] is True

    prod_id = by_file["src/prod.py"]["id"]
    r_toggle = client.post(f"/api/findings/{prod_id}/toggle-fp")
    assert r_toggle.status_code == 200
    assert r_toggle.json()["suppressed"] is True

    r_sarif = client.get("/api/sarif")
    assert r_sarif.status_code == 200
    assert r_sarif.json()["runs"][0]["results"] == []


def test_scan_rejects_empty_path_and_bad_zip():
    client = TestClient(app)
    assert client.post("/api/scan", data={"path": ""}).status_code == 400
    assert client.post(
        "/api/scan",
        files={"archive": ("bad.zip", b"not-a-zip", "application/zip")},
    ).status_code == 400

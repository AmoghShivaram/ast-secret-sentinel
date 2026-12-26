"""FastAPI + Tailwind Security Triage UI for AST Secret Sentinel."""

from __future__ import annotations

import tempfile
import zipfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from sentinel.sarif_export import export_sarif
from sentinel.scanner import scan_directory

app = FastAPI(title="AST Secret Sentinel", version="0.1.0")
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

# In-memory store for the latest scan findings
_LATEST_FINDINGS: list[dict[str, Any]] = []


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "ast-secret-sentinel"}


@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "index.html", {"findings": _LATEST_FINDINGS})


@app.get("/api/findings")
def get_findings(severity: str | None = None) -> dict[str, Any]:
    items = _LATEST_FINDINGS
    if severity and severity.upper() != "ALL":
        items = [f for f in items if f.get("severity") == severity.upper()]
    return {"count": len(items), "findings": items}


@app.post("/api/findings/{finding_id}/toggle-fp")
def toggle_false_positive(finding_id: int) -> dict[str, Any]:
    for f in _LATEST_FINDINGS:
        if f["id"] == finding_id:
            f["suppressed"] = not f.get("suppressed", False)
            return {"id": finding_id, "suppressed": f["suppressed"]}
    raise HTTPException(status_code=404, detail="Finding not found")


@app.get("/api/sarif")
def download_sarif() -> JSONResponse:
    sarif = export_sarif(_LATEST_FINDINGS)
    return JSONResponse(
        content=sarif,
        headers={"Content-Disposition": 'attachment; filename="sentinel-results.sarif.json"'},
    )


@app.post("/api/scan")
async def run_scan(
    path: str | None = Form(default=None),
    archive: UploadFile | None = File(default=None),
) -> dict[str, Any]:
    global _LATEST_FINDINGS

    if archive is not None and archive.filename:
        with tempfile.TemporaryDirectory() as tmpdir:
            zip_path = Path(tmpdir) / "upload.zip"
            zip_path.write_bytes(await archive.read())
            extract_dir = Path(tmpdir) / "repo"
            extract_dir.mkdir(parents=True, exist_ok=True)
            extract_root = extract_dir.resolve()
            try:
                with zipfile.ZipFile(zip_path, "r") as zf:
                    for member in zf.infolist():
                        dest = (extract_root / member.filename).resolve()
                        if not dest.is_relative_to(extract_root):
                            raise HTTPException(status_code=400, detail="Invalid archive path")
                    zf.extractall(extract_root)
            except zipfile.BadZipFile:
                raise HTTPException(status_code=400, detail="Uploaded file is not a valid zip archive")
            _LATEST_FINDINGS = scan_directory(extract_root)
        return {"count": len(_LATEST_FINDINGS), "findings": _LATEST_FINDINGS}

    if path and path.strip():
        target = Path(path.strip())
        if not target.exists():
            raise HTTPException(status_code=400, detail=f"Path does not exist: {path}")
        _LATEST_FINDINGS = scan_directory(target)
        return {"count": len(_LATEST_FINDINGS), "findings": _LATEST_FINDINGS}

    raise HTTPException(status_code=400, detail="Provide either 'path' or 'archive' zip file")

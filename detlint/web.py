from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from detlint.checks import ALL_CHECKS
from detlint.core.scorer import score_findings
from detlint.parsers.sigma import parse_sigma
from detlint.reporters.json_reporter import report_to_dict

app = FastAPI(title="DetLint", description="Detection Rule Linter API")

STATIC_DIR = Path(__file__).parent / "static"


class LintRequest(BaseModel):
    rule: str  # Raw YAML content


class FindingResponse(BaseModel):
    check_id: str
    severity: str
    category: str
    message: str
    suggestion: str


class LintResponse(BaseModel):
    rule: str | None
    file: str | None
    score: int
    findings: list[FindingResponse]


@app.post("/api/lint", response_model=LintResponse)
def lint_rule(req: LintRequest):
    """Lint a Sigma rule passed as raw YAML."""

    if not req.rule.strip():
        raise HTTPException(status_code=400, detail="Rule cannot be empty.")

    # Write to a temp file because the parser expects a file path
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yml", delete=False
        ) as f:
            f.write(req.rule)
            tmp_path = f.name

        rule = parse_sigma(tmp_path)
        rule.file_path = None  # Don't expose server temp paths

        findings = []
        for check in ALL_CHECKS:
            findings.extend(check.run(rule))

        report = score_findings(rule, findings)
        return report_to_dict(report)

    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse rule: {e}")

    finally:
        Path(tmp_path).unlink(missing_ok=True)


@app.get("/", response_class=HTMLResponse)
def serve_frontend():
    """Serve the single-page frontend."""

    index_path = STATIC_DIR / "index.html"
    return HTMLResponse(content=index_path.read_text())

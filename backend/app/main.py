from __future__ import annotations

import logging
from pathlib import Path

from . import pycompat  # noqa: F401  ensures compat patches run before FastAPI import
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from .config import get_settings
from .models import ScanRequest, ScanResponse, VulnScanRequest
from .services.phishguard_agent import PhishGuardAgent
from .services.vulnscan_agent import VulnScanAgent

logger = logging.getLogger("phishguard")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
logger.setLevel(logging.INFO)
logger.propagate = False

settings = get_settings()
agent = PhishGuardAgent(settings)
vulnscan_agent = VulnScanAgent(settings)

app = FastAPI(title=settings.app_name, version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def healthcheck() -> dict:
    return {"status": "ok", "app": settings.app_name}


@app.post("/api/v1/phishguard/scan", response_model=ScanResponse)
async def scan(payload: ScanRequest) -> ScanResponse:
    preview = payload.content.strip().replace("\n", " ")[:120]
    logger.info("scan:start type=%s preview=\"%s\"", payload.input_type.value, preview)
    response = await agent.scan(payload)
    fails = sum(det.status == "fail" for det in response.detections)
    warns = sum(det.status == "warn" for det in response.detections)
    logger.info(
        "scan:done verdict=%s fails=%s warns=%s domains=%s",
        response.verdict.verdict,
        fails,
        warns,
        ",".join(response.metadata.get("domains", []) or []),
    )
    return response


@app.post("/api/v1/vulnscan/scan", response_model=ScanResponse)
async def vulnscan(payload: VulnScanRequest) -> ScanResponse:
    preview = payload.target_url.strip()[:120]
    logger.info("vulnscan:start target=\"%s\"", preview)
    response = await vulnscan_agent.scan(payload)
    fails = sum(det.status == "fail" for det in response.detections)
    warns = sum(det.status == "warn" for det in response.detections)
    logger.info(
        "vulnscan:done verdict=%s fails=%s warns=%s host=%s",
        response.verdict.verdict,
        fails,
        warns,
        response.metadata.get("host"),
    )
    return response


frontend_path = Path(__file__).resolve().parents[2] / "frontend"
if frontend_path.exists():
    app.mount("/", StaticFiles(directory=str(frontend_path), html=True), name="frontend")

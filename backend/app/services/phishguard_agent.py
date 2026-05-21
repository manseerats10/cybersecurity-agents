from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import httpx

from ..config import Settings, get_settings
from ..models import DetectionResult, ScanRequest, ScanResponse
from .detectors import (
    DomainAgeDetector,
    EmailSpoofDetector,
    HttpsCertificateDetector,
    LookalikeDomainDetector,
    RedirectDetector,
    build_context,
)
from .llm_client import GeminiClient


class PhishGuardAgent:
    """Coordinator that runs heuristics + LLM to score inputs."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.detectors = [
            LookalikeDomainDetector(self.settings.known_brands),
            EmailSpoofDetector(),
            HttpsCertificateDetector(),
            DomainAgeDetector(),
            RedirectDetector(),
        ]
        self.llm_client = GeminiClient(self.settings.gemini_api_key, self.settings.gemini_model)

    async def scan(self, request: ScanRequest) -> ScanResponse:
        context = build_context(self.settings, request.content, request.input_type)
        detector_results = await asyncio.to_thread(self._execute_detectors, context)
        verdict = await self.llm_client.summarize(request, detector_results)
        metadata = {
            "domains": context.domains,
            "primary_url": context.primary_url,
            "input_type": request.input_type.value,
        }
        return ScanResponse(
            verdict=verdict,
            detections=detector_results,
            generated_at=datetime.now(timezone.utc),
            metadata=metadata,
        )

    def _execute_detectors(self, context):
        client = httpx.Client(follow_redirects=True, timeout=self.settings.request_timeout_seconds)
        context.http_client = client
        results: list[DetectionResult] = []
        try:
            for detector in self.detectors:
                results.append(self._safe_run(detector, context))
        finally:
            client.close()
        return results

    def _safe_run(self, detector, context) -> DetectionResult:
        try:
            return detector.analyze(context)
        except Exception as exc:  # noqa: BLE001
            return DetectionResult(
                name=detector.name,
                status="warn",
                details="Detector error",
                evidence={"error": str(exc)},
            )

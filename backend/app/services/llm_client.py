from __future__ import annotations

import asyncio
from textwrap import dedent

import google.generativeai as genai

from ..models import DetectionResult, LLMVerdict, ScanRequest


class GeminiClient:
    """Thin wrapper around the Gemini API with graceful degradation."""

    def __init__(self, api_key: str | None, model_name: str) -> None:
        self.api_key = api_key
        self.model_name = model_name
        self._model = None
        if api_key:
            genai.configure(api_key=api_key)
            self._model = genai.GenerativeModel(model_name)

    async def summarize(self, request: ScanRequest, detections: list[DetectionResult]) -> LLMVerdict:
        if not self._model:
            explanation = self._build_rule_based_summary(detections)
            return LLMVerdict(verdict="Review Manually", confidence=None, explanation=explanation)

        prompt = self._build_prompt(request, detections)
        try:
            response = await asyncio.to_thread(self._model.generate_content, prompt)
            text = response.text.strip()
            return LLMVerdict(verdict=self._extract_title(text), confidence=None, explanation=text)
        except Exception as exc:  # noqa: BLE001
            fallback = self._build_rule_based_summary(detections)
            fallback += f"\n\nGemini fallback reason: {exc}"
            return LLMVerdict(verdict="LLM Fallback", confidence=None, explanation=fallback)

    def _build_prompt(self, request: ScanRequest, detections: list[DetectionResult]) -> str:
        detection_lines = "\n".join(
            f"- {det.name}: {det.status.upper()} — {det.details}"
            for det in detections
        )
        return dedent(
            f"""
            You are PhishGuard, a cybersecurity analyst.
            Analyze the provided {request.input_type.value.upper()} submission and produce:
            1. A clear verdict line (Safe / Suspicious / Malicious / Needs Manual Review).
            2. A short English explanation (<=120 words) referencing the strongest evidence.
            3. Optional safety recommendations.

            Evidence collected:\n{detection_lines}
            """
        ).strip()

    def _build_rule_based_summary(self, detections: list[DetectionResult]) -> str:
        ordered = sorted(detections, key=lambda d: {"fail": 0, "warn": 1, "pass": 2, "info": 3}[d.status])
        lines = [f"{det.name}: {det.status.upper()} — {det.details}" for det in ordered]
        return "\n".join(lines)

    def _extract_title(self, text: str) -> str:
        first_line = text.splitlines()[0]
        if ":" in first_line:
            first_line = first_line.split(":", 1)[-1].strip()
        return first_line[:80]

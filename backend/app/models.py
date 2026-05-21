from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class InputType(str, Enum):
    URL = "url"
    EMAIL = "email"


class ScanRequest(BaseModel):
    input_type: InputType = Field(description="Type of payload to scan")
    content: str = Field(min_length=3, max_length=20000, description="Raw URL or email content")


class DetectionResult(BaseModel):
    name: str
    status: Literal["pass", "warn", "fail", "info"]
    details: str
    evidence: dict | None = None


class LLMVerdict(BaseModel):
    verdict: str
    confidence: float | None = None
    explanation: str


class ScanResponse(BaseModel):
    verdict: LLMVerdict
    detections: list[DetectionResult]
    generated_at: datetime
    metadata: dict | None = None


class VulnScanRequest(BaseModel):
    target_url: str = Field(min_length=4, max_length=2048, description="Website URL to scan")

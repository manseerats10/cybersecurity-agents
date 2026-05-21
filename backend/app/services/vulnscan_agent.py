from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable
from urllib.parse import urlparse

import httpx

from ..config import Settings, get_settings
from ..models import DetectionResult, LLMVerdict, ScanResponse, VulnScanRequest

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS is not configured",
    "content-security-policy": "CSP header is missing",
    "x-frame-options": "X-Frame-Options header is missing",
    "x-content-type-options": "X-Content-Type-Options header is missing",
    "referrer-policy": "Referrer-Policy header is missing",
}


class VulnScanAgent:
    """MVP website vulnerability scanner based on passive HTTP checks."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    async def scan(self, request: VulnScanRequest) -> ScanResponse:
        target_url = normalize_url(request.target_url)
        detections = await self._run_checks(target_url)
        verdict = build_verdict(detections)
        metadata = {
            "target_url": target_url,
            "host": urlparse(target_url).hostname,
            "agent": "vulnscan",
        }
        return ScanResponse(
            verdict=verdict,
            detections=detections,
            generated_at=datetime.now(timezone.utc),
            metadata=metadata,
        )

    async def _run_checks(self, target_url: str) -> list[DetectionResult]:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=self.settings.request_timeout_seconds,
        ) as client:
            try:
                response = await client.get(target_url)
            except Exception as exc:  # noqa: BLE001
                return [
                    DetectionResult(
                        name="Reachability",
                        status="fail",
                        details="Target URL is unreachable",
                        evidence={"error": str(exc), "url": target_url},
                    )
                ]

            detections: list[DetectionResult] = []
            detections.append(check_status_code(response))
            detections.append(check_https_and_redirects(target_url, response))
            detections.append(check_security_headers(response.headers))
            detections.append(check_server_disclosure(response.headers))
            detections.append(check_cookie_flags(response.headers.get_list("set-cookie")))
            detections.append(await check_http_methods(client, target_url))
            return detections


def normalize_url(raw_url: str) -> str:
    value = raw_url.strip()
    parsed = urlparse(value)
    if not parsed.scheme:
        return f"https://{value}"
    return value


def check_status_code(response: httpx.Response) -> DetectionResult:
    code = response.status_code
    if code >= 500:
        status = "warn"
        details = "Server returned a 5xx response"
    elif code >= 400:
        status = "warn"
        details = "Server returned a 4xx response"
    else:
        status = "pass"
        details = "Target responded successfully"
    return DetectionResult(
        name="HTTP Response",
        status=status,
        details=details,
        evidence={"status_code": code, "final_url": str(response.url)},
    )


def check_https_and_redirects(target_url: str, response: httpx.Response) -> DetectionResult:
    parsed = urlparse(target_url)
    redirected = str(response.url)
    hop_count = len(response.history)
    if parsed.scheme.lower() != "https":
        return DetectionResult(
            name="TLS / HTTPS",
            status="warn",
            details="Initial URL did not use HTTPS",
            evidence={"submitted_url": target_url, "final_url": redirected, "redirect_hops": hop_count},
        )
    if hop_count > 5:
        return DetectionResult(
            name="TLS / HTTPS",
            status="warn",
            details="Too many redirects observed",
            evidence={"redirect_hops": hop_count, "final_url": redirected},
        )
    return DetectionResult(
        name="TLS / HTTPS",
        status="pass",
        details="HTTPS is enabled and redirect behavior is normal",
        evidence={"redirect_hops": hop_count, "final_url": redirected},
    )


def check_security_headers(headers: httpx.Headers) -> DetectionResult:
    missing: list[str] = []
    for key, message in SECURITY_HEADERS.items():
        if key not in headers:
            missing.append(message)
    if missing:
        return DetectionResult(
            name="Security Headers",
            status="warn",
            details="Important defensive headers are missing",
            evidence={"missing": missing},
        )
    return DetectionResult(
        name="Security Headers",
        status="pass",
        details="Core security headers are present",
    )


def check_server_disclosure(headers: httpx.Headers) -> DetectionResult:
    server = headers.get("server")
    powered_by = headers.get("x-powered-by")
    if server or powered_by:
        return DetectionResult(
            name="Tech Stack Disclosure",
            status="warn",
            details="Response headers disclose server technology",
            evidence={"server": server, "x_powered_by": powered_by},
        )
    return DetectionResult(
        name="Tech Stack Disclosure",
        status="pass",
        details="No obvious server fingerprint headers exposed",
    )


def check_cookie_flags(set_cookie_headers: Iterable[str]) -> DetectionResult:
    insecure_cookies: list[str] = []
    for cookie in set_cookie_headers:
        lowered = cookie.lower()
        if "secure" not in lowered or "httponly" not in lowered:
            insecure_cookies.append(cookie.split(";", 1)[0])
    if insecure_cookies:
        return DetectionResult(
            name="Cookie Flags",
            status="warn",
            details="One or more cookies are missing Secure and/or HttpOnly",
            evidence={"cookies": insecure_cookies[:5]},
        )
    return DetectionResult(
        name="Cookie Flags",
        status="pass",
        details="Cookie security flags look acceptable",
    )


async def check_http_methods(client: httpx.AsyncClient, target_url: str) -> DetectionResult:
    risky_methods = {"PUT", "DELETE", "TRACE", "CONNECT"}
    try:
        response = await client.options(target_url)
    except Exception as exc:  # noqa: BLE001
        return DetectionResult(
            name="HTTP Methods",
            status="info",
            details="Could not inspect allowed HTTP methods",
            evidence={"error": str(exc)},
        )

    allow = response.headers.get("allow", "")
    methods = {part.strip().upper() for part in allow.split(",") if part.strip()}
    exposed = sorted(methods.intersection(risky_methods))
    if exposed:
        return DetectionResult(
            name="HTTP Methods",
            status="warn",
            details="Potentially risky HTTP methods are enabled",
            evidence={"allowed_methods": sorted(methods), "risky_methods": exposed},
        )
    if methods:
        return DetectionResult(
            name="HTTP Methods",
            status="pass",
            details="No risky HTTP methods advertised",
            evidence={"allowed_methods": sorted(methods)},
        )
    return DetectionResult(
        name="HTTP Methods",
        status="info",
        details="Server did not advertise allowed methods",
    )


def build_verdict(detections: list[DetectionResult]) -> LLMVerdict:
    fail_count = sum(item.status == "fail" for item in detections)
    warn_count = sum(item.status == "warn" for item in detections)
    if fail_count > 0:
        verdict = "High Risk"
        explanation = "Critical checks failed. Treat this target as unsafe until manually reviewed."
    elif warn_count >= 3:
        verdict = "Elevated Risk"
        explanation = "Multiple warning signals found. Hardening and validation are recommended."
    elif warn_count > 0:
        verdict = "Moderate Risk"
        explanation = "Some weaknesses were detected. Review warnings and tighten security settings."
    else:
        verdict = "Low Risk"
        explanation = "No obvious issues were found in this passive scan."
    return LLMVerdict(verdict=verdict, confidence=None, explanation=explanation)

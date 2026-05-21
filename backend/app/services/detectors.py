from __future__ import annotations

import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from email import message_from_string
from email.message import EmailMessage
from email.utils import parseaddr
from typing import Iterable
from urllib.parse import urlparse

import httpx
import tldextract
import whois

from ..config import Settings
from ..models import DetectionResult, InputType

URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
SHORTENER_HOSTS = {
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "buff.ly",
    "cutt.ly",
    "is.gd",
}


class WhoisLookupError(RuntimeError):
    """Raised when WHOIS lookups fail."""


@dataclass
class ScanContext:
    settings: Settings
    input_type: InputType
    raw_content: str
    primary_url: str | None
    domains: list[str] = field(default_factory=list)
    email_message: EmailMessage | None = None
    extracted_urls: list[str] = field(default_factory=list)
    http_client: httpx.Client | None = None
    cache: dict | None = field(default_factory=dict)


class BaseDetector:
    name: str = "Base"

    def analyze(self, context: ScanContext) -> DetectionResult:
        raise NotImplementedError


class LookalikeDomainDetector(BaseDetector):
    name = "Lookalike Domains"

    def __init__(self, known_brands: Iterable[str]):
        self.known_brands = [brand.lower() for brand in known_brands]

    def analyze(self, context: ScanContext) -> DetectionResult:
        suspicious: list[dict] = []
        for domain in context.domains:
            for brand in self.known_brands:
                ratio = SequenceMatcher(None, domain, brand).ratio()
                if ratio >= 0.82 and domain != brand:
                    suspicious.append({"domain": domain, "target": brand, "score": round(ratio, 2)})
        if suspicious:
            return DetectionResult(
                name=self.name,
                status="fail",
                details="Domain closely matches a known trusted brand",
                evidence={"matches": suspicious},
            )
        return DetectionResult(name=self.name, status="pass", details="No lookalike patterns detected")


class EmailSpoofDetector(BaseDetector):
    name = "Email Header Spoofing"

    def analyze(self, context: ScanContext) -> DetectionResult:
        if context.input_type != InputType.EMAIL or not context.email_message:
            return DetectionResult(name=self.name, status="info", details="Not an email payload; skipped")

        msg = context.email_message
        findings: list[str] = []

        from_addr = parseaddr(msg.get("From", ""))[1]
        reply_to = parseaddr(msg.get("Reply-To", ""))[1]
        return_path = parseaddr(msg.get("Return-Path", ""))[1]

        def domain(addr: str) -> str:
            return addr.split("@")[-1].lower() if "@" in addr else ""

        from_domain = domain(from_addr)
        reply_domain = domain(reply_to)
        return_domain = domain(return_path)

        if reply_to and from_domain and reply_domain and from_domain != reply_domain:
            findings.append(f"Reply-To domain {reply_domain} differs from From domain {from_domain}")
        if return_path and from_domain and return_domain and from_domain != return_domain:
            findings.append(f"Return-Path domain {return_domain} differs from From domain {from_domain}")

        spf = msg.get("Received-SPF")
        dkim = msg.get("Authentication-Results")
        if spf and "fail" in spf.lower():
            findings.append("Received-SPF header indicates SPF failure")
        if dkim and "dkim=fail" in dkim.lower():
            findings.append("Authentication-Results header reports DKIM failure")

        if findings:
            return DetectionResult(
                name=self.name,
                status="warn",
                details="Suspicious header anomalies detected",
                evidence={"issues": findings},
            )
        return DetectionResult(name=self.name, status="pass", details="No spoofing indicators in headers")


class HttpsCertificateDetector(BaseDetector):
    name = "HTTPS / Certificate"

    def analyze(self, context: ScanContext) -> DetectionResult:
        if context.input_type != InputType.URL or not context.primary_url:
            return DetectionResult(name=self.name, status="info", details="Certificate check requires a URL")

        parsed = urlparse(context.primary_url)
        if parsed.scheme.lower() != "https":
            return DetectionResult(
                name=self.name,
                status="fail",
                details="URL does not use HTTPS",
                evidence={"url": context.primary_url},
            )

        hostname = parsed.hostname
        if not hostname:
            return DetectionResult(name=self.name, status="warn", details="Unable to parse hostname for HTTPS check")

        try:
            cert = fetch_certificate(hostname)
        except Exception as exc:  # noqa: BLE001
            return DetectionResult(
                name=self.name,
                status="warn",
                details="Could not validate SSL certificate",
                evidence={"error": str(exc)},
            )

        issuer = cert.get("issuer")
        not_after = cert.get("notAfter")
        if issuer and isinstance(issuer, tuple):
            issuer = {key: value for item in issuer for key, value in item}
        evidence = {"issuer": issuer, "expires": not_after}

        expires_soon = False
        if not_after:
            try:
                expires_at = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                if expires_at - datetime.now(timezone.utc) < timedelta(days=14):
                    expires_soon = True
            except Exception:  # noqa: BLE001
                pass

        if expires_soon:
            return DetectionResult(
                name=self.name,
                status="warn",
                details="Certificate expires soon",
                evidence=evidence,
            )

        return DetectionResult(name=self.name, status="pass", details="HTTPS and certificate look OK", evidence=evidence)


def fetch_certificate(hostname: str) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((hostname, 443), timeout=6) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            return ssock.getpeercert()


class DomainAgeDetector(BaseDetector):
    name = "Domain Age"

    def analyze(self, context: ScanContext) -> DetectionResult:
        if not context.domains:
            return DetectionResult(name=self.name, status="info", details="No domains to evaluate")

        youngest_age_days = None
        youngest_domain = None
        for domain in context.domains:
            try:
                info = query_whois(domain, context)
            except WhoisLookupError as exc:
                return DetectionResult(
                    name=self.name,
                    status="warn",
                    details="WHOIS lookup failed",
                    evidence={"domain": domain, "error": str(exc)},
                )
            created = info.get("creation_date")
            if isinstance(created, list):
                created = created[0]
            if isinstance(created, datetime):
                age_days = (datetime.now(timezone.utc) - created).days
                if youngest_age_days is None or age_days < youngest_age_days:
                    youngest_age_days = age_days
                    youngest_domain = domain

        if youngest_age_days is None:
            return DetectionResult(name=self.name, status="warn", details="Unable to resolve WHOIS data")

        evidence = {"domain": youngest_domain, "age_days": youngest_age_days}
        if youngest_age_days < 30:
            return DetectionResult(
                name=self.name,
                status="warn",
                details="Domain is newly registered (<30 days)",
                evidence=evidence,
            )
        return DetectionResult(name=self.name, status="pass", details="Domain age appears normal", evidence=evidence)


def query_whois(domain: str, context: ScanContext) -> dict:
    cache = context.cache.setdefault("whois", {})
    if domain in cache:
        return cache[domain]
    try:
        data = whois.whois(domain)
    except Exception as exc:  # noqa: BLE001
        raise WhoisLookupError(str(exc)) from exc
    cache[domain] = data
    return data


class RedirectDetector(BaseDetector):
    name = "Redirect Chains"

    def analyze(self, context: ScanContext) -> DetectionResult:
        if context.input_type != InputType.URL or not context.primary_url:
            urls = context.extracted_urls
            if not urls:
                return DetectionResult(name=self.name, status="info", details="No URLs to trace redirects")
            target_url = urls[0]
        else:
            target_url = context.primary_url

        client = context.http_client or httpx.Client(
            follow_redirects=True,
            timeout=context.settings.request_timeout_seconds,
        )
        close_client = context.http_client is None
        try:
            response = client.get(target_url)
            history = response.history
            redirect_hosts = []
            for resp in history:
                location = resp.headers.get("location") or getattr(resp, "next_request", None) and resp.next_request.url
                if location:
                    redirect_hosts.append(urlparse(str(location)).hostname)
            shortener_hits = [host for host in redirect_hosts if host in SHORTENER_HOSTS]
            if len(history) > context.settings.max_redirect_hops or shortener_hits:
                return DetectionResult(
                    name=self.name,
                    status="warn",
                    details="Suspicious redirect behavior detected",
                    evidence={"hops": len(history), "shorteners": [h for h in shortener_hits if h]},
                )
            return DetectionResult(
                name=self.name,
                status="pass",
                details="Redirect behavior within normal range",
                evidence={"hops": len(history)},
            )
        except Exception as exc:  # noqa: BLE001
            return DetectionResult(
                name=self.name,
                status="warn",
                details="Unable to fetch URL for redirect inspection",
                evidence={"error": str(exc)},
            )
        finally:
            if close_client:
                client.close()


def build_context(settings: Settings, request_content: str, input_type: InputType) -> ScanContext:
    if input_type == InputType.EMAIL:
        email_msg = message_from_string(request_content)
        urls = URL_PATTERN.findall(request_content)
        domains = sorted({extract_hostname(url) for url in urls if extract_hostname(url)})
        return ScanContext(
            settings=settings,
            input_type=input_type,
            raw_content=request_content,
            primary_url=None,
            domains=domains,
            extracted_urls=urls,
            email_message=email_msg,
        )
    parsed = urlparse(request_content.strip())
    normalized = request_content.strip() if parsed.scheme else f"https://{request_content.strip()}"
    hostname = extract_hostname(normalized)
    return ScanContext(
        settings=settings,
        input_type=input_type,
        raw_content=request_content,
        primary_url=normalized,
        domains=[hostname] if hostname else [],
    )


def extract_hostname(url: str | None) -> str | None:
    if not url:
        return None
    extracted = tldextract.extract(url)
    if not extracted.domain:
        return None
    parts = [extracted.domain]
    if extracted.suffix:
        parts.append(extracted.suffix)
    return ".".join(parts).lower()

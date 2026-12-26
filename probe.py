#!/usr/bin/env python3
"""
probe.py — HTTP Endpoint Security Probe
=======================================

A small, dependency-free command-line tool that audits an HTTP(S) endpoint for:

  * missing or weak security headers
  * common web-server misconfigurations (banner leakage, cookie flags,
    permissive CORS, directory listing, exposed sensitive paths)
  * rate-limiting behaviour under a short, bounded request burst
  * TLS certificate / protocol information (for https:// targets)

It is written for authorised, defensive testing only: run it against your own
endpoints or systems you have explicit written permission to test.  The tool
never performs destructive requests, never sends credentials, and bounds its
traffic to a single base request + one small burst.

Usage:
    python3 probe.py https://example.com
    python3 probe.py https://api.example.com --rate-limit-count 30 --check-paths
    python3 probe.py https://example.com --json -o report.json

Author: Arman — Security Researcher & Python/C++ Developer
License: MIT
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple

__version__ = "1.0.0"

DEFAULT_USER_AGENT = f"APISecurityProbe/{__version__} (+authorised-security-testing)"
MAX_BODY_BYTES = 65536  # cap response reads at 64 KiB
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3, "ok": 4}
SEVERITY_WEIGHT = {"high": 15, "medium": 7, "low": 3, "info": 0, "ok": 0}

# ---------------------------------------------------------------------------
# Header checks
# ---------------------------------------------------------------------------

# name -> (display, severity-if-missing, advice, validator(optional))
# validator receives the raw header value and must return (ok: bool, detail: str)


def _validate_hsts(value: str) -> Tuple[bool, str]:
    lower = value.lower()
    max_age = 0
    for part in lower.split(";"):
        part = part.strip()
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1])
            except ValueError:
                max_age = 0
    if max_age >= 15552000:  # 180 days
        return True, f"max-age={max_age}"
    if max_age > 0:
        return False, f"max-age={max_age} is below the recommended 180 days (15552000)"
    return False, "max-age missing or zero"


def _validate_csp(value: str) -> Tuple[bool, str]:
    lower = value.lower()
    notes = []
    if "'unsafe-inline'" in lower:
        notes.append("allows 'unsafe-inline'")
    if "'unsafe-eval'" in lower:
        notes.append("allows 'unsafe-eval'")
    if notes:
        return True, "present (note: " + ", ".join(notes) + ")"
    return True, "present"


def _validate_xcto(value: str) -> Tuple[bool, str]:
    return value.strip().lower() == "nosniff", f"value={value!r}"


def _validate_xfo(value: str) -> Tuple[bool, str]:
    v = value.strip().upper()
    return v in ("DENY", "SAMEORIGIN"), f"value={value!r}"


def _validate_referrer(value: str) -> Tuple[bool, str]:
    allowed = {
        "no-referrer", "no-referrer-when-downgrade", "origin",
        "strict-origin", "origin-when-cross-origin", "strict-origin-when-cross-origin",
        "same-origin",
    }
    v = value.strip().lower()
    if v in allowed:
        note = "" if v in ("no-referrer", "strict-origin-when-cross-origin", "same-origin") else " (consider strict-origin-when-cross-origin)"
        return True, f"value={v!r}{note}"
    return False, f"unrecognised value={value!r}"


def _validate_nonempty(value: str) -> Tuple[bool, str]:
    return True, value.strip()[:120]


SECURITY_HEADERS: List[Dict] = [
    {
        "name": "strict-transport-security",
        "display": "Strict-Transport-Security",
        "missing_severity": "high",
        "missing_advice": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses.",
        "validator": _validate_hsts,
    },
    {
        "name": "content-security-policy",
        "display": "Content-Security-Policy",
        "missing_severity": "medium",
        "missing_advice": "Add a restrictive Content-Security-Policy (start with default-src 'self').",
        "validator": _validate_csp,
    },
    {
        "name": "x-content-type-options",
        "display": "X-Content-Type-Options",
        "missing_severity": "medium",
        "missing_advice": "Add 'X-Content-Type-Options: nosniff'.",
        "validator": _validate_xcto,
    },
    {
        "name": "x-frame-options",
        "display": "X-Frame-Options",
        "missing_severity": "medium",
        "missing_advice": "Add 'X-Frame-Options: DENY' (or SAMEORIGIN) and/or CSP frame-ancestors.",
        "validator": _validate_xfo,
    },
    {
        "name": "referrer-policy",
        "display": "Referrer-Policy",
        "missing_severity": "low",
        "missing_advice": "Add 'Referrer-Policy: strict-origin-when-cross-origin' (or no-referrer).",
        "validator": _validate_referrer,
    },
    {
        "name": "permissions-policy",
        "display": "Permissions-Policy",
        "missing_severity": "low",
        "missing_advice": "Add a Permissions-Policy that disables unused browser features (camera, microphone, geolocation...).",
        "validator": _validate_nonempty,
    },
    {
        "name": "cross-origin-opener-policy",
        "display": "Cross-Origin-Opener-Policy",
        "missing_severity": "low",
        "missing_advice": "Add 'Cross-Origin-Opener-Policy: same-origin'.",
        "validator": _validate_nonempty,
    },
    {
        "name": "x-xss-protection",
        "display": "X-XSS-Protection",
        "missing_severity": None,  # deprecated: absence is fine
        "missing_advice": "Deprecated header; prefer Content-Security-Policy.",
        "validator": None,
    },
]

# Paths checked only when --check-paths is given (authorised testing only).
PATH_CHECKS: List[Tuple[str, str, Callable[[bytes, str], bool], str, str]] = [
    (
        "/.env", "high",
        lambda body, ct: "html" not in ct.lower() and b"=" in body and any(
            k in body.upper() for k in (b"SECRET", b"PASSWORD", b"API_KEY", b"APP_KEY", b"DB_", b"TOKEN")
        ),
        "Environment file (.env) is publicly readable and appears to contain secrets.",
        "Remove the file from the web root, block dot-files at the proxy, and rotate every exposed secret immediately.",
    ),
    (
        "/.git/HEAD", "high",
        lambda body, ct: body.lstrip().startswith(b"ref:") or b"refs/heads" in body[:200],
        "Git metadata is publicly exposed (/.git/HEAD) — the source repository may be downloadable.",
        "Block access to /.git/ at the web server or reverse proxy and remove .git from deploy artefacts.",
    ),
    (
        "/server-status", "medium",
        lambda body, ct: b"Server Status" in body or b"Apache Server Status" in body,
        "Apache server-status page is publicly reachable and leaks live request data.",
        "Restrict /server-status to localhost or remove the status module from production.",
    ),
    (
        "/actuator/env", "high",
        lambda body, ct: b"propertySources" in body,
        "Spring Boot Actuator /env endpoint is exposed and may leak configuration and credentials.",
        "Disable or secure Actuator endpoints (management.endpoints.web.exposure.include) and require authentication.",
    ),
    (
        "/.well-known/security.txt", "ok",
        lambda body, ct: b"Contact:" in body,
        "A security.txt contact policy is published for researchers.",
        "",
    ),
]


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    category: str
    severity: str  # high | medium | low | info | ok
    title: str
    detail: str = ""
    remediation: str = ""


@dataclass
class HeaderCheck:
    name: str
    present: bool
    ok: bool
    severity: str  # severity when not ok
    value: str = ""
    note: str = ""
    advice: str = ""


@dataclass
class TlsInfo:
    enabled: bool = False
    version: Optional[str] = None
    cipher: Optional[str] = None
    expires_in_days: Optional[int] = None
    subject_cn: Optional[str] = None
    error: Optional[str] = None


@dataclass
class RateLimitResult:
    requests_sent: int
    workers: int
    duration_seconds: float
    status_counts: Dict[str, int] = field(default_factory=dict)
    first_429_at: Optional[int] = None
    retry_after: Optional[str] = None
    throttle_headers: Dict[str, str] = field(default_factory=dict)
    avg_latency_ms: float = 0.0
    max_latency_ms: float = 0.0
    throttled: bool = False


@dataclass
class ProbeReport:
    target: str
    scanned_at: str
    status_code: Optional[int] = None
    reason: Optional[str] = None
    latency_ms: Optional[float] = None
    server: Optional[str] = None
    content_type: Optional[str] = None
    bytes_read: int = 0
    final_url: Optional[str] = None
    tls: Optional[TlsInfo] = None
    headers: List[HeaderCheck] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    rate_limit: Optional[RateLimitResult] = None
    score: Optional[int] = None
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Network helpers
# ---------------------------------------------------------------------------


def make_ssl_context(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _request(
    url: str,
    headers: Dict[str, str],
    timeout: float,
    context: ssl.SSLContext,
    method: str = "GET",
    read_limit: int = MAX_BODY_BYTES,
) -> Tuple[int, str, Dict[str, str], List[str], bytes, float, str]:
    """Perform one HTTP request.

    Returns (status, reason, lower-case headers, set-cookie list, body, latency_ms, final_url).
    HTTP error responses (4xx/5xx) are returned normally, not raised.
    """
    req = urllib.request.Request(url, headers=headers, method=method)
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            body = resp.read(read_limit) if method != "HEAD" else b""
            elapsed = (time.perf_counter() - start) * 1000
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            cookies = resp.headers.get_all("Set-Cookie") or []
            return resp.status, resp.reason or "", hdrs, cookies, body, elapsed, resp.geturl()
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(read_limit) if method != "HEAD" else b""
        except Exception:  # pragma: no cover - defensive
            body = b""
        elapsed = (time.perf_counter() - start) * 1000
        hdrs = {k.lower(): v for k, v in (exc.headers or {}).items()}
        cookies = exc.headers.get_all("Set-Cookie") if exc.headers else []
        return exc.code, exc.reason or "", hdrs, cookies or [], body, elapsed, url


def check_tls(host: str, port: int, timeout: float) -> TlsInfo:
    info = TlsInfo(enabled=True)
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                info.version = tls_sock.version()
                cipher = tls_sock.cipher()
                info.cipher = cipher[0] if cipher else None
                not_after = cert.get("notAfter")
                if not_after:
                    try:
                        expires = ssl.cert_time_to_seconds(not_after)
                        info.expires_in_days = int((expires - time.time()) // 86400)
                    except Exception:
                        pass
                for rdn in cert.get("subject", ()):
                    for key, value in rdn:
                        if key == "commonName":
                            info.subject_cn = value
    except ssl.SSLCertVerificationError as exc:
        info.error = f"certificate verification failed: {exc.verify_message or exc}"
    except (ssl.SSLError, socket.timeout, OSError) as exc:
        info.error = f"TLS handshake failed: {exc}"
    return info


def run_rate_limit_burst(
    url: str,
    headers: Dict[str, str],
    timeout: float,
    context: ssl.SSLContext,
    count: int,
    workers: int,
) -> RateLimitResult:
    """Send `count` rapid GET requests and summarise throttling behaviour."""
    lock = threading.Lock()
    counter = {"next": 0}
    records: List[Tuple[int, int, float, Dict[str, str]]] = []

    def one_request() -> None:
        with lock:
            counter["next"] += 1
            index = counter["next"]
        start = time.perf_counter()
        status = 0
        resp_headers: Dict[str, str] = {}
        try:
            req = urllib.request.Request(url, headers=headers, method="GET")
            with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
                resp.read(1024)
                status = resp.status
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
            try:
                exc.read(1024)
            except Exception:
                pass
        except Exception:
            status = 0
        elapsed_ms = (time.perf_counter() - start) * 1000
        with lock:
            records.append((index, status, elapsed_ms, resp_headers))

    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(one_request) for _ in range(count)]
        concurrent.futures.wait(futures)
    duration = time.perf_counter() - started

    records.sort(key=lambda r: r[0])
    result = RateLimitResult(requests_sent=len(records), workers=workers, duration_seconds=duration)
    counts: Counter = Counter(str(status) if status else "error" for _, status, _, _ in records)
    result.status_counts = {k: counts[k] for k in sorted(counts)}

    latencies = [r[2] for r in records]
    if latencies:
        result.avg_latency_ms = round(sum(latencies) / len(latencies), 1)
        result.max_latency_ms = round(max(latencies), 1)

    for index, status, _, hdrs in records:
        if status == 429:
            result.first_429_at = index
            break
    result.throttled = result.first_429_at is not None

    seen_throttle_headers: Dict[str, str] = {}
    for _, _, _, hdrs in records:
        for key, value in hdrs.items():
            if key == "retry-after" and result.retry_after is None:
                result.retry_after = value
            if key.startswith("x-ratelimit") or key.startswith("ratelimit-"):
                seen_throttle_headers.setdefault(key, value)
    result.throttle_headers = dict(sorted(seen_throttle_headers.items()))
    return result


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def analyse_headers(headers: Dict[str, str]) -> Tuple[List[HeaderCheck], List[Finding]]:
    checks: List[HeaderCheck] = []
    findings: List[Finding] = []

    for spec in SECURITY_HEADERS:
        name = spec["name"]
        value = headers.get(name)
        if value is None:
            if spec["missing_severity"] is None:
                checks.append(HeaderCheck(name=spec["display"], present=False, ok=True,
                                          severity="info", note="not set (deprecated header)"))
            else:
                checks.append(HeaderCheck(name=spec["display"], present=False, ok=False,
                                          severity=spec["missing_severity"],
                                          note="missing", advice=spec["missing_advice"]))
                findings.append(Finding(
                    category="headers",
                    severity=spec["missing_severity"],
                    title=f"Missing security header: {spec['display']}",
                    detail=f"The response did not include the {spec['display']} header.",
                    remediation=spec["missing_advice"],
                ))
            continue

        ok = True
        note = ""
        if spec["validator"] is not None:
            ok, note = spec["validator"](value)
        else:
            # X-XSS-Protection: present; '0' is the modern recommendation
            ok = value.strip() in ("0", "0;")
            note = "deprecated header present"
        checks.append(HeaderCheck(name=spec["display"], present=True, ok=ok,
                                  severity=spec["missing_severity"] or "info",
                                  value=value, note=note, advice="" if ok else spec["missing_advice"]))
        if not ok:
            findings.append(Finding(
                category="headers",
                severity=spec["missing_severity"] or "info",
                title=f"Weak security header: {spec['display']}",
                detail=note,
                remediation=spec["missing_advice"],
            ))
    return checks, findings


def analyse_misconfigurations(
    headers: Dict[str, str],
    cookies: List[str],
    body: bytes,
    is_https: bool,
) -> List[Finding]:
    findings: List[Finding] = []

    # --- Plain HTTP ---
    if not is_https:
        findings.append(Finding(
            category="transport", severity="high",
            title="Target is served over plain HTTP (no TLS)",
            detail="Traffic and any credentials or tokens travel in cleartext.",
            remediation="Serve the endpoint over HTTPS only and redirect HTTP to HTTPS with HSTS.",
        ))

    # --- Banner / information disclosure ---
    server = (headers.get("server") or "").strip()
    if server:
        looks_versioned = any(ch.isdigit() for ch in server)
        if looks_versioned:
            findings.append(Finding(
                category="misconfig", severity="low",
                title=f"Server banner discloses software version: {server}",
                detail="The Server header reveals the exact product version, which helps attackers pick exploits.",
                remediation="Trim version numbers from the Server header (e.g. server_tokens off in Nginx/Apache).",
            ))
        else:
            findings.append(Finding(category="misconfig", severity="info",
                                    title=f"Server banner present: {server}",
                                    detail="Informational — no version string detected.",
                                    remediation="Optional: remove or genericise the Server header."))
    for hdr, label in (("x-powered-by", "X-Powered-By"),
                       ("x-aspnet-version", "X-AspNet-Version"),
                       ("x-aspnetmvc-version", "X-AspNetMvc-Version")):
        if hdr in headers:
            findings.append(Finding(
                category="misconfig", severity="low",
                title=f"Technology-disclosure header: {label}: {headers[hdr]}",
                detail="Reveals the backend framework, easing targeted attacks.",
                remediation=f"Remove the {label} response header.",
            ))

    # --- Cookies ---
    for raw_cookie in cookies:
        name = raw_cookie.split("=", 1)[0].strip()
        lower = raw_cookie.lower()
        attrs = {part.strip().split("=")[0].strip() for part in lower.split(";")[1:]}
        issues = []
        if is_https and "secure" not in attrs:
            issues.append(("medium", "missing Secure flag"))
        if "httponly" not in attrs:
            issues.append(("low", "missing HttpOnly flag"))
        if "samesite" not in attrs:
            issues.append(("low", "missing SameSite attribute"))
        for severity, problem in issues:
            findings.append(Finding(
                category="cookies", severity=severity,
                title=f"Cookie '{name or '?'}' — {problem}",
                detail=f"Set-Cookie for '{name or '?'}' is {problem}.",
                remediation="Set cookies with 'Secure; HttpOnly; SameSite=Lax' (or Strict).",
            ))

    # --- CORS ---
    acao = headers.get("access-control-allow-origin")
    acac = (headers.get("access-control-allow-credentials") or "").lower()
    if acao:
        if acao.strip() == PROBE_ORIGIN and acac == "true":
            findings.append(Finding(
                category="cors", severity="high",
                title="CORS reflects an arbitrary Origin together with credentials",
                detail=f"Access-Control-Allow-Origin reflected '{PROBE_ORIGIN}' while Access-Control-Allow-Credentials is true.",
                remediation="Allowlist exact trusted origins; never reflect arbitrary Origin values with credentials enabled.",
            ))
        elif acao.strip() == PROBE_ORIGIN:
            findings.append(Finding(
                category="cors", severity="medium",
                title="CORS reflects an arbitrary Origin",
                detail=f"Access-Control-Allow-Origin reflected '{PROBE_ORIGIN}'.",
                remediation="Allowlist exact trusted origins instead of reflecting the request Origin header.",
            ))
        elif acao.strip() == "*":
            findings.append(Finding(
                category="cors", severity="low",
                title="CORS allows any origin (Access-Control-Allow-Origin: *)",
                detail="Acceptable for truly public data; risky for authenticated or private endpoints.",
                remediation="Restrict Access-Control-Allow-Origin to the specific trusted origins.",
            ))

    # --- Directory listing ---
    content_type = headers.get("content-type", "")
    if "html" in content_type.lower() and b"<title>Index of /" in body[:4096]:
        findings.append(Finding(
            category="misconfig", severity="medium",
            title="Directory listing is enabled",
            detail="The server returns an auto-generated index page for a directory.",
            remediation="Disable autoindex (e.g. 'autoindex off;' in Nginx, 'Options -Indexes' in Apache).",
        ))

    return findings


def analyse_paths(
    base_url: str,
    headers: Dict[str, str],
    timeout: float,
    context: ssl.SSLContext,
) -> List[Finding]:
    findings: List[Finding] = []
    for path, severity, signature, title, remediation in PATH_CHECKS:
        url = urllib.parse.urljoin(base_url, path)
        try:
            status, _reason, hdrs, _cookies, body, _ms, _final = _request(
                url, headers, timeout, context, method="GET", read_limit=8192
            )
        except Exception:
            continue
        if status == 200 and signature(body, hdrs.get("content-type", "")):
            if severity == "ok":
                findings.append(Finding(category="paths", severity="ok",
                                        title=f"{path} is published ({title})",
                                        detail=f"HTTP 200 at {url}"))
            else:
                findings.append(Finding(
                    category="paths", severity=severity,
                    title=f"Exposed sensitive path: {path}",
                    detail=f"{title} (HTTP 200 at {url})",
                    remediation=remediation,
                ))
    return findings


def analyse_rate_limit(result: RateLimitResult) -> List[Finding]:
    findings: List[Finding] = []
    total = result.requests_sent
    throttled_count = result.status_counts.get("429", 0)
    if result.throttled:
        detail = (f"HTTP 429 returned after {result.first_429_at} request(s) "
                  f"({throttled_count}/{total} throttled in {result.duration_seconds:.2f}s).")
        if result.retry_after:
            detail += f" Retry-After: {result.retry_after}."
        if result.throttle_headers:
            detail += " Headers: " + ", ".join(f"{k}={v}" for k, v in result.throttle_headers.items()) + "."
        findings.append(Finding(category="rate-limit", severity="ok",
                                title="Rate limiting is active (HTTP 429 observed)",
                                detail=detail))
    else:
        errors = result.status_counts.get("error", 0)
        if errors == total:
            findings.append(Finding(category="rate-limit", severity="info",
                                    title="Rate-limit burst could not complete",
                                    detail="All burst requests failed (timeouts or connection errors)."))
        else:
            counts_txt = ", ".join(f"{k} x {v}" for k, v in result.status_counts.items())
            detail = (f"{total} rapid requests in {result.duration_seconds:.2f}s returned no "
                      f"429/503 response (status counts: {counts_txt}).")
            if result.throttle_headers:
                detail += " Rate-limit headers present: " + ", ".join(
                    f"{k}={v}" for k, v in result.throttle_headers.items()) + "."
            findings.append(Finding(
                category="rate-limit", severity="medium",
                title="No rate limiting observed during the burst test",
                detail=detail,
                remediation=("Apply per-IP and per-account rate limits on sensitive endpoints "
                             "(login, OTP, password reset, search) at the edge or application layer."),
            ))
    return findings


PROBE_ORIGIN = "https://probe.invalid"


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def scan(target: str, args: argparse.Namespace) -> ProbeReport:
    if "://" not in target:
        target = "https://" + target
    parsed = urllib.parse.urlparse(target)
    is_https = parsed.scheme == "https"
    report = ProbeReport(target=target,
                         scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
    context = make_ssl_context(args.insecure)
    request_headers = {
        "User-Agent": args.user_agent,
        "Accept": "*/*",
        "Origin": PROBE_ORIGIN,
        "Connection": "close",
    }

    # ---- Base request -----------------------------------------------------
    try:
        status, reason, headers, cookies, body, elapsed, final_url = _request(
            target, request_headers, args.timeout, context, method="GET"
        )
    except (urllib.error.URLError, ssl.SSLError, socket.timeout, OSError) as exc:
        report.error = f"could not reach target: {exc}"
        return report

    report.status_code = status
    report.reason = reason
    report.latency_ms = round(elapsed, 1)
    report.final_url = final_url
    report.bytes_read = len(body)
    report.server = (headers.get("server") or "").strip() or None
    report.content_type = headers.get("content-type")

    # ---- TLS --------------------------------------------------------------
    if is_https and parsed.hostname:
        report.tls = check_tls(parsed.hostname, parsed.port or 443, args.timeout)
        if report.tls.error:
            report.findings.append(Finding(
                category="tls", severity="high",
                title="TLS certificate / handshake problem",
                detail=report.tls.error,
                remediation="Install a valid certificate matching the hostname and serve a modern TLS configuration.",
            ))
        else:
            if report.tls.expires_in_days is not None:
                if report.tls.expires_in_days < 0:
                    report.findings.append(Finding(
                        category="tls", severity="high",
                        title="TLS certificate has expired",
                        detail=f"Certificate expired {abs(report.tls.expires_in_days)} day(s) ago.",
                        remediation="Renew and deploy the certificate immediately (automate renewal).",
                    ))
                elif report.tls.expires_in_days < 14:
                    report.findings.append(Finding(
                        category="tls", severity="high",
                        title="TLS certificate expires very soon",
                        detail=f"Certificate expires in {report.tls.expires_in_days} day(s).",
                        remediation="Renew the certificate now and automate renewal.",
                    ))
                elif report.tls.expires_in_days < 30:
                    report.findings.append(Finding(
                        category="tls", severity="medium",
                        title="TLS certificate expires within 30 days",
                        detail=f"Certificate expires in {report.tls.expires_in_days} day(s).",
                        remediation="Schedule certificate renewal and automate it.",
                    ))
            if report.tls.version and report.tls.version not in ("TLSv1.2", "TLSv1.3"):
                report.findings.append(Finding(
                    category="tls", severity="medium",
                    title=f"Legacy TLS protocol negotiated: {report.tls.version}",
                    detail="TLS 1.0/1.1 are deprecated and considered insecure.",
                    remediation="Disable TLS 1.0/1.1 and allow only TLS 1.2 and TLS 1.3.",
                ))

    # ---- Header analysis --------------------------------------------------
    header_checks, header_findings = analyse_headers(headers)
    report.headers = header_checks
    report.findings.extend(header_findings)

    # ---- Misconfigurations, paths, rate limit ----------------------------
    report.findings.extend(analyse_misconfigurations(headers, cookies, body, is_https))

    if args.check_paths:
        report.findings.extend(analyse_paths(target, request_headers, args.timeout, context))

    if not args.no_rate_limit and args.rate_limit_count > 0:
        report.rate_limit = run_rate_limit_burst(
            target, request_headers, args.timeout, context,
            count=args.rate_limit_count, workers=args.rate_limit_workers,
        )
        report.findings.extend(analyse_rate_limit(report.rate_limit))

    # ---- Heuristic hardening score ---------------------------------------
    penalty = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in report.findings)
    report.score = max(0, 100 - penalty)
    report.findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.category, f.title))
    return report


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------


class Painter:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: str, code: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"


SEVERITY_COLOR = {"high": "31", "medium": "33", "low": "36", "info": "34", "ok": "32"}


def render_text(report: ProbeReport, color: bool = False) -> str:
    p = Painter(color)
    line = "=" * 74
    thin = "-" * 74
    out: List[str] = []
    out.append(line)
    out.append(p(f"  HTTP Endpoint Security Probe  v{__version__}", "1"))
    out.append(f"  Target     : {report.target}")
    out.append(f"  Scanned    : {report.scanned_at}")

    if report.error:
        out.append(p(f"  ERROR      : {report.error}", "31"))
        out.append(line)
        return "\n".join(out)

    out.append(f"  Response   : HTTP {report.status_code} {report.reason or ''}".rstrip()
               + f"  |  {report.latency_ms} ms  |  {report.bytes_read} bytes read")
    if report.final_url and report.final_url != report.target:
        out.append(f"  Final URL  : {report.final_url}")
    if report.server:
        out.append(f"  Server     : {report.server}")
    if report.content_type:
        out.append(f"  Content    : {report.content_type}")
    if report.tls is not None:
        if report.tls.error:
            out.append(p(f"  TLS        : ERROR — {report.tls.error}", "31"))
        else:
            expiry = (f"cert expires in {report.tls.expires_in_days}d"
                      if report.tls.expires_in_days is not None else "cert expiry unknown")
            out.append(f"  TLS        : {report.tls.version or '?'}  |  {report.tls.cipher or '?'}  |  {expiry}")
    out.append(line)

    # --- Security headers ---
    present = sum(1 for h in report.headers if h.present)
    total = len(report.headers)
    out.append("")
    out.append(p(f"  SECURITY HEADERS  ({present}/{total} present)", "1"))
    out.append("  " + thin[:-2])
    for h in report.headers:
        if h.ok and h.present:
            mark = p("[ OK ]", "32")
            val = h.value or h.note
            out.append(f"  {mark} {h.name:<30} {val}")
        elif h.ok:
            out.append(f"  [ -- ] {h.name:<30} {h.note}")
        else:
            mark = p(" [!!] ", SEVERITY_COLOR.get(h.severity, "31"))
            out.append(f"  {mark} {h.name:<30} {h.note}  -> {h.advice}" if h.advice
                       else f"  {mark} {h.name:<30} {h.note}")
    out.append("")

    # --- Rate limit ---
    if report.rate_limit is not None:
        r = report.rate_limit
        out.append(p("  RATE-LIMIT BURST", "1"))
        out.append("  " + thin[:-2])
        counts = "  ".join(f"{k} x {v}" for k, v in r.status_counts.items())
        out.append(f"  Requests     : {r.requests_sent} GET requests, {r.workers} concurrent, "
                   f"finished in {r.duration_seconds:.2f}s")
        out.append(f"  Status codes : {counts}")
        out.append(f"  Latency      : avg {r.avg_latency_ms} ms  |  max {r.max_latency_ms} ms")
        if r.throttled:
            out.append("  Throttling   : " + p(f"ACTIVE — first HTTP 429 at request #{r.first_429_at}", "32"))
            if r.retry_after:
                out.append(f"  Retry-After  : {r.retry_after}")
        else:
            out.append("  Throttling   : " + p("NOT OBSERVED during this burst", "33"))
        for k, v in r.throttle_headers.items():
            out.append(f"  Header       : {k} = {v}")
        out.append("")

    # --- Findings ---
    issues = [f for f in report.findings if f.severity in ("high", "medium", "low", "info")]
    passed = [f for f in report.findings if f.severity == "ok"]
    counts = Counter(f.severity for f in report.findings)
    out.append(p(f"  FINDINGS  (Hardening score: {report.score}/100)", "1"))
    out.append("  " + thin[:-2])
    if not issues and not passed:
        out.append("  No issues or notable checks recorded.")
    for f in issues + passed:
        tag = f"[{f.severity.upper():<6}]"
        out.append(f"  {p(tag, SEVERITY_COLOR.get(f.severity, '0'))} {f.title}")
        if f.detail:
            out.append(f"           {f.detail}")
        if f.remediation and f.severity != "info":
            out.append(f"           " + p(f"Fix: {f.remediation}", "2"))
    out.append("")
    out.append("  Summary: " + "  |  ".join(
        f"{sev}: {counts.get(sev, 0)}" for sev in ("high", "medium", "low", "info", "ok")))
    out.append("")
    out.append("  Authorised testing only. The score is a heuristic hardening indicator,")
    out.append("  not a formal audit. Rate-limit results depend on endpoint and scope.")
    out.append(line)
    return "\n".join(out)


def report_to_dict(report: ProbeReport) -> Dict:
    data = asdict(report)
    data["tool"] = f"probe.py {__version__}"
    return data


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="probe.py",
        description="HTTP endpoint security probe: security headers, misconfigurations, "
                    "rate-limit behaviour and TLS. For authorised testing only.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("targets", nargs="+", metavar="URL",
                        help="target URL(s), e.g. https://example.com")
    parser.add_argument("--json", action="store_true",
                        help="emit machine-readable JSON instead of the text report")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="also write the report to FILE")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="per-request timeout in seconds")
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT,
                        help="User-Agent header to send")
    parser.add_argument("--no-rate-limit", action="store_true",
                        help="skip the rate-limit burst test")
    parser.add_argument("--rate-limit-count", type=int, default=20,
                        help="number of requests in the rate-limit burst")
    parser.add_argument("--rate-limit-workers", type=int, default=4,
                        help="number of concurrent requests in the burst")
    parser.add_argument("--check-paths", action="store_true",
                        help="also check a short list of commonly exposed paths "
                             "(/.env, /.git/HEAD, /server-status, /actuator/env, security.txt)")
    parser.add_argument("--insecure", action="store_true",
                        help="do not verify TLS certificates (certificate checks are still reported)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("-V", "--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.rate_limit_workers < 1 or args.rate_limit_count < 0:
        parser.error("--rate-limit-workers must be >= 1 and --rate-limit-count >= 0")

    use_color = (not args.no_color) and sys.stdout.isatty() and not args.json
    reports = [scan(target, args) for target in args.targets]

    if args.json:
        payload = [report_to_dict(r) for r in reports]
        text = json.dumps(payload[0] if len(payload) == 1 else payload, indent=2, ensure_ascii=False)
    else:
        text = "\n\n".join(render_text(r, color=use_color) for r in reports)

    print(text)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"\n[+] report written to {args.output}", file=sys.stderr)

    return 2 if any(r.error for r in reports) else 0


if __name__ == "__main__":
    raise SystemExit(main())

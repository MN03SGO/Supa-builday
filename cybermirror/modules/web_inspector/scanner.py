"""Passive checks for one explicitly authorized HTTP(S) URL."""
from datetime import datetime, timezone
import socket
import ssl
from urllib.parse import urlsplit, urlunsplit

import httpx

from cybermirror.core.checks import check
from cybermirror.core.models import CheckResult, ModuleIssue

MODULE = "web_inspector"
TIMEOUT = 5.0
MAX_URL_LENGTH = 2048


def validate_url(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_URL_LENGTH:
        raise ValueError("URL must contain 1 to 2048 characters")
    if any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValueError("URL must not contain spaces or control characters")
    try:
        parts = urlsplit(value)
        port = parts.port  # Also checks invalid and out-of-range ports.
        host = parts.hostname
    except ValueError as exc:
        raise ValueError("Invalid URL or port") from exc
    if parts.scheme.lower() not in ("http", "https") or not host:
        raise ValueError("URL must be an absolute HTTP or HTTPS URL with a host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Credentials in URLs are not allowed")
    if parts.query or parts.fragment:
        raise ValueError("Query strings and fragments are not supported")
    try:
        host.encode("idna")
    except UnicodeError as exc:
        raise ValueError("Invalid hostname") from exc
    if "\\" in parts.netloc or "%" in parts.netloc:
        raise ValueError("Invalid hostname")
    del port
    return urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/", "", ""))



HEADERS = (
    ("content-security-policy", "Content-Security-Policy", "medium", "Define a Content-Security-Policy appropriate for the application."),
    ("x-content-type-options", "X-Content-Type-Options", "low", "Set X-Content-Type-Options to nosniff."),
    ("referrer-policy", "Referrer-Policy", "low", "Set an appropriate Referrer-Policy."),
    ("strict-transport-security", "Strict-Transport-Security", "medium", "Enable HSTS after ensuring HTTPS is supported for the intended scope."),
)


def header_specs(target: str):
    return [entry for entry in HEADERS if entry[0] != "strict-transport-security" or urlsplit(target).scheme == "https"]


def inspect_headers(target: str, headers: httpx.Headers | None) -> list[CheckResult]:
    results = []
    for key, label, severity, remediation in header_specs(target):
        status = "unknown" if headers is None else ("pass" if headers.get(key, "").strip() else "fail")
        results.append(check(MODULE, target, f"web.{key.replace('-', '_')}_missing", key, status,
                             title=f"Missing {label}",
                             description=f"The response does not include {label}; impact depends on the application and deployment.",
                             severity=severity, evidence=f"{label} absent or empty", remediation=remediation,
                             detail="HTTP response unavailable" if headers is None else ""))
    if headers is None:
        status = "unknown"
    else:
        csp = headers.get("content-security-policy", "")
        frame_policy = any(part.strip().lower().startswith("frame-ancestors ") and part.strip()[len("frame-ancestors"):].strip()
                           for part in csp.split(";"))
        status = "pass" if headers.get("x-frame-options", "").strip() or frame_policy else "fail"
    results.append(check(MODULE, target, "web.framing_missing", "framing", status,
                         title="Missing framing protection", description="Neither X-Frame-Options nor a CSP frame-ancestors directive was found; framing may enable clickjacking.",
                         severity="medium", evidence="No X-Frame-Options or CSP frame-ancestors",
                         remediation="Set an appropriate CSP frame-ancestors directive or X-Frame-Options.",
                         detail="HTTP response unavailable" if headers is None else ""))
    return results


def inspect_tls(target: str, timeout: float = TIMEOUT) -> list[CheckResult]:
    parts = urlsplit(target)
    try:
        context = ssl.create_default_context()
        with socket.create_connection((parts.hostname, parts.port or 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=parts.hostname) as tls:
                cert = tls.getpeercert()
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        remaining = (expires - datetime.now(timezone.utc)).total_seconds() / 86400
        return [check(MODULE, target, "web.tls_invalid", "certificate", "pass"),
                check(MODULE, target, "web.tls_expiring", "certificate", "fail" if remaining < 30 else "pass",
                      title="TLS certificate expires soon", description="The verified TLS certificate expires in less than 30 days.",
                      severity="medium", evidence=f"Expires: {expires.isoformat()}", remediation="Renew the certificate before it expires.")]
    except ssl.SSLCertVerificationError as exc:
        return [check(MODULE, target, "web.tls_invalid", "certificate", "fail", title="TLS certificate verification failed",
                      description="The certificate chain, hostname, or validity period could not be verified.", severity="high",
                      evidence=f"Verification error: {getattr(exc, 'verify_message', 'certificate verification failed')}",
                      remediation="Install a valid certificate trusted by clients for this hostname."),
                check(MODULE, target, "web.tls_expiring", "certificate", "unknown", detail="Certificate could not be verified")]
    except (OSError, ssl.SSLError, ValueError, KeyError) as exc:
        detail = f"TLS certificate could not be checked ({type(exc).__name__})"
        return [check(MODULE, target, ident, "certificate", "unknown", detail=detail)
                for ident in ("web.tls_invalid", "web.tls_expiring")]


class WebSecurityInspector:
    name = MODULE

    def __init__(self, timeout: float = TIMEOUT) -> None:
        from cybermirror.core.config import WebSettings
        self.timeout = WebSettings(timeout_seconds=timeout).timeout_seconds

    def scan(self, target: str) -> list[CheckResult | ModuleIssue]:
        target = validate_url(target)
        is_http = urlsplit(target).scheme == "http"
        results = [check(MODULE, target, "web.http_unencrypted", "scheme", "fail" if is_http else "pass",
                         title="HTTP is not encrypted", description="The requested URL uses HTTP, so traffic can be read or modified in transit.",
                         severity="medium", evidence="Scheme: http", remediation="Serve the application over HTTPS and redirect HTTP requests to HTTPS.")]
        if not is_http:
            results.extend(inspect_tls(target, self.timeout))
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=False, trust_env=False) as client:
                with client.stream("GET", target) as response:
                    results.append(check(MODULE, target, "web.http_response", "response", "pass",
                                         detail=f"Status: {response.status_code}; HTTP version: {response.http_version}"))
                    results.extend(inspect_headers(target, response.headers))
        except httpx.HTTPError as exc:
            detail = f"HTTP request failed ({type(exc).__name__}); header checks were skipped"
            results.append(ModuleIssue(message=detail))
            results.append(check(MODULE, target, "web.http_response", "response", "unknown", detail="HTTP response unavailable"))
            results.extend(inspect_headers(target, None))
        return results

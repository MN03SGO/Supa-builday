"""Passive checks for one explicitly authorized HTTP(S) URL."""
from datetime import datetime, timezone
import socket
import ssl
from urllib.parse import urlsplit, urlunsplit

import httpx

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


def finding(target: str, check_id: str, subject: str, title: str, description: str, severity: str, evidence: str = "", remediation: str = "") -> dict:
    return dict(module=MODULE, target=target, check_id=check_id, subject=subject, title=title, description=description,
                severity=severity, evidence=evidence, remediation=remediation)


def inspect_headers(target: str, headers: httpx.Headers) -> list[dict]:
    checks = [
        ("content-security-policy", "Content-Security-Policy", "medium", "Define a Content-Security-Policy appropriate for the application."),
        ("x-content-type-options", "X-Content-Type-Options", "low", "Set X-Content-Type-Options to nosniff."),
        ("referrer-policy", "Referrer-Policy", "low", "Set an appropriate Referrer-Policy."),
    ]
    if urlsplit(target).scheme == "https":
        checks.append(("strict-transport-security", "Strict-Transport-Security", "medium", "Enable HSTS after ensuring HTTPS is supported for the intended scope."))
    findings = []
    for key, label, severity, remediation in checks:
        if not headers.get(key, "").strip():
            findings.append(finding(target, f"web.{key.replace('-', '_')}_missing", key, f"Missing {label}",
                f"The response does not include {label}; impact depends on the application and deployment.",
                severity, f"{label} absent or empty", remediation))
    csp = headers.get("content-security-policy", "")
    frame_policy = any(part.strip().lower().startswith("frame-ancestors ") and part.strip()[len("frame-ancestors"):].strip()
                       for part in csp.split(";"))
    if not headers.get("x-frame-options", "").strip() and not frame_policy:
        findings.append(finding(target, "web.framing_missing", "framing", "Missing framing protection",
            "Neither X-Frame-Options nor a CSP frame-ancestors directive was found; framing may enable clickjacking.",
            "medium", "No X-Frame-Options or CSP frame-ancestors", "Set an appropriate CSP frame-ancestors directive or X-Frame-Options."))
    return findings


def inspect_tls(target: str, timeout: float = TIMEOUT) -> list[dict]:
    parts = urlsplit(target)
    try:
        context = ssl.create_default_context()
        with socket.create_connection((parts.hostname, parts.port or 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=parts.hostname) as tls:
                cert = tls.getpeercert()
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        remaining = (expires - datetime.now(timezone.utc)).total_seconds() / 86400
        if remaining < 30:
            return [finding(target, "web.tls_expiring", "certificate", "TLS certificate expires soon", "The verified TLS certificate expires in less than 30 days.",
                            "medium", f"Expires: {expires.isoformat()}", "Renew the certificate before it expires.")]
        return [finding(target, "web.tls_verified", "certificate", "TLS certificate verified", "The certificate chain and hostname were verified using the system trust store.",
                        "informational", f"Expires: {expires.isoformat()}", "Monitor certificate expiry and renewal.")]
    except ssl.SSLCertVerificationError as exc:
        return [finding(target, "web.tls_invalid", "certificate", "TLS certificate verification failed", "The certificate chain, hostname, or validity period could not be verified.",
                        "high", f"Verification error: {getattr(exc, 'verify_message', 'certificate verification failed')}", "Install a valid certificate trusted by clients for this hostname.")]
    except (OSError, ssl.SSLError, ValueError, KeyError) as exc:
        return [finding(target, "web.tls_unavailable", "certificate", "TLS certificate could not be checked", "A verified TLS connection could not be established; certificate validity is unknown.",
                        "informational", f"{type(exc).__name__}", "Check connectivity and TLS configuration, then retry.")]


class WebSecurityInspector:
    name = MODULE

    def __init__(self, timeout: float = TIMEOUT) -> None:
        from cybermirror.core.config import WebSettings
        self.timeout = WebSettings(timeout_seconds=timeout).timeout_seconds

    def scan(self, target: str) -> list[dict]:
        target = validate_url(target)
        findings = []
        if urlsplit(target).scheme == "http":
            findings.append(finding(target, "web.http_unencrypted", "scheme", "HTTP is not encrypted", "The requested URL uses HTTP, so traffic can be read or modified in transit.",
                                    "medium", "Scheme: http", "Serve the application over HTTPS and redirect HTTP requests to HTTPS."))
        else:
            findings.extend(inspect_tls(target, self.timeout))
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=False, trust_env=False) as client:
                with client.stream("GET", target) as response:
                    findings.append(finding(target, "web.http_response", "response", "HTTP response received", "The server returned an HTTP response. Redirects are not followed.",
                                            "informational", f"Status: {response.status_code}; HTTP version: {response.http_version}"))
                    findings.extend(inspect_headers(target, response.headers))
        except httpx.HTTPError as exc:
            findings.append(finding(target, "web.http_failed", "response", "HTTP request failed", "The HTTP response could not be obtained; header checks were skipped.",
                                    "medium", f"{type(exc).__name__}", "Check the URL, network connectivity and TLS configuration."))
        return findings

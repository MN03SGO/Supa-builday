"""Optional Supabase Auth and PostgREST integration."""
import base64
import json
import os
from urllib.parse import urlsplit

import httpx
from dotenv import dotenv_values
from pydantic import ValidationError

from cybermirror.core.models import AuditResult


class SupabaseError(Exception):
    """An integration failure safe to show to the user."""


def config() -> tuple[str, str]:
    try:
        # Read only the current directory's configuration; never execute it.
        local = dotenv_values(".env", interpolate=False)
    except OSError as exc:
        raise SupabaseError("Unable to read the local .env configuration") from exc
    url = (os.environ.get("SUPABASE_URL", local.get("SUPABASE_URL") or "")).rstrip("/")
    key = os.environ.get("SUPABASE_PUBLISHABLE_KEY", local.get("SUPABASE_PUBLISHABLE_KEY") or "")
    try:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment or parsed.path or parsed.port not in (None, 443):
            raise ValueError
    except ValueError as exc:
        raise SupabaseError("SUPABASE_URL must be an HTTPS project origin") from exc
    if key.startswith("sb_publishable_"):
        pass
    else:
        # Legacy JWT API keys include an untrusted role claim; it is used only
        # to reject non-anon keys, never to authorize a request.
        try:
            encoded = key.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
            if claims.get("role") != "anon":
                raise ValueError
        except (IndexError, ValueError, TypeError, AttributeError):
            raise SupabaseError("Set SUPABASE_PUBLISHABLE_KEY to a publishable or legacy anon key (never a secret/service key)") from None
    return url, key


def request(method: str, path: str, *, email: str | None = None, password: str | None = None, token: str | None = None, payload: dict | None = None) -> object:
    url, key = config()
    try:
        with httpx.Client(timeout=10.0, follow_redirects=False, trust_env=False) as client:
            if token is None:
                if not email or not password:
                    raise SupabaseError("Supabase email and password are required")
                auth = client.post(f"{url}/auth/v1/token", params={"grant_type": "password"}, headers={"apikey": key}, json={"email": email, "password": password})
                if auth.status_code in (400, 401, 403):
                    raise SupabaseError("Supabase authentication failed; check your email, password, and confirmed account")
                auth.raise_for_status()
                auth_data = auth.json()
                token = auth_data.get("access_token") if isinstance(auth_data, dict) else None
            if not isinstance(token, str) or not token:
                raise SupabaseError("Supabase Auth did not return an access token")
            response = client.request(method, f"{url}/rest/v1/{path}", headers={"apikey": key, "Authorization": f"Bearer {token}", "Prefer": "return=representation"}, json=payload)
            if response.status_code == 404:
                raise SupabaseError("Supabase audits table is unavailable; apply the migration and check Data API configuration")
            if response.status_code in (401, 403):
                raise SupabaseError("Supabase denied access to audits; check authentication, grants, and RLS policies")
            response.raise_for_status()
            return response.json()
    except (httpx.HTTPError, ValueError) as exc:
        # Do not print response bodies, credentials, keys, or access tokens.
        status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
        raise SupabaseError(f"Supabase request failed{f' (HTTP {status})' if status else ''}") from exc


def sync(result: AuditResult, email: str | None = None, password: str | None = None, *, token: str | None = None) -> None:
    request("POST", "audits", email=email, password=password, token=token, payload={"report": result.model_dump(mode="json")})


def history(email: str | None = None, password: str | None = None, *, token: str | None = None) -> object:
    return request("GET", "audits?select=id,created_at,report&order=created_at.desc&limit=20", email=email, password=password, token=token)


def get_audit(audit_id: int, email: str | None = None, password: str | None = None, *, token: str | None = None) -> AuditResult:
    """Fetch a single audit; RLS restricts results to the signed-in user."""
    if isinstance(audit_id, bool) or not isinstance(audit_id, int) or audit_id < 1:
        raise SupabaseError("Audit ID must be a positive integer")
    rows = request("GET", f"audits?select=report&id=eq.{audit_id}&limit=1", email=email, password=password, token=token)
    if not isinstance(rows, list):
        raise SupabaseError("Supabase returned an unexpected response")
    if not rows:
        raise SupabaseError("Audit not found or not accessible to this user")
    if len(rows) != 1 or not isinstance(rows[0], dict) or not isinstance(rows[0].get("report"), dict):
        raise SupabaseError("Supabase returned an invalid audit")
    try:
        return AuditResult.model_validate(rows[0]["report"])
    except ValidationError as exc:
        raise SupabaseError("Supabase returned an invalid audit") from exc

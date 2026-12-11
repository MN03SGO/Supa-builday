"""Opt-in Supabase sessions stored only in a supported system keyring."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import tempfile
import time

import httpx
import keyring

from cybermirror.integrations.supabase import SupabaseError, config

# Reject plaintext and unknown third-party keyring backends.
TRUSTED_BACKENDS = {
    "keyring.backends.SecretService",
    "keyring.backends.kwallet",
    "keyring.backends.macOS",
    "keyring.backends.Windows",
}
ACCOUNT = "session"


def _backend(required: bool = False):
    try:
        backend = keyring.get_keyring()
        if type(backend).__module__ not in TRUSTED_BACKENDS:
            raise RuntimeError("No supported system keyring")
        return backend
    except Exception as exc:
        if required:
            raise SupabaseError("A supported, unlocked system keyring is required for saved sessions") from exc
        return None


def check_available() -> None:
    _backend(required=True)


def _service(url: str) -> str:
    return f"CyberMirror:{url}"


@contextmanager
def _lock(url: str):
    # Serialize refresh-token rotation across simultaneous CLI processes.
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:24]
    path = Path(tempfile.gettempdir()) / f"cybermirror-{os.getuid()}-{digest}.lock"
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            details = os.fstat(fd)
            if details.st_uid != os.getuid() or not stat.S_ISREG(details.st_mode):
                raise OSError("Invalid session lock")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)
    except OSError as exc:
        raise SupabaseError("Could not lock the local session") from exc


def _read(backend, url: str) -> dict | None:
    try:
        raw = backend.get_password(_service(url), ACCOUNT)
    except Exception as exc:
        raise SupabaseError("Could not read the system keyring; unlock it and retry") from exc
    if raw is None:
        return None
    try:
        data = json.loads(raw)
        if (not isinstance(data, dict) or not isinstance(data.get("access_token"), str) or not data["access_token"]
                or not isinstance(data.get("refresh_token"), str) or not data["refresh_token"]
                or isinstance(data.get("expires_at"), bool) or not isinstance(data.get("expires_at"), (int, float))
                or not math.isfinite(data["expires_at"]) or data["expires_at"] < 0):
            raise ValueError
        return data
    except (ValueError, TypeError) as exc:
        raise SupabaseError("Saved session is invalid; run cybermirror login again") from exc


def _write(backend, url: str, data: dict) -> None:
    try:
        backend.set_password(_service(url), ACCOUNT, json.dumps(data))
    except Exception as exc:
        raise SupabaseError("Could not save the session in the system keyring") from exc


def _token_request(url: str, key: str, grant: str, body: dict) -> dict:
    try:
        with httpx.Client(timeout=10.0, follow_redirects=False, trust_env=False) as client:
            response = client.post(f"{url}/auth/v1/token", params={"grant_type": grant}, headers={"apikey": key}, json=body)
            if response.status_code in (400, 401, 403):
                if grant == "refresh_token":
                    raise SupabaseError("Saved session expired or was revoked; run cybermirror login again")
                raise SupabaseError("Supabase authentication failed; check your email, password, and confirmed account")
            response.raise_for_status()
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError
            access = data.get("access_token")
            refresh = data.get("refresh_token")
            expires_in = data.get("expires_in")
            if (not isinstance(access, str) or not access or not isinstance(refresh, str) or not refresh
                    or isinstance(expires_in, bool) or not isinstance(expires_in, (int, float))
                    or not math.isfinite(expires_in) or expires_in <= 0):
                raise ValueError
            return {"access_token": access, "refresh_token": refresh, "expires_at": time.time() + expires_in}
    except (httpx.HTTPError, ValueError) as exc:
        raise SupabaseError("Could not establish or refresh the Supabase session") from exc


def login(email: str, password: str) -> None:
    url, key = config()
    backend = _backend(required=True)
    with _lock(url):
        data = _token_request(url, key, "password", {"email": email, "password": password})
        _write(backend, url, data)


def _access_locked(backend, url: str, key: str) -> str | None:
    data = _read(backend, url)
    if data is None:
        return None
    if data["expires_at"] <= time.time() + 60:
        data = _token_request(url, key, "refresh_token", {"refresh_token": data["refresh_token"]})
        _write(backend, url, data)
    return data["access_token"]


def get_access_token() -> str | None:
    url, key = config()
    backend = _backend()
    if backend is None:
        return None
    with _lock(url):
        return _access_locked(backend, url, key)


def logout() -> bool:
    """Revoke the current session in Supabase and remove its local tokens."""
    url, key = config()
    backend = _backend(required=True)
    with _lock(url):
        if _read(backend, url) is None:
            return False
        failure = None
        try:
            token = _access_locked(backend, url, key)
            with httpx.Client(timeout=10.0, follow_redirects=False, trust_env=False) as client:
                response = client.post(f"{url}/auth/v1/logout", params={"scope": "local"}, headers={"apikey": key, "Authorization": f"Bearer {token}"})
                response.raise_for_status()
        except (httpx.HTTPError, SupabaseError):
            failure = "Local session removed, but Supabase logout could not be confirmed"
        try:
            backend.delete_password(_service(url), ACCOUNT)
        except Exception as exc:
            raise SupabaseError("Could not remove the session from the system keyring") from exc
        if failure:
            raise SupabaseError(failure)
        return True

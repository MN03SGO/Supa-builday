from concurrent.futures import ThreadPoolExecutor
import json
import time

import httpx
import pytest
from typer.testing import CliRunner

from cybermirror.cli import main as cli
from cybermirror.integrations import session, supabase


class MemoryKeyring:
    def __init__(self):
        self.values = {}

    def get_password(self, service, account):
        return self.values.get((service, account))

    def set_password(self, service, account, value):
        self.values[(service, account)] = value

    def delete_password(self, service, account):
        del self.values[(service, account)]


@pytest.fixture
def setup_session(monkeypatch, tmp_path):
    backend = MemoryKeyring()
    monkeypatch.setattr(session, "_backend", lambda required=False: backend)
    monkeypatch.setattr(session.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(session, "config", lambda: ("https://test.supabase.co", "sb_publishable_test"))
    return backend


def test_login_reuse_refresh_and_logout(monkeypatch, setup_session):
    calls = []
    now = [1000.0]
    monkeypatch.setattr(session.time, "time", lambda: now[0])
    def handler(request):
        calls.append(request)
        if request.url.path == "/auth/v1/logout":
            assert request.url.params["scope"] == "local"
            assert request.headers["authorization"] == "Bearer second-access"
            return httpx.Response(204)
        if request.url.params["grant_type"] == "password":
            assert json.loads(request.content)["password"] == "private-password"
            return httpx.Response(200, json={"access_token": "first-access", "refresh_token": "first-refresh", "expires_in": 3600})
        assert json.loads(request.content) == {"refresh_token": "first-refresh"}
        return httpx.Response(200, json={"access_token": "second-access", "refresh_token": "second-refresh", "expires_in": 3600})
    real_client = httpx.Client
    monkeypatch.setattr(session.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    session.login("user@example.test", "private-password")
    assert "private-password" not in next(iter(setup_session.values.values()))
    assert "user@example.test" not in next(iter(setup_session.values.values()))
    assert session.get_access_token() == "first-access"
    assert len(calls) == 1
    now[0] += 3600
    assert session.get_access_token() == "second-access"
    assert "second-refresh" in next(iter(setup_session.values.values()))
    assert session.logout()
    assert not setup_session.values
    assert not session.logout()


def test_concurrent_refresh_happens_once(monkeypatch, setup_session):
    url = "https://test.supabase.co"
    setup_session.set_password(session._service(url), session.ACCOUNT, json.dumps({"access_token": "old", "refresh_token": "old-refresh", "expires_at": 0}))
    calls = []
    def refresh(url, key, grant, body):
        calls.append(body)
        time.sleep(0.05)
        return {"access_token": "new", "refresh_token": "new-refresh", "expires_at": time.time() + 3600}
    monkeypatch.setattr(session, "_token_request", refresh)
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(lambda _: session.get_access_token(), range(2))) == ["new", "new"]
    assert len(calls) == 1


def test_untrusted_keyring_is_never_used(monkeypatch):
    class UnsafeBackend:
        pass
    monkeypatch.setattr(session.keyring, "get_keyring", lambda: UnsafeBackend())
    assert session._backend() is None
    with pytest.raises(supabase.SupabaseError, match="system keyring"):
        session.check_available()


def test_revoked_session_does_not_disclose_token(monkeypatch, setup_session):
    url = "https://test.supabase.co"
    setup_session.set_password(session._service(url), session.ACCOUNT, json.dumps({"access_token": "old-secret", "refresh_token": "refresh-secret", "expires_at": 0}))
    real_client = httpx.Client
    monkeypatch.setattr(session.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(lambda request: httpx.Response(400, json={"error": "refresh-secret"})), **kwargs))
    with pytest.raises(supabase.SupabaseError, match="login again") as exc:
        session.get_access_token()
    assert "refresh-secret" not in str(exc.value)
    assert setup_session.values


def test_logout_removes_tokens_even_if_supabase_unavailable(monkeypatch, setup_session):
    url = "https://test.supabase.co"
    setup_session.set_password(session._service(url), session.ACCOUNT, json.dumps({"access_token": "access", "refresh_token": "refresh", "expires_at": time.time() + 3600}))
    def handler(request):
        raise httpx.ConnectError("unavailable")
    real_client = httpx.Client
    monkeypatch.setattr(session.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    with pytest.raises(supabase.SupabaseError, match="removed.*could not be confirmed"):
        session.logout()
    assert not setup_session.values


def test_saved_session_skips_credentials(monkeypatch):
    monkeypatch.setattr(cli.session, "get_access_token", lambda: "saved-token")
    monkeypatch.setattr(cli, "credentials", lambda: pytest.fail("No password should be requested"))
    seen = []
    monkeypatch.setattr(cli, "history", lambda **kwargs: seen.append(kwargs) or [])
    result = CliRunner().invoke(cli.app, ["audits"])
    assert result.exit_code == 0, result.output
    assert seen == [{"token": "saved-token"}]
    assert "No audits found" in result.output


def test_saved_token_is_sent_without_password_login(monkeypatch):
    seen = []
    def handler(request):
        seen.append(request)
        return httpx.Response(200, json=[])
    real_client = httpx.Client
    monkeypatch.setattr(supabase.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    monkeypatch.setenv("SUPABASE_URL", "https://test.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    assert supabase.history(token="saved-token") == []
    assert len(seen) == 1
    assert seen[0].url.path == "/rest/v1/audits"
    assert seen[0].headers["authorization"] == "Bearer saved-token"


def test_cli_login_stores_session(monkeypatch):
    monkeypatch.setattr(cli, "config", lambda: ("https://test.supabase.co", "key"))
    monkeypatch.setattr(cli.session, "check_available", lambda: None)
    monkeypatch.setattr(cli, "credentials", lambda: ("user@example.test", "password"))
    seen = []
    monkeypatch.setattr(cli.session, "login", lambda email, password: seen.append((email, password)))
    result = CliRunner().invoke(cli.app, ["login"])
    assert result.exit_code == 0, result.output
    assert seen == [("user@example.test", "password")]
    assert "session saved" in result.output
    assert "password" not in result.output


def test_cli_login_checks_keyring_before_prompting(monkeypatch):
    monkeypatch.setattr(cli, "config", lambda: ("https://test.supabase.co", "key"))
    def unavailable():
        raise supabase.SupabaseError("No system keyring")
    monkeypatch.setattr(cli.session, "check_available", unavailable)
    monkeypatch.setattr(cli, "credentials", lambda: pytest.fail("No password should be requested"))
    result = CliRunner().invoke(cli.app, ["login"])
    assert result.exit_code == 1
    assert "No system keyring" in result.output

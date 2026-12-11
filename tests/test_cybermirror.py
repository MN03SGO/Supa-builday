import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from cybermirror.cli.main import app
from cybermirror.core.engine import AuditEngine
from cybermirror.core.models import AuditResult, Finding
from cybermirror.integrations import supabase
from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector
from cybermirror.modules.web_inspector.scanner import WebSecurityInspector, inspect_headers, validate_url


def test_finding_validation():
    base = dict(module="test", title="Title", description="Description", severity="low", target="localhost")
    assert Finding(**base).id
    with pytest.raises(ValidationError):
        Finding(**{**base, "severity": "severe"})
    with pytest.raises(ValidationError):
        Finding(**{**base, "timestamp": "2026-01-01T00:00:00"})
    with pytest.raises(ValidationError):
        Finding(**{**base, "title": "  "})


def test_engine_normalizes_and_continues():
    class First:
        name = "first"
        def scan(self, target):
            return [dict(module="forged", target="other", title="Valid", description="Description", severity="low"),
                    dict(title="Invalid", description="Description", severity="bogus")]
    class Broken:
        name = "broken"
        def scan(self, target):
            raise RuntimeError("failure")
    class Last:
        name = "last"
        def scan(self, target):
            return [dict(title="Last", description="Description", severity="informational")]
    engine = AuditEngine()
    for module in (First(), Broken(), Last()):
        engine.register(module)
    with pytest.raises(ValueError):
        engine.register(First())
    result = engine.run("localhost")
    assert [f.module for f in result.findings] == ["first", "last"]
    assert all(f.target == "localhost" for f in result.findings)
    assert len(result.errors) == 2
    assert len(engine.run("localhost", ["last"]).findings) == 1
    with pytest.raises(ValueError):
        engine.run("localhost", ["unknown"])


@pytest.mark.parametrize("url", ["example.com", "ftp://example.com", "http://user:pass@example.com", "https://example.com/?secret=1", "http://example.com:99999", "http://example.com\n", "http://exa mple.com"])
def test_invalid_urls(url):
    with pytest.raises(ValueError):
        validate_url(url)


def test_headers_and_csp_frame_ancestors():
    headers = httpx.Headers({"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Strict-Transport-Security": "max-age=31536000"})
    assert inspect_headers("https://example.test/", headers) == []
    missing = inspect_headers("https://example.test/", httpx.Headers({"Content-Security-Policy": "default-src 'none'"}))
    assert any(f["title"] == "Missing framing protection" for f in missing)
    assert all(f["severity"] != "critical" for f in missing)


@pytest.fixture
def server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.end_headers()
        def log_message(self, *args):
            pass
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}/"
    httpd.shutdown()
    thread.join()
    httpd.server_close()


def test_cli_scan_and_json(server, tmp_path):
    output = tmp_path / "nested" / "audit.json"
    result = CliRunner().invoke(app, ["scan", server, "--output", str(output)])
    assert result.exit_code == 0, result.output
    report = AuditResult.model_validate(json.loads(output.read_text()))
    assert any(f.title == "HTTP response received" and "200" in f.evidence for f in report.findings)
    assert not any(f.title == "Missing framing protection" for f in report.findings)
    assert "MEDIUM" in result.output


def test_connection_failure(monkeypatch):
    class Client:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def stream(self, *args, **kwargs): raise httpx.ConnectError("unreachable")
    monkeypatch.setattr(httpx, "Client", Client)
    assert any(f["title"] == "HTTP request failed" for f in WebSecurityInspector().scan("http://localhost/"))


def test_system_module():
    result = AuditEngine()
    result.register(SystemSecurityInspector())
    audit = result.run("localhost")
    assert not audit.errors
    assert audit.findings
    assert all(f.module == "system_inspector" for f in audit.findings)


def test_supabase_auth_and_sync(monkeypatch):
    seen = []
    def handler(request):
        seen.append(request)
        if request.url.path == "/auth/v1/token":
            return httpx.Response(200, json={"access_token": "user-token"})
        assert request.headers["authorization"] == "Bearer user-token"
        assert json.loads(request.content)["report"]["target"] == "localhost"
        return httpx.Response(201, json=[{"id": 1}])
    real_client = httpx.Client
    monkeypatch.setattr(supabase.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    monkeypatch.setenv("SUPABASE_URL", "https://test.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    supabase.sync(AuditResult(target="localhost"), "user@example.test", "password")
    assert len(seen) == 2
    assert seen[0].url.params["grant_type"] == "password"


def test_cli_basics():
    runner = CliRunner()
    for args in (["--help"], ["version"], ["info"]):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output


def test_tls_invalid_certificate_is_reported(monkeypatch):
    import ssl
    from cybermirror.modules.web_inspector import scanner
    def invalid(*args, **kwargs):
        raise ssl.SSLCertVerificationError("certificate verify failed")
    monkeypatch.setattr(scanner.socket, "create_connection", invalid)
    result = scanner.inspect_tls("https://localhost/")
    assert result[0]["title"] == "TLS certificate verification failed"
    assert result[0]["severity"] == "high"


def test_supabase_rejects_secret_key(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://test.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_secret_123")
    with pytest.raises(supabase.SupabaseError):
        supabase.config()


def test_https_rejects_self_signed_certificate(tmp_path):
    import shutil
    import ssl
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl is required to create a test certificate")
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"],
                   check=True, capture_output=True, timeout=15)
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
        def log_message(self, *args):
            pass
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        results = WebSecurityInspector().scan(f"https://localhost:{httpd.server_port}/")
        assert any(f["title"] == "TLS certificate verification failed" for f in results)
        assert any(f["title"] == "HTTP request failed" for f in results)
        assert not any(f["title"] == "HTTP response received" for f in results)
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()


@pytest.mark.parametrize(("phase", "status", "expected"), [
    ("auth", 400, "authentication failed"),
    ("database", 404, "apply the migration"),
    ("database", 403, "RLS policies"),
])
def test_supabase_errors_are_actionable_and_do_not_leak_credentials(monkeypatch, phase, status, expected):
    def handler(request):
        if request.url.path == "/auth/v1/token":
            return httpx.Response(status, json={"error": "password"}) if phase == "auth" else httpx.Response(200, json={"access_token": "secret-token"})
        return httpx.Response(status, json={"message": "secret-token"})
    real_client = httpx.Client
    monkeypatch.setattr(supabase.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    monkeypatch.setenv("SUPABASE_URL", "https://test.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    with pytest.raises(supabase.SupabaseError) as exc:
        supabase.sync(AuditResult(target="localhost"), "user@example.test", "my-secret-pass")
    assert expected in str(exc.value)
    assert "secret-token" not in str(exc.value)
    assert "my-secret-pass" not in str(exc.value)


def test_supabase_rejects_unexpected_auth_response(monkeypatch):
    real_client = httpx.Client
    monkeypatch.setattr(supabase.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[])), **kwargs))
    monkeypatch.setenv("SUPABASE_URL", "https://test.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    with pytest.raises(supabase.SupabaseError, match="did not return an access token"):
        supabase.sync(AuditResult(target="localhost"), "user@example.test", "password")


def test_supabase_config_loads_dotenv_without_overriding_environment(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_PUBLISHABLE_KEY", raising=False)
    (tmp_path / ".env").write_text("SUPABASE_URL='https://file.supabase.co'\nSUPABASE_PUBLISHABLE_KEY='sb_publishable_file'\n")
    assert supabase.config() == ("https://file.supabase.co", "sb_publishable_file")
    monkeypatch.setenv("SUPABASE_URL", "https://env.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_env")
    assert supabase.config() == ("https://env.supabase.co", "sb_publishable_env")


def test_supabase_config_does_not_execute_dotenv(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_PUBLISHABLE_KEY", raising=False)
    (tmp_path / ".env").write_text("SUPABASE_URL=https://file.supabase.co\nSUPABASE_PUBLISHABLE_KEY='sb_publishable_$(touch owned)'\n")
    assert supabase.config()[1] == 'sb_publishable_$(touch owned)'
    assert not (tmp_path / 'owned').exists()


def test_upload_existing_report(monkeypatch, tmp_path):
    from cybermirror.cli import main as cli
    original = AuditResult(target="http://localhost:8000/")
    report = tmp_path / "report.json"
    report.write_text(original.model_dump_json(), encoding="utf-8")
    sent = []
    monkeypatch.setattr(cli.session, "get_access_token", lambda: None)
    monkeypatch.setattr(cli, "credentials", lambda: ("user@example.test", "password"))
    monkeypatch.setattr(cli, "sync", lambda result, email, password: sent.append(result))
    result = CliRunner().invoke(app, ["upload", str(report)])
    assert result.exit_code == 0, result.output
    assert sent == [original]
    assert "Report synchronized" in result.output


def test_upload_rejects_invalid_report_before_authentication(monkeypatch, tmp_path):
    from cybermirror.cli import main as cli
    report = tmp_path / "invalid.json"
    report.write_text('{"target": "", "findings": "invalid"}', encoding="utf-8")
    monkeypatch.setattr(cli, "credentials", lambda: pytest.fail("Invalid reports must not ask for credentials"))
    result = CliRunner().invoke(app, ["upload", str(report)])
    assert result.exit_code == 1
    assert "valid CyberMirror JSON" in result.output


def test_get_audit_requests_exact_id_and_validates_result(monkeypatch):
    original = AuditResult(target="http://localhost:8000/")
    seen = []
    def handler(request):
        if request.url.path == "/auth/v1/token":
            return httpx.Response(200, json={"access_token": "user-token"})
        seen.append(request)
        return httpx.Response(200, json=[{"report": original.model_dump(mode="json")}])
    real_client = httpx.Client
    monkeypatch.setattr(supabase.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    monkeypatch.setenv("SUPABASE_URL", "https://test.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    assert supabase.get_audit(3, "user@example.test", "password") == original
    assert seen[0].url.params["id"] == "eq.3"
    assert seen[0].headers["authorization"] == "Bearer user-token"


def test_get_audit_handles_missing_or_invalid_result(monkeypatch):
    monkeypatch.setattr(supabase, "request", lambda *args, **kwargs: [])
    with pytest.raises(supabase.SupabaseError, match="not found or not accessible"):
        supabase.get_audit(9, "user@example.test", "password")
    monkeypatch.setattr(supabase, "request", lambda *args, **kwargs: [{"report": {"target": ""}}])
    with pytest.raises(supabase.SupabaseError, match="invalid audit"):
        supabase.get_audit(9, "user@example.test", "password")
    with pytest.raises(supabase.SupabaseError, match="positive integer"):
        supabase.get_audit(0, "user@example.test", "password")


def test_show_audit_and_export(monkeypatch, tmp_path):
    from cybermirror.cli import main as cli
    original = AuditResult(target="localhost", findings=[Finding(module="test", title="Example", description="Description", severity="low", target="localhost")])
    monkeypatch.setattr(cli.session, "get_access_token", lambda: None)
    monkeypatch.setattr(cli, "credentials", lambda: ("user@example.test", "password"))
    monkeypatch.setattr(cli, "get_audit", lambda audit_id, email, password: original if audit_id == 3 else pytest.fail("Unexpected audit ID"))
    output = tmp_path / "download.json"
    result = CliRunner().invoke(app, ["show", "3", "--output", str(output)])
    assert result.exit_code == 0, result.output
    assert "Example" in result.output
    assert AuditResult.model_validate_json(output.read_text()) == original


def test_modules_catalog_cli():
    runner = CliRunner()
    result = runner.invoke(app, ["modules", "list", "--json"])
    assert result.exit_code == 0, result.output
    modules = json.loads(result.output)
    assert {item["name"] for item in modules} == {"web_inspector", "system_inspector"}
    assert all(item["target"] and item["checks"] and item["command"] for item in modules)
    result = runner.invoke(app, ["modules", "info", "web_inspector"])
    assert result.exit_code == 0 and "TLS" in result.output
    result = runner.invoke(app, ["modules", "info", "unknown"])
    assert result.exit_code == 1 and "Unknown module" in result.output


def test_report_reviews_and_filters_local_audit(tmp_path):
    original = AuditResult(target="localhost", findings=[
        Finding(module="system_inspector", title="High result", description="Review", severity="high", target="localhost"),
        Finding(module="system_inspector", title="Low result", description="Review", severity="low", target="localhost"),
    ])
    path = tmp_path / "report.json"
    contents = original.model_dump_json()
    path.write_text(contents, encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(app, ["report", str(path)])
    assert result.exit_code == 0 and "High result" in result.output and "Low result" in result.output
    result = runner.invoke(app, ["report", str(path), "--severity", "high"])
    assert result.exit_code == 0 and "High result" in result.output and "Low result" not in result.output
    assert path.read_text(encoding="utf-8") == contents


@pytest.mark.parametrize("content", ['not json', '{"target":"localhost"}', '{"target":"localhost","findings":[]}'])
def test_report_rejects_incomplete_audit(tmp_path, content):
    path = tmp_path / "invalid.json"
    path.write_text(content, encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(path)])
    assert result.exit_code == 1
    assert "valid CyberMirror JSON report" in result.output


@pytest.mark.parametrize(("threshold", "expected"), [
    ("informational", 2), ("low", 2), ("medium", 2), ("high", 2), ("critical", 0),
])
def test_report_fail_on_thresholds(tmp_path, threshold, expected):
    original = AuditResult(target="localhost", findings=[
        Finding(module="system_inspector", title="High result", description="Review", severity="high", target="localhost"),
        Finding(module="system_inspector", title="Low result", description="Review", severity="low", target="localhost"),
    ])
    path = tmp_path / "audit.json"
    path.write_text(original.model_dump_json(), encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(path), "--fail-on", threshold])
    assert result.exit_code == expected, result.output


def test_report_json_filter_and_error_precedence(tmp_path):
    from cybermirror.core.models import ModuleError
    original = AuditResult(target="localhost", findings=[
        Finding(module="system_inspector", title="High result", description="Review", severity="high", target="localhost"),
        Finding(module="system_inspector", title="Low result", description="Review", severity="low", target="localhost"),
    ])
    path = tmp_path / "audit.json"
    path.write_text(original.model_dump_json(), encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(path), "--format", "json", "--severity", "low", "--fail-on", "medium"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert [item["title"] for item in payload["findings"]] == ["Low result"]
    original.errors.append(ModuleError(module="system_inspector", message="Check failed"))
    path.write_text(original.model_dump_json(), encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(path), "--format", "json", "--fail-on", "low"])
    assert result.exit_code == 1
    assert json.loads(result.output)["errors"][0]["message"] == "Check failed"


def test_scan_threshold_still_writes_report(server, tmp_path):
    path = tmp_path / "audit.json"
    result = CliRunner().invoke(app, ["scan", server, "--output", str(path), "--fail-on", "medium"])
    assert result.exit_code == 2, result.output
    audit = AuditResult.model_validate_json(path.read_text(encoding="utf-8"))
    assert any(f.title == "HTTP response received" for f in audit.findings)


def test_system_threshold(monkeypatch):
    from cybermirror.cli import main as cli
    def scan(self, target):
        return [{"title": "Unsafe permission", "description": "Review", "severity": "high"}]
    monkeypatch.setattr(cli.SystemSecurityInspector, "scan", scan)
    result = CliRunner().invoke(app, ["system", "--fail-on", "high"])
    assert result.exit_code == 2 and "Unsafe permission" in result.output

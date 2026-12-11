"""Tests for the local frontend server; no external Supabase required."""
import threading

import httpx
import pytest
from typer.testing import CliRunner

from cybermirror.cli.main import app
from cybermirror.integrations.supabase import SupabaseError
from cybermirror.web import server


@pytest.fixture
def web_server(monkeypatch):
    monkeypatch.setattr(server, "config", lambda: ("https://test.supabase.co", "sb_publishable_test"))
    instance = server.create_server(0)
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{instance.server_port}"
    instance.shutdown()
    thread.join()
    instance.server_close()


def test_frontend_assets_and_security_headers(web_server):
    with httpx.Client(trust_env=False) as client:
        response = client.get(web_server + "/")
        assert response.status_code == 200
        assert "CyberMirror" in response.text
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-frame-options"] == "DENY"
        assert "https://test.supabase.co" in response.headers["content-security-policy"]
        assert "unsafe-inline" not in response.headers["content-security-policy"]
        assert "form-action 'none'" in response.headers["content-security-policy"]
        assert 'id="login-button" class="button-primary" type="submit" disabled' in response.text
        assert client.get(web_server + "/app.js").headers["content-type"].startswith("text/javascript")
        assert client.get(web_server + "/app.css").status_code == 200
        assert client.get(web_server + "/config.json").json() == {"url": "https://test.supabase.co", "key": "sb_publishable_test"}


def test_frontend_does_not_serve_files_or_accept_other_hosts(web_server):
    with httpx.Client(trust_env=False) as client:
        assert client.get(web_server + "/.env").status_code == 404
        assert client.get(web_server + "/%2e%2e%2f.env").status_code == 404
        assert client.get(web_server + "/config.json", headers={"Host": "attacker.example"}).status_code == 400


def test_frontend_rejects_origin_that_could_inject_csp(monkeypatch):
    monkeypatch.setattr(server, "config", lambda: ("https://test.supabase.co;script-src", "sb_publishable_test"))
    with pytest.raises(SupabaseError, match="HTTPS hostname"):
        server.create_server(0)


def test_web_command_checks_port():
    result = CliRunner().invoke(app, ["web", "--port", "0"])
    assert result.exit_code != 0


def test_vercel_build_emits_only_public_config(tmp_path):
    import json
    import os
    import shutil
    import subprocess
    from pathlib import Path
    if not shutil.which("node"):
        pytest.skip("Node.js is required to verify the Vercel build")
    root = Path(__file__).resolve().parents[1]
    (tmp_path / "scripts").mkdir()
    shutil.copy(root / "scripts/build-frontend.mjs", tmp_path / "scripts/build-frontend.mjs")
    shutil.copytree(root / "cybermirror/web/static", tmp_path / "cybermirror/web/static")
    env = {**os.environ, "SUPABASE_URL": "https://test.supabase.co", "SUPABASE_PUBLISHABLE_KEY": "sb_publishable_test"}
    result = subprocess.run(["node", "scripts/build-frontend.mjs"], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert json.loads((tmp_path / "dist/config.json").read_text()) == {"url": env["SUPABASE_URL"], "key": env["SUPABASE_PUBLISHABLE_KEY"]}
    assert {p.name for p in (tmp_path / "dist").iterdir()} == {"index.html", "app.css", "app.js", "config.json"}
    env["SUPABASE_URL"] = '  "https://test.supabase.co/"  '
    env["SUPABASE_PUBLISHABLE_KEY"] = "  'sb_publishable_test'  "
    cleaned = subprocess.run(["node", "scripts/build-frontend.mjs"], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert cleaned.returncode == 0, cleaned.stderr
    assert json.loads((tmp_path / "dist/config.json").read_text()) == {"url": "https://test.supabase.co", "key": "sb_publishable_test"}
    env["SUPABASE_URL"] = " "
    missing = subprocess.run(["node", "scripts/build-frontend.mjs"], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert missing.returncode != 0
    assert "Missing SUPABASE_URL" in missing.stderr
    env["SUPABASE_URL"] = "https://test.supabase.co"
    env["SUPABASE_PUBLISHABLE_KEY"] = "sb_secret_not_allowed"
    failed = subprocess.run(["node", "scripts/build-frontend.mjs"], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert failed.returncode != 0
    assert "sb_secret_not_allowed" not in failed.stderr


def test_frontend_findings_filter():
    import shutil
    import subprocess
    from pathlib import Path
    if not shutil.which("node"):
        pytest.skip("Node.js is required to verify the frontend filters")
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(["node", "tests/test_frontend_filters.mjs"], cwd=root, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr

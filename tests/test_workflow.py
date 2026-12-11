import json

import httpx
from typer.testing import CliRunner

from cybermirror.cli.main import app


def test_scan_to_diff_without_network(monkeypatch, tmp_path):
    from cybermirror.modules.web_inspector import scanner

    response_headers = {}
    real_client = httpx.Client

    def handler(request):
        return httpx.Response(200, headers=response_headers)

    monkeypatch.setattr(scanner.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    monkeypatch.setattr(scanner.socket, "create_connection", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("network")))
    path = tmp_path / "history.db"
    scope = tmp_path / "scope.txt"
    scope.write_text("lab.example\n")
    runner = CliRunner()
    args = ["scan", "http://lab.example/", "--scope", str(scope), "--db", str(path), "--format", "json"]
    first = runner.invoke(app, args + ["--label", "before"])
    assert first.exit_code == 0, first.output
    assert any(item["check_id"] == "web.content_security_policy_missing" for item in json.loads(first.stdout)["findings"])
    response_headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    second = runner.invoke(app, args + ["--label", "after"])
    assert second.exit_code == 0, second.output
    diff = runner.invoke(app, ["diff", "before", "after", "--db", str(path), "--format", "json"])
    assert diff.exit_code == 0, diff.output
    changes = json.loads(diff.stdout)["changes"]
    assert any(item["status"] == "resolved" and item["before"]["check_id"] == "web.content_security_policy_missing"
               for item in changes)


def test_partial_scan_reports_error_and_does_not_claim_resolution(monkeypatch, tmp_path):
    from cybermirror.modules.web_inspector import scanner

    failing = False
    real_client = httpx.Client

    def handler(request):
        if failing:
            raise httpx.ConnectError("unreachable", request=request)
        return httpx.Response(200)

    monkeypatch.setattr(scanner.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    db = tmp_path / "history.db"
    scope = tmp_path / "scope.txt"
    scope.write_text("lab.example\n")
    runner = CliRunner()
    args = ["scan", "http://lab.example", "--scope", str(scope), "--db", str(db)]
    assert runner.invoke(app, args).exit_code == 0
    failing = True
    partial = runner.invoke(app, args)
    assert partial.exit_code == 3 and "Module web_inspector: error" in partial.stderr
    diff = runner.invoke(app, ["diff", "--db", str(db), "--format", "json"])
    changes = json.loads(diff.stdout)["changes"]
    assert any(row["status"] == "unknown" and row["before"]["check_id"] == "web.content_security_policy_missing"
               for row in changes if row["before"])

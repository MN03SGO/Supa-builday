import pytest
from typer.testing import CliRunner

from cybermirror.cli.main import app
from cybermirror.core.engine import AuditEngine
from cybermirror.core.scope import ScopeError, check_scope


def test_scope_hosts_urls_and_networks(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("# authorized assets\nExample.COM\nhttps://site.test:8443/app/\n192.0.2.0/24 # lab\n")
    for target in ("http://EXAMPLE.com:8080/", "https://site.test:8443/app/child/", "http://192.0.2.10/"):
        check_scope(target, scope)
    for target in ("http://example.com.evil/", "https://site.test/app", "http://site.test:8443/app",
                   "https://site.test:8443/application", "http://192.0.3.1/"):
        with pytest.raises(ScopeError):
            check_scope(target, scope)


@pytest.mark.parametrize("target", ["https://user@site.test/app", "https://site.test:8443/app/../other",
                                   "https://site.test:8443/app/%2e%2e/other", "https://site.test:8443/app%2fother"])
def test_scope_rejects_userinfo_and_path_evasions(target, tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("https://site.test:8443/app\n")
    with pytest.raises(ScopeError):
        check_scope(target, scope)


def test_local_without_scope_and_cidr_only_matches_ip(tmp_path):
    missing = tmp_path / "missing"
    for target in ("localhost", "http://localhost:8888/", "http://127.0.0.2/", "http://[::1]/"):
        check_scope(target, missing)
    scope = tmp_path / "scope"
    scope.write_text("192.0.2.0/24\n")
    with pytest.raises(ScopeError):
        check_scope("http://host.example/", scope)


def test_engine_denies_before_module_execution(tmp_path):
    called = []

    class Module:
        name = "probe"

        def scan(self, target):
            called.append(target)
            return []

    engine = AuditEngine()
    engine.register(Module())
    with pytest.raises(ScopeError):
        engine.run("https://example.test", scope=tmp_path / "missing")
    assert not called
    result = CliRunner().invoke(app, ["scan", "https://example.test", "--scope", str(tmp_path / "missing")])
    assert result.exit_code == 4 and "Scope denied" in result.stderr


def test_scope_default_respects_xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    scope = tmp_path / "cybermirror" / "scope.txt"
    scope.parent.mkdir()
    scope.write_text("example.test\n")
    check_scope("https://example.test/")

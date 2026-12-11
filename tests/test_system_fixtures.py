import json
import subprocess

import pytest
from typer.testing import CliRunner

from cybermirror.cli.main import app
from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector


@pytest.fixture
def fixture_root(tmp_path):
    root = tmp_path / "root"
    etc = root / "etc"
    etc.mkdir(parents=True)
    passwd = etc / "passwd"
    passwd.write_text("fixture\n")
    passwd.chmod(0o666)
    shadow = etc / "shadow"
    shadow.write_text("fixture\n")
    shadow.chmod(0o600)
    return root


class FakeRunner:
    def __init__(self):
        self.calls = []

    def which(self, name):
        return f"/fake/{name}" if name in ("systemctl", "apt") else None

    def run(self, args, *, timeout):
        self.calls.append((list(args), timeout))
        if args[0] == "systemctl":
            return subprocess.CompletedProcess(args, 0, "service-one\nservice-two\n", "")
        return subprocess.CompletedProcess(args, 0, "Listing...\npackage/stable 1.2 amd64 [upgradable]\n", "")


def test_fake_root_and_injected_commands_are_used(fixture_root):
    runner = FakeRunner()
    results = SystemSecurityInspector(timeout=3, root=fixture_root, runner=runner).scan("localhost")
    checks = {(result.check_id, result.subject): result for result in results}
    passwd = checks[("sys.unsafe_permissions", "/etc/passwd")]
    shadow = checks[("sys.unsafe_permissions", "/etc/shadow")]
    assert passwd.status == "fail" and passwd.finding.evidence == "Mode: 0666"
    assert shadow.status == "pass" and shadow.detail == "Mode: 0600"
    assert checks[("sys.services_inventoried", "systemd")].detail.startswith("Running services: 2")
    assert checks[("sys.package_updates", "apt")].status == "fail"
    assert [args[0][0] for args in runner.calls] == ["systemctl", "apt"]
    assert all(timeout == 3 for _, timeout in runner.calls)


def test_missing_fixture_file_and_disabled_commands_are_unknown(monkeypatch, fixture_root):
    (fixture_root / "etc" / "shadow").unlink()
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: pytest.fail("Host command must not execute"))
    monkeypatch.setattr("cybermirror.modules.system_inspector.scanner.shutil.which",
                        lambda *args: pytest.fail("Host PATH must not be inspected"))
    results = SystemSecurityInspector(root=fixture_root).scan("localhost")
    checks = {item.subject: item for item in results}
    assert checks["/etc/passwd"].status == "fail"
    assert checks["/etc/shadow"].status == "unknown"
    assert checks["systemd"].status == checks["apt"].status == "unknown"
    assert "disabled" in checks["apt"].detail.lower()


def test_fixture_refuses_symlink_to_host_path(tmp_path, fixture_root):
    outside = tmp_path / "outside"
    outside.write_text("outside\n")
    path = fixture_root / "etc" / "passwd"
    path.unlink()
    path.symlink_to(outside)
    result = next(item for item in SystemSecurityInspector(root=fixture_root).scan("localhost")
                  if item.subject == "/etc/passwd")
    assert result.status == "unknown" and "PermissionError" in result.detail


def test_injected_timeout_and_missing_command_are_unknown(fixture_root):
    class Runner(FakeRunner):
        def which(self, name):
            return "systemctl" if name == "systemctl" else None

        def run(self, args, *, timeout):
            raise subprocess.TimeoutExpired(args, timeout)

    checks = {item.subject: item for item in SystemSecurityInspector(root=fixture_root, runner=Runner()).scan("localhost")}
    assert checks["systemd"].status == "unknown" and "TimeoutExpired" in checks["systemd"].detail
    assert checks["apt"].status == "unknown" and "not found" in checks["apt"].detail


def test_cli_root_uses_fixture_and_never_saves_host_history(monkeypatch, tmp_path, fixture_root):
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: pytest.fail("Host command must not execute"))
    db = tmp_path / "history.db"
    result = CliRunner().invoke(app, ["system", "--root", str(fixture_root), "--db", str(db), "--format", "json"])
    assert result.exit_code == 3, result.output  # External-command checks are unknown.
    audit = json.loads(result.stdout)
    assert any(item["subject"] == "/etc/passwd" and item["status"] == "fail" for item in audit["check_results"])
    assert not db.exists() and "history saving are disabled" in result.stderr
    assert CliRunner().invoke(app, ["system", "--root", str(fixture_root), "--label", "test"]).exit_code == 2


@pytest.mark.parametrize("root", ["/", "/nonexistent-cybermirror-fixture"])
def test_cli_rejects_invalid_test_roots(root):
    result = CliRunner().invoke(app, ["system", "--root", root])
    assert result.exit_code == 2 and "root" in result.stderr

import os
import sqlite3
import stat

import pytest
from typer.testing import CliRunner

from cybermirror.cli.main import app
from cybermirror.core.models import AuditResult, Finding, ModuleRun
from cybermirror.core.storage import DuplicateLabelError, connect, database_path, save_run


def sample():
    return AuditResult(target="https://EXAMPLE.test/", module_runs=[ModuleRun(module="web", status="ok")],
                       findings=[Finding(module="web", check_id="web.header", subject="csp",
                                         target="https://EXAMPLE.test/", title="Missing CSP",
                                         description="Review policy", severity="medium")])


def test_storage_saves_private_versioned_transaction(tmp_path):
    path = tmp_path / "private" / "history.db"
    run_id = save_run(sample(), path, "baseline")
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    db = connect(path)
    try:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 4
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert tuple(db.execute("SELECT target, label FROM runs WHERE id = ?", (run_id,)).fetchone()) == ("https://example.test", "baseline")
        assert db.execute("SELECT count(*) FROM findings").fetchone()[0] == 1
        assert db.execute("SELECT status FROM module_runs").fetchone()[0] == "ok"
        with db:
            db.execute("DELETE FROM runs WHERE id = ?", (run_id,))
        assert db.execute("SELECT count(*) FROM findings").fetchone()[0] == 0
    finally:
        db.close()


def test_duplicate_finding_rolls_back_run(tmp_path):
    path = tmp_path / "history.db"
    audit = sample()
    audit.findings.append(audit.findings[0])
    with pytest.raises(sqlite3.IntegrityError):
        save_run(audit, path)
    db = connect(path)
    try:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 0
    finally:
        db.close()


def test_database_precedence_and_no_save(monkeypatch, tmp_path):
    from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector

    monkeypatch.setattr(SystemSecurityInspector, "scan", lambda self, target: [])
    monkeypatch.delenv("CYBERMIRROR_DB")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert database_path() == tmp_path / "xdg/cybermirror/cybermirror.db"
    monkeypatch.setenv("CYBERMIRROR_DB", str(tmp_path / "env.db"))
    assert database_path() == tmp_path / "env.db"
    assert database_path(tmp_path / "explicit.db") == tmp_path / "explicit.db"
    result = CliRunner().invoke(app, ["system", "--no-save"])
    assert result.exit_code in (0, 3), result.output
    assert not os.path.exists(tmp_path / "env.db")


def test_labels_unique_per_normalized_target(tmp_path):
    path = tmp_path / "history.db"
    save_run(sample(), path, "baseline")
    duplicate = sample().model_copy(update={"target": "https://example.test:443"})
    with pytest.raises(DuplicateLabelError):
        save_run(duplicate, path, "baseline")
    save_run(AuditResult(target="http://other.test"), path, "baseline")
    db = connect(path)
    try:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 2
    finally:
        db.close()


def test_scan_and_system_duplicate_labels_are_usage_errors(monkeypatch, tmp_path):
    from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector
    from cybermirror.modules.web_inspector.scanner import WebSecurityInspector

    monkeypatch.setattr(SystemSecurityInspector, "scan", lambda self, target: [])
    monkeypatch.setattr(WebSecurityInspector, "scan", lambda self, target: [])
    runner = CliRunner()
    db = str(tmp_path / "history.db")
    for command in (["system"], ["scan", "http://localhost"]):
        args = command + ["--db", db, "--label", "initial"]
        assert runner.invoke(app, args).exit_code == 0
        result = runner.invoke(app, args)
        assert result.exit_code == 2 and "Label already used" in result.stderr
        unsaved = runner.invoke(app, args + ["--no-save"])
        assert unsaved.exit_code == 2 and "Label already used" in unsaved.stderr


def test_duplicate_label_is_rejected_before_scan(monkeypatch, tmp_path):
    from cybermirror.modules.web_inspector.scanner import WebSecurityInspector

    runner = CliRunner()
    db = str(tmp_path / "history.db")
    monkeypatch.setattr(WebSecurityInspector, "scan", lambda self, target: [])
    args = ["scan", "http://localhost", "--db", db, "--label", "initial"]
    assert runner.invoke(app, args).exit_code == 0
    monkeypatch.setattr(WebSecurityInspector, "scan", lambda *args: pytest.fail("A duplicate label must not run a scan"))
    assert runner.invoke(app, args).exit_code == 2


def test_system_history_uses_local_hostname(monkeypatch, tmp_path):
    from cybermirror.core import models
    from cybermirror.core.checks import check
    from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector

    monkeypatch.setattr(models.socket, "gethostname", lambda: "LINUX-UNO")
    monkeypatch.setattr(SystemSecurityInspector, "scan", lambda self, target: [
        check("system_inspector", target, "sys.test", "test", "pass")])
    db = str(tmp_path / "history.db")
    runner = CliRunner()
    result = runner.invoke(app, ["system", "--db", db, "--label", "initial", "--format", "json"])
    assert result.exit_code == 0, result.output
    assert '"target": "host:linux-uno"' in result.stdout
    monkeypatch.setattr(models.socket, "gethostname", lambda: "LINUX-DOS")
    assert runner.invoke(app, ["system", "--db", db, "--label", "initial"]).exit_code == 0
    conn = connect(tmp_path / "history.db")
    try:
        assert [row[0] for row in conn.execute("SELECT target FROM runs ORDER BY id")] == ["host:linux-uno", "host:linux-dos"]
    finally:
        conn.close()


def test_migration_from_v3_keeps_check_results(tmp_path):
    from cybermirror.core.storage import CHECK_SCHEMA, SCHEMA

    path = tmp_path / "v3.db"
    db = sqlite3.connect(path)
    db.executescript(SCHEMA + CHECK_SCHEMA + "ALTER TABLE runs ADD COLUMN test_root TEXT; PRAGMA user_version = 3;")
    db.execute("INSERT INTO runs(id, started_at, target, tool_ver, test_root) VALUES (1, '2026-01-01', 'test-root:/fixture', '0.1', '/fixture')")
    db.execute("INSERT INTO check_results(run_id, fingerprint, module, check_id, subject, status, detail) VALUES (1, 'fp', 'system', 'c', 's', 'pass', 'ok')")
    db.commit()
    db.close()
    migrated = connect(path)
    try:
        assert migrated.execute("PRAGMA user_version").fetchone()[0] == 4
        assert migrated.execute("SELECT test_root FROM runs").fetchone()[0] == "/fixture"
        assert migrated.execute("SELECT status, metadata FROM check_results").fetchone()[:] == ("pass", "{}")
    finally:
        migrated.close()

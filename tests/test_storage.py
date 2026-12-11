import os
import sqlite3
import stat

import pytest
from typer.testing import CliRunner

from cybermirror.cli.main import app
from cybermirror.core.models import AuditResult, Finding, ModuleRun
from cybermirror.core.storage import connect, database_path, save_run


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
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1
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
    monkeypatch.delenv("CYBERMIRROR_DB")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert database_path() == tmp_path / "xdg/cybermirror/cybermirror.db"
    monkeypatch.setenv("CYBERMIRROR_DB", str(tmp_path / "env.db"))
    assert database_path() == tmp_path / "env.db"
    assert database_path(tmp_path / "explicit.db") == tmp_path / "explicit.db"
    result = CliRunner().invoke(app, ["system", "--no-save"])
    assert result.exit_code in (0, 3), result.output
    assert not os.path.exists(tmp_path / "env.db")

import json

import pytest
from typer.testing import CliRunner

from cybermirror.cli.main import app
from cybermirror.core.comparison import compare
from cybermirror.core.models import AuditResult, CheckResult, Finding, ModuleRun
from cybermirror.core.storage import save_run


def finding(check_id, module="ok", severity="low"):
    return Finding(module=module, check_id=check_id, subject="subject", target="http://example.test/",
                   title=check_id, description="test", severity=severity)


def test_diff_classifies_changes_and_unverified_modules(tmp_path):
    db = tmp_path / "history.db"
    a = AuditResult(target="http://EXAMPLE.test/", findings=[
        finding("persistent"), finding("resolved"), finding("unknown_failed", "failed"),
        finding("unknown_skipped", "skipped")])
    b = AuditResult(target="http://example.test", findings=[finding("persistent", severity="high"), finding("new")],
                    check_results=[CheckResult(module="ok", check_id="resolved", subject="subject", status="pass")],
                    module_runs=[ModuleRun(module="ok", status="ok"), ModuleRun(module="failed", status="error"),
                                 ModuleRun(module="skipped", status="skipped")])
    save_run(a, db, "before")
    save_run(b, db, "after")
    comparison = compare(db, "before", "after")
    rows = {(row["after"] or row["before"])["check_id"]: row for row in comparison["changes"]}
    assert rows["persistent"]["status"] == "persistent" and rows["persistent"]["severity_changed"]
    assert rows["new"]["status"] == "new"
    assert rows["resolved"]["status"] == "resolved"
    assert rows["unknown_failed"]["status"] == rows["unknown_skipped"]["status"] == "unknown"
    result = CliRunner().invoke(app, ["diff", "--db", str(db), "--format", "json"])
    assert result.exit_code == 1
    assert len(json.loads(result.stdout)["changes"]) == 5
    result = CliRunner().invoke(app, ["history", "--db", str(db), "--target", "http://EXAMPLE.test/", "--limit", "1"])
    assert result.exit_code == 0 and "after" in result.stdout and "before" not in result.stdout


def test_diff_rejects_different_targets_and_ambiguous_labels(tmp_path):
    db = tmp_path / "history.db"
    save_run(AuditResult(target="localhost"), db, "duplicate")
    save_run(AuditResult(target="http://example.test"), db, "duplicate")
    with pytest.raises(ValueError, match="ambiguous"):
        compare(db, "duplicate", "2")
    with pytest.raises(ValueError, match="same"):
        compare(db, "1", "2")


def test_diff_distinguishes_missing_and_ambiguous_labels(tmp_path):
    db = tmp_path / "history.db"
    save_run(AuditResult(target="localhost"), db, "shared")
    save_run(AuditResult(target="http://example.test"), db, "shared")
    with pytest.raises(ValueError, match="No run exists with label: missing"):
        compare(db, "missing", "2")
    with pytest.raises(ValueError, match="Label is ambiguous: shared"):
        compare(db, "shared", "2")
    result = CliRunner().invoke(app, ["diff", "missing", "2", "--db", str(db)])
    assert result.exit_code == 2 and "No run exists with label: missing" in result.stderr

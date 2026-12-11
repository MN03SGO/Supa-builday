"""Private local SQLite audit history."""
import json
import os
from pathlib import Path
import sqlite3

from cybermirror import __version__
from cybermirror.core.models import AuditResult, fingerprint, normalize_target


class DuplicateLabelError(ValueError):
    """A label is already assigned to this target."""


def database_path(path: Path | None = None) -> Path:
    if path is not None:
        return path.expanduser()
    if os.environ.get("CYBERMIRROR_DB"):
        return Path(os.environ["CYBERMIRROR_DB"]).expanduser()
    data = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share").expanduser()
    return data / "cybermirror" / "cybermirror.db"


SCHEMA = """
CREATE TABLE runs (
 id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT,
 target TEXT NOT NULL, tool_ver TEXT NOT NULL, label TEXT
);
CREATE TABLE module_runs (
 run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
 module TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('ok','error','skipped')),
 error TEXT, PRIMARY KEY (run_id, module)
);
CREATE TABLE findings (
 id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
 fingerprint TEXT NOT NULL, module TEXT NOT NULL, check_id TEXT NOT NULL,
 subject TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, data TEXT NOT NULL,
 schema_ver INTEGER NOT NULL DEFAULT 1, UNIQUE (run_id, fingerprint)
);
CREATE INDEX idx_findings_fp ON findings(fingerprint);
"""


def connect(path: Path | None = None) -> sqlite3.Connection:
    path = database_path(path)
    if not path.parent.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError("Database path must not be a symlink")
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
    os.chmod(path, 0o600)
    db = sqlite3.connect(path)
    try:
        db.execute("PRAGMA foreign_keys = ON")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            db.executescript("BEGIN;\n" + SCHEMA + "\nPRAGMA user_version = 1;\nCOMMIT;")
        elif version != 1:
            raise ValueError(f"Unsupported database version: {version}")
        db.row_factory = sqlite3.Row
        return db
    except Exception:
        db.close()
        raise


def save_run(result: AuditResult, path: Path | None = None, label: str | None = None) -> int:
    db = connect(path)
    try:
        with db:
            # Serialize the check and insert so concurrent scans cannot reuse a label.
            db.execute("BEGIN IMMEDIATE")
            target = normalize_target(result.target)
            if label is not None and db.execute(
                "SELECT 1 FROM runs WHERE target = ? AND label = ? LIMIT 1", (target, label)
            ).fetchone():
                raise DuplicateLabelError(f"Label already used for this target: {label}")
            cursor = db.execute(
                "INSERT INTO runs(started_at, finished_at, target, tool_ver, label) VALUES (?, ?, ?, ?, ?)",
                (result.started_at.isoformat(), result.completed_at.isoformat(), target, __version__, label),
            )
            run_id = cursor.lastrowid
            for module in result.module_runs:
                db.execute("INSERT INTO module_runs VALUES (?, ?, ?, ?)",
                           (run_id, module.module, module.status, module.error))
            for item in result.findings:
                data = json.dumps({"description": item.description, "evidence": item.evidence,
                                   "remediation": item.remediation}, ensure_ascii=False)
                db.execute("""INSERT INTO findings(run_id, fingerprint, module, check_id, subject, severity,
                               title, data, schema_ver) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                           (run_id, fingerprint(item), item.module, item.check_id, item.subject,
                            item.severity.value, item.title, data, item.schema_version))
        return run_id
    finally:
        db.close()

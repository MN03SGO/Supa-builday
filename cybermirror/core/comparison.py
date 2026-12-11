"""Compare stored runs without assuming failed checks were resolved."""
import json
from pathlib import Path

from cybermirror.core.models import normalize_target
from cybermirror.core.storage import connect


def history(path: Path | None = None, target: str | None = None, limit: int = 20) -> list[dict]:
    db = connect(path)
    try:
        if target:
            rows = db.execute("SELECT * FROM runs WHERE target = ? ORDER BY id DESC LIMIT ?",
                              (normalize_target(target), limit)).fetchall()
        else:
            rows = db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]
    finally:
        db.close()


def compare(path: Path | None = None, older: str | None = None, newer: str | None = None,
            target: str | None = None) -> dict:
    db = connect(path)
    try:
        if bool(older) != bool(newer):
            raise ValueError("Provide both run IDs or labels, or neither")

        normalized = normalize_target(target) if target else None

        def get_run(identifier):
            if identifier.isdecimal():
                rows = db.execute("SELECT * FROM runs WHERE id = ?", (int(identifier),)).fetchall()
                if not rows:
                    raise ValueError(f"Run ID does not exist: {identifier}")
            else:
                if normalized:
                    rows = db.execute("SELECT * FROM runs WHERE label = ? AND target = ? ORDER BY id DESC",
                                      (identifier, normalized)).fetchall()
                else:
                    rows = db.execute("SELECT * FROM runs WHERE label = ? ORDER BY id DESC", (identifier,)).fetchall()
                if not rows:
                    raise ValueError(f"No run exists with label: {identifier}")
                if len(rows) > 1:
                    raise ValueError(f"Label is ambiguous: {identifier}")
            return rows[0]

        if older and newer:
            a, b = get_run(older), get_run(newer)
        else:
            if normalized is None:
                last = db.execute("SELECT target FROM runs ORDER BY id DESC LIMIT 1").fetchone()
                if last is None:
                    raise ValueError("No runs found")
                normalized = last[0]
            rows = db.execute("SELECT * FROM runs WHERE target = ? ORDER BY id DESC LIMIT 2", (normalized,)).fetchall()
            if len(rows) != 2:
                raise ValueError("Two runs for the same target are required")
            b, a = rows
        if a["target"] != b["target"] or (normalized and a["target"] != normalized):
            raise ValueError("Runs must have the same requested target")
        if a["id"] >= b["id"]:
            raise ValueError("The first run must precede the second")

        def findings(run_id):
            rows = db.execute("SELECT * FROM findings WHERE run_id = ? ORDER BY id", (run_id,)).fetchall()
            return {row["fingerprint"]: dict(row) for row in rows}

        first, second = findings(a["id"]), findings(b["id"])
        module_rows = db.execute("SELECT module, status, error FROM module_runs WHERE run_id = ?", (b["id"],)).fetchall()
        statuses = {row["module"]: row["status"] for row in module_rows}
        module_errors = [dict(row) for row in module_rows if row["status"] == "error"]
        changes = []
        for fp in sorted(first.keys() | second.keys()):
            before, after = first.get(fp), second.get(fp)
            if before is None:
                status = "new"
            elif after is not None:
                status = "persistent"
            else:
                status = "resolved" if statuses.get(before["module"]) == "ok" else "unknown"
            for row in (before, after):
                if row is not None:
                    row["data"] = json.loads(row["data"])
            changes.append({"status": status, "fingerprint": fp, "before": before, "after": after,
                            "severity_changed": bool(before and after and before["severity"] != after["severity"])})
        return {"target": a["target"], "older": dict(a), "newer": dict(b), "changes": changes,
                "module_errors": module_errors}
    finally:
        db.close()

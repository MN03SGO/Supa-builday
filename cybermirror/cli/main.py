"""CyberMirror command line."""
from dataclasses import asdict
from enum import Enum
import json
from pathlib import Path
import sqlite3
from typing import Optional

import typer
from pydantic import ValidationError

from cybermirror import __version__
from cybermirror.core.comparison import compare, history as read_history
from cybermirror.core.engine import AuditEngine
from cybermirror.core.models import AuditResult, Severity
from cybermirror.core.storage import save_run
from cybermirror.modules.catalog import BUILTIN_MODULES
from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector
from cybermirror.modules.web_inspector.scanner import WebSecurityInspector, validate_url

app = typer.Typer(no_args_is_help=True, help="CyberMirror — Open Source Security Toolkit. Scan only authorized targets.")
class ReportFormat(str, Enum):
    TEXT = "text"
    JSON = "json"


class DiffFailOn(str, Enum):
    NEW = "new"
    ANY = "any"


modules_app = typer.Typer(no_args_is_help=True, help="Inspect available built-in modules.")
app.add_typer(modules_app, name="modules")


@app.command()
def version() -> None:
    """Show the installed version."""
    typer.echo(f"CyberMirror {__version__}")


@app.command()
def info() -> None:
    """Show the toolkit's purpose and included modules."""
    typer.echo("CyberMirror — Open Source Security Toolkit\nThink like an attacker. Defend like a professional.\nModules: web_inspector, system_inspector\nScan only systems you own or are authorized to test.")


@modules_app.command("list")
def list_modules(as_json: bool = typer.Option(False, "--json", help="Output module metadata as JSON.")) -> None:
    """List the built-in modules and their scope."""
    if as_json:
        typer.echo(json.dumps([asdict(module) for module in BUILTIN_MODULES], indent=2))
        return
    for module in BUILTIN_MODULES:
        typer.echo(f"{module.name} — {module.description}\n  Target: {module.target}\n  Run: {module.command}")


@modules_app.command("info")
def module_info(name: str = typer.Argument(..., help="Module name from modules list.")) -> None:
    """Show the checks and supported target of a module."""
    module = next((item for item in BUILTIN_MODULES if item.name == name), None)
    if module is None:
        typer.echo(f"Unknown module: {name}. Run 'cybermirror modules list'.", err=True)
        raise typer.Exit(1)
    typer.echo(f"{module.name}\n{module.description}\nTarget: {module.target}\nRun: {module.command}\nChecks:")
    for check in module.checks:
        typer.echo(f"  - {check}")










def check_exit_status(result: AuditResult, fail_on: Optional[Severity]) -> None:
    """Prioritize execution errors over a configured severity threshold."""
    if result.errors:
        raise typer.Exit(1)
    if fail_on is not None:
        levels = list(Severity)
        threshold = levels.index(fail_on)
        if any(levels.index(item.severity) >= threshold for item in result.findings):
            raise typer.Exit(2)


def display_and_export(result: AuditResult, output: Optional[Path],
                       fail_on: Optional[Severity] = None) -> None:
    typer.echo(f"Target: {result.target}\nFindings: {len(result.findings)} | Module errors: {len(result.errors)}")
    for severity in reversed(list(Severity)):
        group = [item for item in result.findings if item.severity == severity]
        if group:
            typer.echo(f"\n{severity.value.upper()} ({len(group)})")
            for item in group:
                typer.echo(f"  - {item.title}: {item.description}")
                if item.evidence:
                    typer.echo(f"    Evidence: {item.evidence}")
                if item.remediation:
                    typer.echo(f"    Remediation: {item.remediation}")
    for error in result.errors:
        typer.echo(f"Error [{error.module}]: {error.message}", err=True)
    if output is not None:
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            typer.echo(f"Could not write report: {exc}", err=True)
            raise typer.Exit(1) from exc
        typer.echo(f"\nReport: {output}")
    check_exit_status(result, fail_on)


def save_if_requested(result: AuditResult, db: Optional[Path], no_save: bool, label: Optional[str]) -> None:
    if not no_save:
        try:
            if label is not None and (not label.strip() or label.isdecimal()):
                raise ValueError("Labels must be nonempty and cannot be numeric")
            run_id = save_run(result, db, label)
        except (OSError, sqlite3.Error, ValueError) as exc:
            typer.echo(f"Could not save audit: {exc}", err=True)
            raise typer.Exit(1) from exc
        typer.echo(f"Saved run: {run_id}", err=True)


@app.command()
def scan(url: str = typer.Argument(..., help="Authorized HTTP(S) URL."),
         output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the audit as JSON."),
         db: Optional[Path] = typer.Option(None, "--db", help="SQLite history path."),
         no_save: bool = typer.Option(False, "--no-save", help="Do not save this run."),
         label: Optional[str] = typer.Option(None, "--label", help="Label this run."),
         fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 2 at or above this severity.")) -> None:
    """Inspect a single authorized web URL."""
    try:
        target = validate_url(url)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="URL") from exc
    engine = AuditEngine()
    engine.register(WebSecurityInspector())
    result = engine.run(target)
    save_if_requested(result, db, no_save, label)
    display_and_export(result, output, fail_on)


@app.command()
def system(output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the audit as JSON."),
           db: Optional[Path] = typer.Option(None, "--db", help="SQLite history path."),
           no_save: bool = typer.Option(False, "--no-save", help="Do not save this run."),
           label: Optional[str] = typer.Option(None, "--label", help="Label this run."),
           fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 2 at or above this severity.")) -> None:
    """Inspect security settings on this Linux machine."""
    engine = AuditEngine()
    engine.register(SystemSecurityInspector())
    result = engine.run("localhost")
    save_if_requested(result, db, no_save, label)
    display_and_export(result, output, fail_on)


def load_report(path: Path) -> AuditResult:
    """Read a complete audit without inventing missing report fields."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        required = {"target", "started_at", "completed_at", "findings", "errors"}
        if not isinstance(data, dict) or not required.issubset(data):
            raise ValueError("Missing audit fields")
        return AuditResult.model_validate(data)
    except (OSError, ValueError, ValidationError) as exc:
        typer.echo("Could not read a valid CyberMirror JSON report.", err=True)
        raise typer.Exit(1) from exc


@app.command()
def report(path: Path = typer.Argument(..., help="Existing CyberMirror JSON report."),
           severity: Optional[Severity] = typer.Option(None, "--severity", help="Show only findings of this severity."),
           output_format: ReportFormat = typer.Option(ReportFormat.TEXT, "--format", help="Output as text or JSON."),
           fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 2 at or above this severity.")) -> None:
    """Review a local JSON report without a new scan."""
    result = load_report(path)
    if severity is not None:
        if output_format == ReportFormat.TEXT:
            typer.echo(f"Severity filter: {severity.value}")
        result = result.model_copy(update={"findings": [item for item in result.findings if item.severity == severity]})
    if output_format == ReportFormat.JSON:
        typer.echo(result.model_dump_json(indent=2))
        check_exit_status(result, fail_on)
    else:
        display_and_export(result, None, fail_on)


@app.command()
def history(target: Optional[str] = typer.Option(None, "--target"),
            limit: int = typer.Option(20, "--limit", min=1, max=1000),
            db: Optional[Path] = typer.Option(None, "--db")) -> None:
    """List saved local runs, most recent first."""
    try:
        rows = read_history(db, target, limit)
    except (OSError, sqlite3.Error, ValueError) as exc:
        typer.echo(f"Could not read history: {exc}", err=True)
        raise typer.Exit(1) from exc
    for row in rows:
        typer.echo(f"{row['id']} | {row['started_at']} | {row['target']} | {row['label'] or ''}")


@app.command()
def diff(a: Optional[str] = typer.Argument(None), b: Optional[str] = typer.Argument(None),
         target: Optional[str] = typer.Option(None, "--target"),
         output_format: ReportFormat = typer.Option(ReportFormat.TEXT, "--format"),
         fail_on: DiffFailOn = typer.Option(DiffFailOn.NEW, "--fail-on"),
         db: Optional[Path] = typer.Option(None, "--db")) -> None:
    """Compare two runs of the same target by stable identity."""
    try:
        result = compare(db, a, b, target)
    except (OSError, sqlite3.Error, ValueError) as exc:
        typer.echo(f"Could not compare runs: {exc}", err=True)
        raise typer.Exit(1) from exc
    if output_format == ReportFormat.JSON:
        typer.echo(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        typer.echo(f"Target: {result['target']} | Runs: {result['older']['id']} -> {result['newer']['id']}")
        for change in result["changes"]:
            item = change["after"] or change["before"]
            suffix = " (severity changed)" if change["severity_changed"] else ""
            typer.echo(f"{change['status'].upper()}: {item['title']}{suffix}")
    statuses = {change["status"] for change in result["changes"]}
    if "new" in statuses or (fail_on == DiffFailOn.ANY and "persistent" in statuses):
        raise typer.Exit(1)










if __name__ == "__main__":
    app()

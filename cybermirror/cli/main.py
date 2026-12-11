"""CyberMirror command line."""
from dataclasses import asdict
from enum import Enum
import json
import os
import sys
from pathlib import Path
import sqlite3
from typing import Optional

import typer
from pydantic import ValidationError

from cybermirror import __version__
from cybermirror.core.comparison import compare, history as read_history
from cybermirror.core.engine import AuditEngine
from cybermirror.core.models import AuditResult, Severity, local_host_target, normalize_target
from cybermirror.core.output import render
from cybermirror.core.scope import ScopeError
from cybermirror.core.storage import DuplicateLabelError, database_path, save_run
from cybermirror.modules.catalog import BUILTIN_MODULES
from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector
from cybermirror.modules.web_inspector.scanner import WebSecurityInspector, validate_url

app = typer.Typer(no_args_is_help=True, help="CyberMirror — Open Source Security Toolkit. Scan only authorized targets.")
class ReportFormat(str, Enum):
    TEXT = "text"
    JSON = "json"
    JSONL = "jsonl"
    MD = "md"
    SARIF = "sarif"


class DiffFormat(str, Enum):
    TEXT = "text"
    JSON = "json"


class SystemProfile(str, Enum):
    BASIC = "basic"
    STANDARD = "standard"
    DEEP = "deep"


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
        raise typer.Exit(2)
    typer.echo(f"{module.name}\n{module.description}\nTarget: {module.target}\nRun: {module.command}\nChecks:")
    for check in module.checks:
        typer.echo(f"  - {check}")


def check_exit_status(result: AuditResult, fail_on: Optional[Severity]) -> None:
    """Prioritize execution errors over a configured severity threshold."""
    if result.errors or any(module.status == "error" for module in result.module_runs):
        raise typer.Exit(3)
    if fail_on is not None:
        levels = list(Severity)
        threshold = levels.index(fail_on)
        if any(levels.index(item.severity) >= threshold for item in result.findings):
            raise typer.Exit(1)


def display_and_export(result: AuditResult, output: Optional[Path], fail_on: Optional[Severity] = None,
                       output_format: ReportFormat = ReportFormat.TEXT, verbose: bool = False) -> None:
    text = render(result, output_format.value)
    if text:
        if output_format == ReportFormat.TEXT and sys.stdout.isatty() and "NO_COLOR" not in os.environ:
            text = typer.style(text, fg=typer.colors.GREEN)
        typer.echo(text)
    for error in result.errors:
        typer.echo(f"Error [{error.module}]: {error.message}", err=True)
    for module in result.module_runs:
        if module.status == "error" or verbose:
            typer.echo(f"Module {module.module}: {module.status}" + (f" ({module.error})" if module.error else ""), err=True)
    if output is not None:
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            typer.echo(f"Could not write report: {exc}", err=True)
            raise typer.Exit(3) from exc
    check_exit_status(result, fail_on)


def save_if_requested(result: AuditResult, db: Optional[Path], no_save: bool, label: Optional[str], quiet: bool) -> None:
    if not no_save:
        if label is not None and (not label.strip() or label.isdecimal()):
            raise typer.BadParameter("Labels must be nonempty and cannot be numeric", param_hint="--label")
        try:
            run_id = save_run(result, db, label)
        except DuplicateLabelError as exc:
            raise typer.BadParameter(str(exc), param_hint="--label") from exc
        except (OSError, sqlite3.Error, ValueError) as exc:
            typer.echo(f"Could not save audit: {exc}", err=True)
            raise typer.Exit(3) from exc
        if not quiet:
            typer.echo(f"Saved run: {run_id}", err=True)


def validate_label(target: str, db: Optional[Path], label: Optional[str]) -> None:
    """Reject duplicate labels before running checks without creating a history file."""
    if label is None:
        return
    if not label.strip() or label.isdecimal():
        raise typer.BadParameter("Labels must be nonempty and cannot be numeric", param_hint="--label")
    path = database_path(db)
    if not path.exists():
        return
    try:
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            duplicate = connection.execute("SELECT 1 FROM runs WHERE target = ? AND label = ? LIMIT 1",
                                           (normalize_target(target), label)).fetchone()
        finally:
            connection.close()
    except (OSError, sqlite3.Error, ValueError) as exc:
        typer.echo(f"Could not read history: {exc}", err=True)
        raise typer.Exit(3) from exc
    if duplicate:
        raise typer.BadParameter(f"Label already used for this target: {label}", param_hint="--label")


@app.command()
def scan(url: str = typer.Argument(..., help="Authorized HTTP(S) URL."),
         output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the audit as JSON."),
         scope: Optional[Path] = typer.Option(None, "--scope", help="Authorized scope file; loopback targets are exempt."),
         db: Optional[Path] = typer.Option(None, "--db", help="SQLite history path."),
         no_save: bool = typer.Option(False, "--no-save", help="Do not save this run."),
         label: Optional[str] = typer.Option(None, "--label", help="Label this run."),
         output_format: ReportFormat = typer.Option(ReportFormat.TEXT, "--format"),
         quiet: bool = typer.Option(False, "--quiet"),
         verbose: bool = typer.Option(False, "--verbose"),
         fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 1 at or above this severity.")) -> None:
    """Inspect a single authorized web URL."""
    if quiet and verbose:
        raise typer.BadParameter("--quiet and --verbose cannot be combined")
    try:
        target = validate_url(url)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="URL") from exc
    validate_label(target, db, label)
    engine = AuditEngine()
    engine.register(WebSecurityInspector())
    try:
        result = engine.run(target, scope=scope)
    except ScopeError as exc:
        typer.echo(f"Scope denied: {exc}", err=True)
        raise typer.Exit(4) from exc
    save_if_requested(result, db, no_save, label, quiet)
    display_and_export(result, output, fail_on, output_format, verbose)


@app.command()
def system(output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the audit as JSON."),
           scope: Optional[Path] = typer.Option(None, "--scope", help="Authorized scope file; local host and loopback targets are exempt."),
           root: Optional[Path] = typer.Option(None, "--root", help="Test fixture root; host commands and history saving are disabled."),
           profile: SystemProfile = typer.Option(SystemProfile.STANDARD, "--profile", help="Linux check profile."),
           suid_allowlist: Optional[Path] = typer.Option(None, "--suid-allowlist", help="File of allowed SUID/SGID paths for standard/deep scans."),
           service_allowlist: Optional[Path] = typer.Option(None, "--service-account-allowlist", help="File of exempt service accounts."),
           listener_allowlist: Optional[Path] = typer.Option(None, "--listener-allowlist", help="File of allowed listener ports or processes."),
           walk_max_entries: int = typer.Option(2000000, "--walk-max-entries", min=1, help="Maximum filesystem entries."),
           walk_timeout: float = typer.Option(120.0, "--walk-timeout", min=0.01, help="Maximum traversal time in seconds."),
           exclude_path: Optional[list[Path]] = typer.Option(None, "--exclude-path", help="Absolute path to exclude; repeatable."),
           db: Optional[Path] = typer.Option(None, "--db", help="SQLite history path."),
           no_save: bool = typer.Option(False, "--no-save", help="Do not save this run."),
           label: Optional[str] = typer.Option(None, "--label", help="Label this run."),
           output_format: ReportFormat = typer.Option(ReportFormat.TEXT, "--format"),
           quiet: bool = typer.Option(False, "--quiet"),
           verbose: bool = typer.Option(False, "--verbose"),
           fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 1 at or above this severity.")) -> None:
    """Inspect security settings on this Linux machine."""
    if quiet and verbose:
        raise typer.BadParameter("--quiet and --verbose cannot be combined")
    if root is not None:
        if label is not None:
            raise typer.BadParameter("--label cannot be used with a test root", param_hint="--label")
        no_save = True
        if not quiet:
            typer.echo("Test root: host commands and history saving are disabled.", err=True)
    try:
        inspector = SystemSecurityInspector(root=root, profile=profile.value, suid_allowlist=suid_allowlist,
                                            service_allowlist=service_allowlist, max_entries=walk_max_entries,
                                            max_seconds=walk_timeout, exclude_paths=tuple(exclude_path or ()),
                                            listener_allowlist=listener_allowlist)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    target = f"test-root:{inspector.root}" if inspector.root is not None else local_host_target()
    validate_label(target, db, label)
    engine = AuditEngine()
    engine.register(inspector)
    result = engine.run(target, scope=scope)
    save_if_requested(result, db, no_save, label, quiet)
    display_and_export(result, output, fail_on, output_format, verbose)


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
        raise typer.Exit(3) from exc


@app.command()
def report(path: Path = typer.Argument(..., help="Existing CyberMirror JSON report."),
           severity: Optional[Severity] = typer.Option(None, "--severity", help="Show only findings of this severity."),
           output_format: ReportFormat = typer.Option(ReportFormat.TEXT, "--format"),
           quiet: bool = typer.Option(False, "--quiet"),
           verbose: bool = typer.Option(False, "--verbose"),
           fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 1 at or above this severity.")) -> None:
    """Review a local JSON report without a new scan."""
    result = load_report(path)
    if quiet and verbose:
        raise typer.BadParameter("--quiet and --verbose cannot be combined")
    if severity is not None:
        result = result.model_copy(update={"findings": [item for item in result.findings if item.severity == severity]})
    display_and_export(result, None, fail_on, output_format, verbose)


@app.command()
def history(target: Optional[str] = typer.Option(None, "--target"),
            limit: int = typer.Option(20, "--limit", min=1, max=1000),
            db: Optional[Path] = typer.Option(None, "--db")) -> None:
    """List saved local runs, most recent first."""
    try:
        rows = read_history(db, target, limit)
    except (OSError, sqlite3.Error, ValueError) as exc:
        typer.echo(f"Could not read history: {exc}", err=True)
        raise typer.Exit(3) from exc
    for row in rows:
        typer.echo(f"{row['id']} | {row['started_at']} | {row['target']} | {row['label'] or ''}")


@app.command()
def diff(a: Optional[str] = typer.Argument(None), b: Optional[str] = typer.Argument(None),
         target: Optional[str] = typer.Option(None, "--target"),
         output_format: DiffFormat = typer.Option(DiffFormat.TEXT, "--format"),
         fail_on: DiffFailOn = typer.Option(DiffFailOn.NEW, "--fail-on"),
         db: Optional[Path] = typer.Option(None, "--db")) -> None:
    """Compare two runs of the same target by stable identity."""
    try:
        result = compare(db, a, b, target)
    except ValueError as exc:
        typer.echo(f"Could not compare runs: {exc}", err=True)
        raise typer.Exit(2) from exc
    except (OSError, sqlite3.Error) as exc:
        typer.echo(f"Could not compare runs: {exc}", err=True)
        raise typer.Exit(3) from exc
    if output_format == DiffFormat.JSON:
        typer.echo(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        typer.echo(f"Target: {result['target']} | Runs: {result['older']['id']} -> {result['newer']['id']}")
        for change in result["changes"]:
            item = change["after"] or change["before"]
            suffix = " (severity changed)" if change["severity_changed"] else ""
            typer.echo(f"{change['status'].upper()}: {item['title']}{suffix}")
        if result["module_errors"]:
            typer.echo("\nModules with errors:")
            for module in result["module_errors"]:
                typer.echo(f"  - {module['module']}: {module['error'] or 'No error details'}")
    statuses = {change["status"] for change in result["changes"]}
    if statuses.intersection({"new", "regression"}) or (fail_on == DiffFailOn.ANY and "persistent" in statuses):
        raise typer.Exit(1)


if __name__ == "__main__":
    app()

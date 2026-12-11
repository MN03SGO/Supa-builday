"""CyberMirror command line."""
from dataclasses import asdict
from enum import Enum
import json
from pathlib import Path
from typing import Optional

import typer
from pydantic import ValidationError

from cybermirror import __version__
from cybermirror.core.engine import AuditEngine
from cybermirror.core.models import AuditResult, Severity
from cybermirror.integrations.supabase import SupabaseError, config, get_audit, history, sync
from cybermirror.integrations import session
from cybermirror.modules.catalog import BUILTIN_MODULES
from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector
from cybermirror.modules.web_inspector.scanner import WebSecurityInspector, validate_url

app = typer.Typer(no_args_is_help=True, help="CyberMirror — Open Source Security Toolkit. Scan only authorized targets.")
class ReportFormat(str, Enum):
    TEXT = "text"
    JSON = "json"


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


def credentials() -> tuple[str, str]:
    config()  # Fail before asking for a password if configuration is missing.
    email = typer.prompt("Supabase email")
    password = typer.prompt("Supabase password", hide_input=True)
    return email, password


def authentication() -> dict[str, str]:
    token = session.get_access_token()
    if token is not None:
        return {"token": token}
    email, password = credentials()
    return {"email": email, "password": password}


@app.command()
def login() -> None:
    """Sign in once and save tokens in the system keyring."""
    try:
        config()
        session.check_available()
        email, password = credentials()
        session.login(email, password)
        typer.echo("Signed in; session saved in the system keyring.")
    except SupabaseError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc


@app.command()
def logout() -> None:
    """Sign out of the current Supabase session."""
    try:
        if session.logout():
            typer.echo("Signed out and removed the saved session.")
        else:
            typer.echo("No saved session for this project.")
    except SupabaseError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc


def check_exit_status(result: AuditResult, fail_on: Optional[Severity]) -> None:
    """Prioritize execution errors over a configured severity threshold."""
    if result.errors:
        raise typer.Exit(1)
    if fail_on is not None:
        levels = list(Severity)
        threshold = levels.index(fail_on)
        if any(levels.index(item.severity) >= threshold for item in result.findings):
            raise typer.Exit(2)


def display_and_export(result: AuditResult, output: Optional[Path], do_sync: bool,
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
    if do_sync:
        try:
            sync(result, **authentication())
            typer.echo("Report synchronized to Supabase.")
        except SupabaseError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(1) from exc
    check_exit_status(result, fail_on)


@app.command()
def scan(url: str = typer.Argument(..., help="Authorized HTTP(S) URL."),
         output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the audit as JSON."),
         sync_report: bool = typer.Option(False, "--sync", help="Authenticate and upload to Supabase."),
         fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 2 at or above this severity.")) -> None:
    """Inspect a single authorized web URL."""
    try:
        target = validate_url(url)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="URL") from exc
    engine = AuditEngine()
    engine.register(WebSecurityInspector())
    display_and_export(engine.run(target), output, sync_report, fail_on)


@app.command()
def system(output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the audit as JSON."),
           sync_report: bool = typer.Option(False, "--sync", help="Authenticate and upload to Supabase."),
           fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 2 at or above this severity.")) -> None:
    """Inspect security settings on this Linux machine."""
    engine = AuditEngine()
    engine.register(SystemSecurityInspector())
    display_and_export(engine.run("localhost"), output, sync_report, fail_on)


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
    """Review a local JSON report without Supabase or a new scan."""
    result = load_report(path)
    if severity is not None:
        if output_format == ReportFormat.TEXT:
            typer.echo(f"Severity filter: {severity.value}")
        result = result.model_copy(update={"findings": [item for item in result.findings if item.severity == severity]})
    if output_format == ReportFormat.JSON:
        typer.echo(result.model_dump_json(indent=2))
        check_exit_status(result, fail_on)
    else:
        display_and_export(result, None, False, fail_on)


@app.command()
def upload(report: Path = typer.Argument(..., help="Existing CyberMirror JSON report.")) -> None:
    """Upload an existing report to Supabase without running a new scan."""
    result = load_report(report)
    try:
        sync(result, **authentication())
        typer.echo("Report synchronized to Supabase.")
    except SupabaseError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc


@app.command()
def audits() -> None:
    """List up to 20 of your synchronized audits from Supabase."""
    try:
        rows = history(**authentication())
        if not isinstance(rows, list):
            raise SupabaseError("Supabase returned an unexpected response")
        if not rows:
            typer.echo("No audits found.")
        for row in rows:
            report = row.get("report", {})
            typer.echo(f"{row.get('id')} | {row.get('created_at')} | {report.get('target')} | {len(report.get('findings', []))} findings")
    except SupabaseError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc


@app.command()
def show(audit_id: int = typer.Argument(..., min=1, help="Audit ID from the audits command."),
         output: Optional[Path] = typer.Option(None, "--output", "-o", help="Save the audit as JSON.")) -> None:
    """Show or download one of your synchronized audits."""
    try:
        result = get_audit(audit_id, **authentication())
    except SupabaseError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    display_and_export(result, output, False)


@app.command()
def web(port: int = typer.Option(8765, "--port", min=1, max=65535, help="Local web interface port.")) -> None:
    """Launch the local web interface for synchronized audits."""
    from cybermirror.web.server import create_server
    try:
        server = create_server(port)
    except (SupabaseError, OSError) as exc:
        typer.echo(f"Could not start the web interface: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"CyberMirror Web: http://127.0.0.1:{server.server_port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        typer.echo("\nWeb interface stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    app()

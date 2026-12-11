"""CyberMirror command line."""
from pathlib import Path
from typing import Optional

import typer

from cybermirror import __version__
from cybermirror.core.engine import AuditEngine
from cybermirror.core.models import AuditResult, Severity
from cybermirror.integrations.supabase import SupabaseError, config, history, sync
from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector
from cybermirror.modules.web_inspector.scanner import WebSecurityInspector, validate_url

app = typer.Typer(no_args_is_help=True, help="CyberMirror — Open Source Security Toolkit. Scan only authorized targets.")


@app.command()
def version() -> None:
    """Show the installed version."""
    typer.echo(f"CyberMirror {__version__}")


@app.command()
def info() -> None:
    """Show the toolkit's purpose and included modules."""
    typer.echo("CyberMirror — Open Source Security Toolkit\nThink like an attacker. Defend like a professional.\nModules: web_inspector, system_inspector\nScan only systems you own or are authorized to test.")


def credentials() -> tuple[str, str]:
    config()  # Fail before asking for a password if configuration is missing.
    email = typer.prompt("Supabase email")
    password = typer.prompt("Supabase password", hide_input=True)
    return email, password


def display_and_export(result: AuditResult, output: Optional[Path], do_sync: bool) -> None:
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
            email, password = credentials()
            sync(result, email, password)
            typer.echo("Report synchronized to Supabase.")
        except SupabaseError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(1) from exc
    if result.errors:
        raise typer.Exit(1)


@app.command()
def scan(url: str = typer.Argument(..., help="Authorized HTTP(S) URL."),
         output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the audit as JSON."),
         sync_report: bool = typer.Option(False, "--sync", help="Authenticate and upload to Supabase.")) -> None:
    """Inspect a single authorized web URL."""
    try:
        target = validate_url(url)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="URL") from exc
    engine = AuditEngine()
    engine.register(WebSecurityInspector())
    display_and_export(engine.run(target), output, sync_report)


@app.command()
def system(output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the audit as JSON."),
           sync_report: bool = typer.Option(False, "--sync", help="Authenticate and upload to Supabase.")) -> None:
    """Inspect security settings on this Linux machine."""
    engine = AuditEngine()
    engine.register(SystemSecurityInspector())
    display_and_export(engine.run("localhost"), output, sync_report)


@app.command()
def audits() -> None:
    """List up to 20 of your synchronized audits from Supabase."""
    try:
        email, password = credentials()
        rows = history(email, password)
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


if __name__ == "__main__":
    app()

"""Run explicitly registered modules and collect validated results."""
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Protocol

from .models import AuditResult, Finding, ModuleError, ModuleIssue, ModuleRun, utc_now
from .scope import check_scope


class AuditModule(Protocol):
    name: str

    def scan(self, target: str) -> Iterable[Finding | ModuleIssue | dict[str, Any]]: ...


class AuditEngine:
    def __init__(self) -> None:
        self._modules: dict[str, AuditModule] = {}

    def register(self, module: AuditModule) -> None:
        name = getattr(module, "name", None)
        if not isinstance(name, str) or not name.strip() or not callable(getattr(module, "scan", None)):
            raise ValueError("A module needs a nonempty name and a scan method")
        if name in self._modules:
            raise ValueError(f"Module already registered: {name}")
        self._modules[name] = module

    def run(self, target: str, modules: list[str] | None = None, scope: Path | None = None) -> AuditResult:
        selected = list(self._modules) if modules is None else modules
        unknown = set(selected) - self._modules.keys()
        if unknown:
            raise ValueError(f"Unknown modules: {', '.join(sorted(unknown))}")
        check_scope(target, scope)
        result = AuditResult(target=target)
        for name in selected:
            before_errors = len(result.errors)
            before_findings = len(result.findings)
            issues = []
            try:
                for item in self._modules[name].scan(target):
                    if isinstance(item, ModuleIssue):
                        issues.append(item.message)
                        continue
                    try:
                        # Override provenance: a module cannot claim another module or target.
                        data = item.model_dump() if isinstance(item, Finding) else dict(item)
                        data.update(module=name, target=target)
                        result.findings.append(Finding.model_validate(data))
                    except (ValueError, TypeError) as exc:
                        result.errors.append(ModuleError(module=name, message=f"Invalid finding: {exc}"))
            except Exception as exc:
                result.errors.append(ModuleError(module=name, message=f"Module failed: {type(exc).__name__}: {exc}"))
            errors = result.errors[before_errors:]
            # Incomplete checks cannot safely prove that earlier findings disappeared.
            incomplete = any(f.check_id.endswith("_unavailable") or f.check_id == "web.http_failed"
                             for f in result.findings[before_findings:])
            status = "error" if errors or issues or incomplete else "ok"
            messages = [e.message for e in errors] + issues
            message = "; ".join(messages) if messages else ("One or more checks were unavailable" if incomplete else None)
            result.module_runs.append(ModuleRun(module=name, status=status, error=message))
        result.completed_at = utc_now()
        return result

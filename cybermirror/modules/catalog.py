"""Explicit catalog of built-in modules and their supported scope."""
from dataclasses import dataclass

from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector
from cybermirror.modules.web_inspector.scanner import WebSecurityInspector


@dataclass(frozen=True)
class ModuleInfo:
    name: str
    description: str
    target: str
    command: str
    checks: tuple[str, ...]


# New built-in modules are registered here, without dynamic imports or plugins.
BUILTIN_MODULES = (
    ModuleInfo(
        name=WebSecurityInspector.name,
        description="Passive HTTP, TLS and security header checks.",
        target="One authorized HTTP(S) URL",
        command="cybermirror scan <URL>",
        checks=("HTTP availability", "HTTPS and TLS certificate", "HTTP security headers"),
    ),
    ModuleInfo(
        name=SystemSecurityInspector.name,
        description="Read-only checks on the local Linux system.",
        target="Local Linux system",
        command="cybermirror system",
        checks=("Basic file permissions", "Running systemd service count", "APT updates from local indexes"),
    ),
)

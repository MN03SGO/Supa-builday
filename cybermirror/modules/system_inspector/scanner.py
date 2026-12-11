"""Small, read-only local Linux inspection; no privilege escalation."""
import platform
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Protocol

from cybermirror.core.checks import check
from cybermirror.core.models import CheckResult, local_host_target

MODULE = "system_inspector"


def run_command(args: list[str], timeout: float = 8.0) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


class CommandRunner(Protocol):
    """Provide command availability and execution for a system inspection."""

    def which(self, name: str) -> str | None: ...

    def run(self, args: list[str], *, timeout: float) -> subprocess.CompletedProcess: ...


class LocalCommandRunner:
    def which(self, name: str) -> str | None:
        return shutil.which(name)

    def run(self, args: list[str], *, timeout: float) -> subprocess.CompletedProcess:
        return run_command(args, timeout=timeout)


class FixtureCommandRunner:
    """Do not execute host commands when inspecting an alternative test root."""

    def which(self, name: str) -> str | None:
        return None

    def run(self, args: list[str], *, timeout: float) -> subprocess.CompletedProcess:
        raise RuntimeError("Commands are disabled for the test root")


class SystemSecurityInspector:
    name = MODULE

    def __init__(self, timeout: float = 8.0, *, root: Path | None = None,
                 runner: CommandRunner | None = None) -> None:
        from cybermirror.core.config import SystemSettings
        self.timeout = SystemSettings(timeout_seconds=timeout).timeout_seconds
        self.root = None
        if root is not None:
            try:
                resolved = Path(root).resolve(strict=True)
                if not resolved.is_dir() or resolved == Path(resolved.anchor):
                    raise ValueError("Test root must be an existing directory other than the system root")
                self.root = resolved
            except (OSError, RuntimeError) as exc:
                raise ValueError("Test root must be an accessible existing directory") from exc
        self.runner = runner if runner is not None else (FixtureCommandRunner() if self.root is not None else LocalCommandRunner())

    def _path(self, path: str) -> Path:
        """Map a logical absolute path to the test root without following escapes."""
        logical = Path(path)
        if not logical.is_absolute() or ".." in logical.parts:
            raise ValueError("Inspection paths must be absolute and must not traverse upwards")
        if self.root is None:
            return logical
        result = self.root
        for part in logical.relative_to("/").parts:
            result = result / part
            try:
                mode = result.lstat().st_mode
            except FileNotFoundError:
                break
            if stat.S_ISLNK(mode):
                raise PermissionError("Symbolic links are not followed in the test root")
        return self.root / logical.relative_to("/")

    def scan(self, target: str) -> list[CheckResult]:
        valid_targets = ("localhost", local_host_target()) if self.root is None else ("localhost", f"test-root:{self.root}")
        if target not in valid_targets:
            raise ValueError("The system inspector only supports the local host")
        results = []
        if platform.system() != "Linux":
            return [check(MODULE, target, ident, subject, "unknown", detail="Linux checks unavailable")
                    for ident, subject in (("sys.unsafe_permissions", "/etc/passwd"),
                                           ("sys.unsafe_permissions", "/etc/shadow"),
                                           ("sys.services_inventoried", "systemd"),
                                           ("sys.package_updates", "apt"))]
        for path, unsafe in (("/etc/passwd", 0o022), ("/etc/shadow", 0o007)):
            try:
                mode = stat.S_IMODE(self._path(path).stat().st_mode)
                results.append(check(MODULE, target, "sys.unsafe_permissions", path, "fail" if mode & unsafe else "pass",
                                     title=f"Unsafe permissions on {path}",
                                     description="File permissions allow access beyond the expected baseline; review local requirements.",
                                     severity="high", evidence=f"Mode: {mode:04o}",
                                     remediation="Restrict file permissions according to the system's security policy.",
                                     detail=f"Mode: {mode:04o}"))
            except OSError as exc:
                results.append(check(MODULE, target, "sys.unsafe_permissions", path, "unknown", detail=f"Cannot read metadata: {type(exc).__name__}: {exc}"))
        if self.runner.which("systemctl"):
            try:
                proc = self.runner.run(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"], timeout=self.timeout)
                if proc.returncode == 0:
                    count = sum(bool(line.strip()) for line in proc.stdout.splitlines())
                    results.append(check(MODULE, target, "sys.services_inventoried", "systemd", "pass", detail=f"Running services: {count}; security not assessed"))
                else:
                    results.append(check(MODULE, target, "sys.services_inventoried", "systemd", "unknown", detail=f"systemctl exit code: {proc.returncode}"))
            except (OSError, subprocess.TimeoutExpired) as exc:
                results.append(check(MODULE, target, "sys.services_inventoried", "systemd", "unknown", detail=type(exc).__name__))
        else:
            detail = "Commands disabled for test root" if isinstance(self.runner, FixtureCommandRunner) else "systemctl not found"
            results.append(check(MODULE, target, "sys.services_inventoried", "systemd", "unknown", detail=detail))
        if self.runner.which("apt"):
            try:
                proc = self.runner.run(["apt", "list", "--upgradable"], timeout=self.timeout)
                if proc.returncode == 0:
                    count = sum(bool(line.strip()) and not line.startswith("Listing") for line in proc.stdout.splitlines())
                    results.append(check(MODULE, target, "sys.package_updates", "apt", "fail" if count else "pass",
                                         title="Pending package updates", description="APT's local package lists were inspected without refreshing them; results may be stale.",
                                         severity="low", evidence=f"Upgradable packages: {count}",
                                         remediation="Refresh package lists and apply updates using your normal change process.",
                                         detail=f"Upgradable packages: {count}"))
                else:
                    results.append(check(MODULE, target, "sys.package_updates", "apt", "unknown", detail=f"apt exit code: {proc.returncode}"))
            except (OSError, subprocess.TimeoutExpired) as exc:
                results.append(check(MODULE, target, "sys.package_updates", "apt", "unknown", detail=type(exc).__name__))
        else:
            detail = "Commands disabled for test root" if isinstance(self.runner, FixtureCommandRunner) else "apt not found"
            results.append(check(MODULE, target, "sys.package_updates", "apt", "unknown", detail=detail))
        return results

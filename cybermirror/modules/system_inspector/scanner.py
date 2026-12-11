"""Small, read-only local Linux inspection; no privilege escalation."""
import platform
import shutil
import stat
import subprocess
from pathlib import Path

from cybermirror.core.checks import check
from cybermirror.core.models import CheckResult, local_host_target

MODULE = "system_inspector"


def run_command(args: list[str], timeout: float = 8.0) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


class SystemSecurityInspector:
    name = MODULE

    def __init__(self, timeout: float = 8.0) -> None:
        from cybermirror.core.config import SystemSettings
        self.timeout = SystemSettings(timeout_seconds=timeout).timeout_seconds

    def scan(self, target: str) -> list[CheckResult]:
        if target not in ("localhost", local_host_target()):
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
                mode = stat.S_IMODE(Path(path).stat().st_mode)
                results.append(check(MODULE, target, "sys.unsafe_permissions", path, "fail" if mode & unsafe else "pass",
                                     title=f"Unsafe permissions on {path}",
                                     description="File permissions allow access beyond the expected baseline; review local requirements.",
                                     severity="high", evidence=f"Mode: {mode:04o}",
                                     remediation="Restrict file permissions according to the system's security policy.",
                                     detail=f"Mode: {mode:04o}"))
            except OSError as exc:
                results.append(check(MODULE, target, "sys.unsafe_permissions", path, "unknown", detail=f"Cannot read metadata: {type(exc).__name__}"))
        if shutil.which("systemctl"):
            try:
                proc = run_command(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"], timeout=self.timeout)
                if proc.returncode == 0:
                    count = sum(bool(line.strip()) for line in proc.stdout.splitlines())
                    results.append(check(MODULE, target, "sys.services_inventoried", "systemd", "pass", detail=f"Running services: {count}; security not assessed"))
                else:
                    results.append(check(MODULE, target, "sys.services_inventoried", "systemd", "unknown", detail=f"systemctl exit code: {proc.returncode}"))
            except (OSError, subprocess.TimeoutExpired) as exc:
                results.append(check(MODULE, target, "sys.services_inventoried", "systemd", "unknown", detail=type(exc).__name__))
        else:
            results.append(check(MODULE, target, "sys.services_inventoried", "systemd", "unknown", detail="systemctl not found"))
        if shutil.which("apt"):
            try:
                proc = run_command(["apt", "list", "--upgradable"], timeout=self.timeout)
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
            results.append(check(MODULE, target, "sys.package_updates", "apt", "unknown", detail="apt not found"))
        return results

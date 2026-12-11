"""Small, read-only local Linux inspection; no privilege escalation."""
import platform
import shutil
import stat
import subprocess
from pathlib import Path

from cybermirror.modules.web_inspector.scanner import finding

MODULE = "system_inspector"


def run_command(args: list[str], timeout: float = 8.0) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


class SystemSecurityInspector:
    name = MODULE

    def __init__(self, timeout: float = 8.0) -> None:
        from cybermirror.core.config import SystemSettings
        self.timeout = SystemSettings(timeout_seconds=timeout).timeout_seconds

    def scan(self, target: str) -> list[dict]:
        if target != "localhost":
            raise ValueError("The system inspector only supports localhost")
        results = []

        def add(check_id: str, subject: str, title: str, description: str, severity: str, evidence: str, remediation: str = "") -> None:
            item = finding(target, check_id, subject, title, description, severity, evidence, remediation)
            item["module"] = MODULE
            results.append(item)

        if platform.system() != "Linux":
            add("sys.unavailable", "linux", "Linux checks unavailable", "This module supports Linux only.", "informational", platform.system())
            return results
        for path, unsafe in (("/etc/passwd", 0o022), ("/etc/shadow", 0o007)):
            try:
                mode = stat.S_IMODE(Path(path).stat().st_mode)
                if mode & unsafe:
                    add("sys.unsafe_permissions", path, f"Unsafe permissions on {path}", "File permissions allow access beyond the expected baseline; review local requirements.",
                        "high", f"Mode: {mode:04o}", "Restrict file permissions according to the system's security policy.")
                else:
                    add("sys.permissions_checked", path, f"Permissions checked: {path}", "No permissions covered by this basic check were found.", "informational", f"Mode: {mode:04o}")
            except OSError as exc:
                add("sys.permissions_unavailable", path, f"Could not check {path}", "File metadata could not be read.", "informational", type(exc).__name__)
        if shutil.which("systemctl"):
            try:
                proc = run_command(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"], timeout=self.timeout)
                if proc.returncode == 0:
                    count = sum(bool(line.strip()) for line in proc.stdout.splitlines())
                    add("sys.services_inventoried", "systemd", "Active services inventoried", "Running systemd services were counted; their security was not assessed.", "informational", f"Running services: {count}")
                else:
                    add("sys.services_unavailable", "systemd", "Service inventory unavailable", "Systemd did not return a service inventory.", "informational", f"Exit code: {proc.returncode}")
            except (OSError, subprocess.TimeoutExpired) as exc:
                add("sys.services_unavailable", "systemd", "Service inventory unavailable", "Systemd could not be queried within the time limit.", "informational", type(exc).__name__)
        else:
            add("sys.services_unavailable", "systemd", "Service inventory unavailable", "systemctl is not installed.", "informational", "systemctl not found")
        if shutil.which("apt"):
            try:
                proc = run_command(["apt", "list", "--upgradable"], timeout=self.timeout)
                if proc.returncode == 0:
                    count = sum(bool(line.strip()) and not line.startswith("Listing") for line in proc.stdout.splitlines())
                    add("sys.package_updates", "apt", "Pending package updates", "APT's local package lists were inspected without refreshing them; results may be stale.",
                        "low" if count else "informational", f"Upgradable packages: {count}", "Refresh package lists and apply updates using your normal change process." if count else "")
                else:
                    add("sys.updates_unavailable", "apt", "Update inventory unavailable", "APT could not list upgradable packages.", "informational", f"Exit code: {proc.returncode}")
            except (OSError, subprocess.TimeoutExpired) as exc:
                add("sys.updates_unavailable", "apt", "Update inventory unavailable", "APT could not be queried within the time limit.", "informational", type(exc).__name__)
        else:
            add("sys.updates_unavailable", "apt", "Update inventory unavailable", "Automatic update inventory currently supports APT only.", "informational", "apt not found")
        return results

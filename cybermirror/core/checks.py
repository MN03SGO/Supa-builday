"""Construct consistently identified check results."""
from cybermirror.core.models import CheckResult, Finding


def check(module: str, target: str, check_id: str, subject: str, status: str, *,
          title: str = "", description: str = "", severity: str = "informational",
          evidence: str = "", remediation: str = "", detail: str = "",
          confidence: str = "medium", verify: str = "", references: tuple[str, ...] = (), note: str = "") -> CheckResult:
    finding = None
    if status == "fail":
        finding = Finding(module=module, target=target, check_id=check_id, subject=subject,
                          title=title, description=description, severity=severity,
                          evidence=evidence, remediation=remediation, confidence=confidence,
                          verify=verify, references=list(references), note=note)
    return CheckResult(module=module, check_id=check_id, subject=subject, status=status,
                       finding=finding, detail=detail, severity=severity, confidence=confidence,
                       evidence=evidence, remediation=remediation, verify=verify, references=list(references))

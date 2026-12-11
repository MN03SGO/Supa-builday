"""Render audit results for terminal use and pipelines."""
import json

from cybermirror import __version__
from cybermirror.core.models import AuditResult, Severity, fingerprint


def render(result: AuditResult, output_format: str) -> str:
    warning = "WARNING: this is not an audit of the real system"
    unknown = [item for item in result.check_results if item.status == "unknown"]
    if output_format == "json":
        return result.model_dump_json(indent=2)
    if output_format == "jsonl":
        lines = [item.model_dump_json() for item in result.findings]
        lines.extend(json.dumps({"type": "check_unknown", "target": result.target,
                                 "check": item.model_dump(mode="json")}, ensure_ascii=False) for item in unknown)
        if result.test_root is not None:
            lines.insert(0, json.dumps({"type": "audit_metadata", "target": result.target,
                                        "test_root": result.test_root, "warning": warning}, ensure_ascii=False))
        return "\n".join(lines)
    if output_format == "sarif":
        rules = {}
        results = []
        levels = {"informational": "note", "low": "note", "medium": "warning", "high": "error", "critical": "error"}
        for item in result.findings:
            rules.setdefault(item.check_id, {"id": item.check_id, "shortDescription": {"text": item.title}})
            results.append({"ruleId": item.check_id, "level": levels[item.severity.value],
                            "message": {"text": item.description},
                            "partialFingerprints": {"cybermirror/v1": fingerprint(item)},
                            "properties": {"target": item.target, "subject": item.subject,
                                           "evidence": item.evidence, "remediation": item.remediation,
                                           "confidence": item.confidence, "verify": item.verify,
                                           "references": item.references, "note": item.note}})
        payload = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                   "runs": [{"tool": {"driver": {"name": "CyberMirror", "version": __version__,
                                                 "rules": list(rules.values())}}, "results": results}]}
        if result.test_root is not None or unknown:
            run = payload["runs"][0]
            notifications = [{"level": "warning", "message": {"text": f"{item.check_id} ({item.subject}): {item.detail}"}}
                             for item in unknown]
            if result.test_root is not None:
                notifications.insert(0, {"level": "warning", "message": {"text": warning}})
                run["properties"] = {"test_root": result.test_root, "target": result.target}
            success = not result.errors and all(module.status != "error" for module in result.module_runs)
            run["invocations"] = [{"executionSuccessful": success, "toolExecutionNotifications": notifications}]
        return json.dumps(payload, ensure_ascii=False, indent=2)
    if output_format == "md":
        lines = ["# CyberMirror audit", "", f"Target: `{result.target}`", ""]
        if result.test_root is not None:
            lines.extend([f"> **{warning}** (`{result.test_root}`)", ""])
        for item in result.findings:
            lines.extend([f"## {item.title} ({item.severity.value})", "", item.description, "",
                          f"Evidence: {item.evidence}", "", f"Remediation: {item.remediation}", "",
                          f"Confidence: {item.confidence}", "", f"Verify: {item.verify}", "",
                          f"References: {', '.join(item.references)}", ""])
            if item.note:
                lines.extend([f"Note: {item.note}", ""])
        if unknown:
            lines.extend(["## Unknown checks", ""])
            lines.extend(f"- {item.check_id} ({item.subject}): {item.detail}" for item in unknown)
        return "\n".join(lines).rstrip()
    if output_format != "text":
        raise ValueError(f"Unsupported format: {output_format}")
    lines = [f"Target: {result.target}", f"Findings: {len(result.findings)} | Module errors: {len(result.errors)}"]
    if result.test_root is not None:
        lines.append(f"{warning}: {result.test_root}")
    for severity in reversed(list(Severity)):
        group = [item for item in result.findings if item.severity == severity]
        if group:
            lines.append(f"\n{severity.value.upper()} ({len(group)})")
            for item in group:
                lines.append(f"  - {item.title}: {item.description}")
                if item.evidence:
                    lines.append(f"    Evidence: {item.evidence}")
                if item.remediation:
                    lines.append(f"    Remediation: {item.remediation}")
                if item.verify:
                    lines.append(f"    Verify: {item.verify}")
                lines.append(f"    Confidence: {item.confidence}")
                if item.references:
                    lines.append(f"    References: {', '.join(item.references)}")
                if item.note:
                    lines.append(f"    Note: {item.note}")
    if unknown:
        lines.append("\nUNKNOWN CHECKS")
        lines.extend(f"  - {item.check_id} ({item.subject}): {item.detail}" for item in unknown)
    return "\n".join(lines)

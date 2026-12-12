"""Repository automation and metadata stay consistent with the project."""
from pathlib import Path
import re
import tomllib

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/ci.yml"


def _workflow():
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    # PyYAML parses the bare key `on` as True.
    data["on"] = data.pop(True, data.get("on"))
    return data


def _supported_minors():
    requires = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["requires-python"]
    minimum = re.fullmatch(r">=3\.(\d+)", requires)
    assert minimum, requires
    return int(minimum.group(1))


def test_ci_runs_tests_and_ruff_on_push_and_pr_with_minimal_permissions():
    data = _workflow()
    assert set(data["on"]) == {"push", "pull_request"}
    assert data["permissions"] == {"contents": "read"}
    test = data["jobs"]["test"]
    assert test["runs-on"] == "ubuntu-latest"
    commands = "\n".join(step.get("run", "") for step in test["steps"])
    assert "pytest" in commands and "ruff check" in commands
    assert "continue-on-error" not in test


def test_ci_matrix_covers_every_supported_python_from_requires_python():
    versions = _workflow()["jobs"]["test"]["strategy"]["matrix"]["python-version"]
    minors = [int(version.split(".")[1]) for version in versions]
    assert minors[0] == _supported_minors()
    assert minors == list(range(minors[0], minors[-1] + 1))


def test_security_job_is_separate_and_non_blocking():
    security = _workflow()["jobs"]["security"]
    assert security["continue-on-error"] is True
    commands = "\n".join(step.get("run", "") for step in security["steps"])
    assert "bandit" in commands and "pip-audit" in commands


def test_actions_are_pinned_to_exact_versions():
    uses = re.findall(r"uses:\s*(\S+)", WORKFLOW.read_text(encoding="utf-8"))
    assert uses
    for action in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@(v\d+\.\d+\.\d+|[0-9a-f]{40})", action), action

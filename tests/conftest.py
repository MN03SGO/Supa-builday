import pytest


@pytest.fixture(autouse=True)
def isolated_history(monkeypatch, tmp_path):
    monkeypatch.setenv("CYBERMIRROR_DB", str(tmp_path / "data" / "history.db"))

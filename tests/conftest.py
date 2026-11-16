from pathlib import Path

import pytest

import app as wc


PROJECT_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ARTIFACTS = (PROJECT_ROOT / "webcyvex_results", PROJECT_ROOT / "audit.jsonl")


def _artifact_snapshot():
    snapshot = {}
    for root in PROJECT_ARTIFACTS:
        paths = [root]
        if root.is_dir():
            paths.extend(sorted(root.rglob("*")))
        for path in paths:
            try:
                stat = path.stat()
            except FileNotFoundError:
                snapshot[str(path)] = None
            else:
                snapshot[str(path)] = (stat.st_size, stat.st_mtime_ns)
    return snapshot


@pytest.fixture(autouse=True, scope="session")
def project_artifacts_unchanged():
    before = _artifact_snapshot()
    yield
    after = _artifact_snapshot()
    assert after == before, "pytest modified project webcyvex_results/ or audit.jsonl"


@pytest.fixture(autouse=True)
def isolate_application_writes(monkeypatch, tmp_path):
    results_dir = tmp_path / "webcyvex_results"
    results_dir.mkdir()
    monkeypatch.setattr(wc, "RESULTS_DIR", str(results_dir), raising=False)
    monkeypatch.setattr(wc, "AUDIT_PATH", str(tmp_path / "audit.jsonl"), raising=False)
    yield

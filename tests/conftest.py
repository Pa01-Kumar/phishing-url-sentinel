import os
import sys
import pytest
from fastapi.testclient import TestClient

# Ensure repo root and backend/ are on sys.path
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from backend import database
from backend.main import app


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    """Use a fresh temporary SQLite database for every test."""
    test_db = str(tmp_path / "test_history.db")
    monkeypatch.setattr(database, "DB_FILE", test_db)
    database.init_db()
    yield test_db


@pytest.fixture(autouse=True)
def disable_rate_limiter_by_default(monkeypatch):
    """Disable SlowAPI rate limiting by default so functional tests don't hit 429."""
    monkeypatch.setattr(app.state.limiter, "enabled", False)
    yield


@pytest.fixture()
def client():
    """FastAPI TestClient with isolated DB."""
    with TestClient(app) as c:
        yield c

import atexit
import os
import shutil
import sys
import tempfile

# The DB path is read at import time by app.db — set it BEFORE any app import.
_tmp = tempfile.mkdtemp(prefix="fpwb-test-")
os.environ["FPWB_DB"] = os.path.join(_tmp, "test.db")
# seeded demo DBs are heavy (~28k alerts each): never leak them across runs
atexit.register(lambda: shutil.rmtree(_tmp, ignore_errors=True))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

DEMO_DIR = os.path.join(os.path.dirname(__file__), "..", "demo")


def demo_texts():
    with open(os.path.join(DEMO_DIR, "tutorial-8-example-access.log")) as f:
        access = f.read()
    with open(os.path.join(DEMO_DIR, "tutorial-8-example-error.log")) as f:
        error = f.read()
    return access, error


import pytest  # noqa: E402


@pytest.fixture(scope="session")
def pid():
    """Seed a temp DB with the tutorial-8 demo dataset once per test session."""
    from app import db
    from app.parsers import ingest

    access, error = demo_texts()
    res = ingest(access, error)
    _pid = db.create_project("test-project", res.verification_summary)
    db.insert_dataset(_pid, res.requests, res.alerts)
    return _pid


@pytest.fixture()
def client_with_demo():
    """A TestClient plus a freshly seeded demo project (isolated from `pid`)."""
    import re

    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    r = client.post("/projects/demo", follow_redirects=False)
    assert r.status_code == 303
    new_pid = int(re.search(r"/p/(\d+)", r.headers["location"]).group(1))
    return client, new_pid

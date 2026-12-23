import atexit
import os
import shutil
import sys
import tempfile

# The DB path is read at import time by app.db — set it BEFORE any app import.
_tmp = tempfile.mkdtemp(prefix="fpwb-test-")
os.environ["FPWB_DB"] = os.path.join(_tmp, "test.db")
os.environ["FPWB_STAGING_DIR"] = os.path.join(_tmp, "staging")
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


def _delete_if_exists(db, pid):
    if db.get_project(pid) is not None:
        db.delete_project(pid)


@pytest.fixture()
def client_with_shared_demo(pid):
    """A client for READ-ONLY tests against the session demo project."""
    from fastapi.testclient import TestClient

    from app.main import app

    return TestClient(app), pid


@pytest.fixture()
def client_with_demo():
    """A TestClient plus an isolated demo project, deleted after each test."""
    import re

    from fastapi.testclient import TestClient

    from app import db
    from app.main import app

    client = TestClient(app)
    r = client.post("/projects/demo", follow_redirects=False)
    assert r.status_code == 303
    new_pid = int(re.search(r"/p/(\d+)", r.headers["location"]).group(1))
    try:
        yield client, new_pid
    finally:
        _delete_if_exists(db, new_pid)


@pytest.fixture()
def project_cleanup():
    """Track directly-created project ids and delete them even after failure."""
    from app import db

    pids = []
    yield pids
    for pid in reversed(pids):
        _delete_if_exists(db, pid)


@pytest.fixture()
def labeling_client():
    """A tiny three-alert project for fast route and labeling tests."""
    from fastapi.testclient import TestClient

    from app import db
    from app.main import app
    from app.parsers import AccessRecord, AlertRecord

    db.init_db()
    pid = db.create_project("labeling-safety", {})
    rows = (
        ("u1", 942460, "/api/ciphers/00000000-0000-0000-0000-000000000001"),
        ("u2", 942460, "/api/ciphers/00000000-0000-0000-0000-000000000001"),
        ("u3", 942431, "/api/ciphers/00000000-0000-0000-0000-000000000002"),
    )
    requests = [
        AccessRecord(unique_id=uid, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                     method="POST", uri=uri, protocol="HTTP/2.0", status=200, score_in=5)
        for uid, _, uri in rows
    ]
    alerts = [
        AlertRecord(unique_id=uid, rule_id=rid, msg="m", severity="critical", uri=uri,
                    target="ARGS:x", matched_value="a", full_value="alpha", data="d",
                    pl=3, attack_class="attack-sqli")
        for uid, rid, uri in rows
    ]
    db.insert_dataset(pid, requests, alerts)
    client = TestClient(app)
    try:
        yield client, pid
    finally:
        _delete_if_exists(db, pid)

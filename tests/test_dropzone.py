"""Drag & drop project creation: the home page dropzone markup, its local
script, the no-JS fallback form, and the multi-file /projects/create
contract the dropzone relies on (all files sent as access_log, any order)."""
import re


def test_home_has_dropzone_and_local_script():
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    r = client.get("/")
    assert r.status_code == 200
    body = r.text
    # the dropzone and its wiring
    assert 'id="dropzone"' in body
    assert 'id="dz-input"' in body and "multiple" in body
    assert 'id="dz-form"' in body and 'action="/projects/create"' in body
    assert 'id="dz-chips"' in body and 'id="dz-submit"' in body
    assert '<script src="/static/dropzone.js" defer></script>' in body
    # the no-JS fallback keeps the original two-input form
    assert "<noscript>" in body
    assert 'name="access_log"' in body and 'name="error_log"' in body
    # still fully self-contained: no CDN
    assert "unpkg.com" not in body and "cdn.jsdelivr.net" not in body


def test_dropzone_js_uses_the_server_upload_contract():
    """Static wiring contract; browser drag behavior needs a DOM runtime."""
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    r = client.get("/static/dropzone.js")
    assert r.status_code == 200
    assert "javascript" in r.headers["content-type"]
    assert 'form.addEventListener("submit"' in r.text
    assert 'fd.append("name", form.elements.name.value)' in r.text
    assert 'fd.append("access_log", f, f.name)' in r.text
    assert "fetch(form.action" in r.text


def test_multi_file_upload_all_under_access_log(project_cleanup):
    """The dropzone sends every dropped file as access_log. Both files of the
    netnea pair in one field — even error-log-first — must ingest correctly:
    the endpoint splits access vs error by content, so drop order is free."""
    import os

    from fastapi.testclient import TestClient

    from app import db
    from app.main import app

    client = TestClient(app)
    demo = os.path.join(os.path.dirname(__file__), "..", "demo")
    with open(os.path.join(demo, "tutorial-8-example-access.log"), "rb") as f:
        acc = f.read()
    with open(os.path.join(demo, "tutorial-8-example-error.log"), "rb") as f:
        err = f.read()

    r = client.post("/projects/create", data={"name": "dz multi"},
                    files=[("access_log", ("tutorial-8-example-error.log", err, "text/plain")),
                           ("access_log", ("tutorial-8-example-access.log", acc, "text/plain"))],
                    follow_redirects=False)
    assert r.status_code == 303
    pid = int(re.search(r"/p/(\d+)", r.headers["location"]).group(1))
    project_cleanup.append(pid)
    verify = db.get_project(pid)["verify"]
    assert verify["requests"] == 10000
    assert verify["alerts"] == 28313
    assert verify["mismatches"] == 0


def test_single_file_and_error_log_field_still_accepted(project_cleanup):
    """Backward compatibility: one access_log + one error_log (the no-JS
    form's shape) keeps working exactly as before."""
    import os

    from fastapi.testclient import TestClient

    from app import db
    from app.main import app

    client = TestClient(app)
    demo = os.path.join(os.path.dirname(__file__), "..", "demo")
    with open(os.path.join(demo, "tutorial-8-example-access.log"), "rb") as f:
        acc = f.read()
    with open(os.path.join(demo, "tutorial-8-example-error.log"), "rb") as f:
        err = f.read()

    r = client.post("/projects/create", data={"name": "dz compat"},
                    files=[("access_log", ("access.log", acc, "text/plain")),
                           ("error_log", ("error.log", err, "text/plain"))],
                    follow_redirects=False)
    assert r.status_code == 303
    pid = int(re.search(r"/p/(\d+)", r.headers["location"]).group(1))
    project_cleanup.append(pid)
    verify = db.get_project(pid)["verify"]
    assert verify["requests"] == 10000
    assert verify["alerts"] == 28313 and verify["mismatches"] == 0

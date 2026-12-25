"""Stored-XSS regression: log-controlled payload values must never render as
raw HTML. The match highlight escapes first, marks second — the <mark> tags
are the only raw HTML on the page (UX plan item 0.1).

A payload like <img src=x onerror=alert(1)> comes straight from WAF log
[data] fields — the exact data this tool exists to inspect.
"""
import pytest  # noqa: F401  (fixture discovery)

PAYLOAD = "<img src=x onerror=alert(1)>"
FULL = f"prefix {PAYLOAD} suffix"
ESCAPED = "&lt;img src=x onerror=alert(1)&gt;"


@pytest.fixture()
def xss_client(project_cleanup):
    """A tiny project whose one alert carries an HTML-bearing payload."""
    from fastapi.testclient import TestClient

    from app import db
    from app.main import app
    from app.parsers import AccessRecord, AlertRecord

    db.init_db()
    pid = db.create_project("xss-payload", {})
    project_cleanup.append(pid)
    uri = "/search"
    request = AccessRecord(unique_id="xss-u1", client_ip="9.9.9.9",
                           ts="2026-01-01 00:00:00", method="GET", uri=uri,
                           protocol="HTTP/2.0", status=200, score_in=5)
    alert = AlertRecord(unique_id="xss-u1", rule_id=942100, msg="m",
                        severity="critical", uri=uri, target="ARGS:q",
                        matched_value=PAYLOAD, full_value=FULL, data="d",
                        pl=1, attack_class="attack-sqli")
    db.insert_dataset(pid, [request], [alert])
    return TestClient(app), pid


def _assert_escaped_and_marked(text: str):
    assert "<img src=x" not in text, "raw payload HTML reached the page"
    assert ESCAPED in text, "payload should render HTML-escaped"
    assert text.count("<mark>") == 1, "exactly one match highlight expected"
    assert text.count("</mark>") == 1


def test_request_page_escapes_payload_and_marks_match(xss_client):
    client, pid = xss_client
    r = client.get(f"/p/{pid}/req/xss-u1")
    assert r.status_code == 200
    _assert_escaped_and_marked(r.text)


def test_combo_page_escapes_payload_and_marks_match(xss_client):
    client, pid = xss_client
    r = client.get(f"/p/{pid}/cluster/942100/combo",
                   params={"uri": "/search", "target": "ARGS:q"})
    assert r.status_code == 200
    _assert_escaped_and_marked(r.text)

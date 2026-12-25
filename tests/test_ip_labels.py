"""The source-IP hunt view — analytics only.

Labeling by IP (the 'known-good fast path') is REMOVED: an IP verdict is
total in request-space for that source (wider in practice than any scope
rung) yet was gated the loosest. The hunt view keeps its honest purpose:
seeing where the score mass comes from. Any IP's alerts are judged the
same way as everything else: per match group, per payload, per combo.
"""
from app import analysis


def test_ip_overview_demo(client_with_shared_demo):
    """The tutorial demo traffic all comes from 127.0.0.1."""
    client, pid = client_with_shared_demo
    ips = analysis.ip_overview(pid, threshold=5)
    assert len(ips) == 1
    s = ips[0]
    assert s["ip"] == "127.0.0.1"
    assert s["requests"] == 10000
    assert s["alerts"] == 28313
    assert s["score_mass"] == 126065
    assert s["blocked"] == 4986
    assert s["labels"] == {"unreviewed": 4986, "no-alerts": 5014}


def test_label_ip_route_is_gone(client_with_shared_demo):
    """The known-good-IP fast path is removed — no route accepts it."""
    client, pid = client_with_shared_demo
    r = client.post(f"/p/{pid}/label-ip",
                    data={"ip": "127.0.0.1", "label": "false-positive", "note": "x"},
                    follow_redirects=False)
    assert r.status_code == 404


def test_explore_ips_view_is_analytics_only(client_with_shared_demo):
    """The IP explore view renders its table but offers no verdict shortcut."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/explore?view=ips")
    assert r.status_code == 200
    assert "127.0.0.1" in r.text
    assert "10000" in r.text.replace(",", "")
    assert "label-ip" not in r.text


def test_request_page_has_no_ip_label_form(client_with_shared_demo):
    client, pid = client_with_shared_demo
    import re
    page = client.get(f"/p/{pid}/explore", params={"view": "requests", "score": "ge:171"}).text
    uid = re.search(r'href="/p/%d/req/([A-Za-z0-9_-]+)"' % pid, page).group(1)
    r = client.get(f"/p/{pid}/req/{uid}")
    assert r.status_code == 200
    assert "Score breakdown" in r.text       # positive: the inspector rendered
    assert "label-ip" not in r.text
    assert "Known-good IP" not in r.text

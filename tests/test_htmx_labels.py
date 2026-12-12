"""HTMX in-place labeling: verdict forms must return the re-rendered partial
(HX-Request) instead of a redirect, so the page never reloads and the scroll
position survives. Plain POSTs keep the redirect fallback."""


def test_htmx_label_value_returns_partial(client_with_demo):
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/942100/label-value",
                    data={"value": "union select from users",
                          "label": "false-positive", "note": "owner search"},
                    headers={"HX-Request": "true"})
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    body = r.text
    # the partial is the swapped section: wrapper + refreshed breakdowns
    assert '<div id="cluster-content">' in body
    assert '<span class="badge l-fp">FP 152</span>' in body
    assert not body.lstrip().startswith("<!doctype")   # no full page reload
    # verdicts refreshed in the same swap (labels unlock green / keep gates)
    assert "Sub-splits" in body


def test_htmx_label_combo_returns_partial(client_with_demo):
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/942431/label-combo",
                    data={"uri": "/drupal/index.php/contextual/render",
                          "target": "ARGS:ids[]", "label": "false-positive",
                          "note": "structural"},
                    headers={"HX-Request": "true"})
    assert r.status_code == 200
    assert '<div id="cluster-content">' in r.text
    assert "unrev 388" in r.text        # the other combo untouched in the swap


def test_plain_post_still_redirects(client_with_demo):
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/942100/label-value",
                    data={"value": "union select from users",
                          "label": "false-positive", "note": ""},
                    follow_redirects=False)
    assert r.status_code == 303         # no-JS fallback intact


def test_htmx_request_verdict_returns_partial(client_with_demo):
    client, pid = client_with_demo
    r = client.get(f"/p/{pid}/requests", params={"score": "ge:171"})
    import re
    uid = re.search(r'href="/p/%d/req/([A-Za-z0-9_-]+)"' % pid, r.text).group(1)
    r = client.post(f"/p/{pid}/req/{uid}/label",
                    data={"label": "false-positive", "note": "install wizard"},
                    headers={"HX-Request": "true"})
    assert r.status_code == 200
    assert '<div id="request-content">' in r.text
    assert "CONFIRMED CLEAN" in r.text          # whole-request convenience labeled all alerts


def test_htmx_label_ip_returns_hunt_partial(client_with_demo):
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/label-ip",
                    data={"ip": "127.0.0.1", "label": "false-positive",
                          "note": "local", "threshold": "5"},
                    headers={"HX-Request": "true"})
    assert r.status_code == 200
    assert '<div id="hunt-content">' in r.text
    assert "clean 4986" in r.text          # 4,986 alert-carrying requests confirmed
    assert "no-alerts 5014" in r.text       # requests without alerts stay apart


def test_htmx_label_ip_from_request_page(client_with_demo):
    client, pid = client_with_demo
    r = client.get(f"/p/{pid}/requests", params={"score": "ge:171"})
    import re
    uid = re.search(r'href="/p/%d/req/([A-Za-z0-9_-]+)"' % pid, r.text).group(1)
    r = client.post(f"/p/{pid}/label-ip",
                    data={"ip": "127.0.0.1", "label": "false-positive",
                          "note": "trusted host", "uid": uid,
                          "only_unreviewed": "true"},
                    headers={"HX-Request": "true"})
    assert r.status_code == 200
    assert '<div id="request-content">' in r.text

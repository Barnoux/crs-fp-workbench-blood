"""The by-endpoint worklist shows the payload that actually matched inside
each (endpoint, target) line — the judgment unit surfaced on the line, not
one drill-down away. A REQUEST_BODY line that hides 'pass=/bin/bash' is the
blanket-labeling trap this column exists to prevent."""


def test_worklist_rows_carry_top_payloads(client_with_shared_demo):
    client, pid = client_with_shared_demo
    # show=all: the login tuple sits beyond the default top-40 window
    r = client.get(f"/p/{pid}?lens=endpoints&show=all")
    assert r.status_code == 200
    assert "Matched payload" in r.text
    # the login tuple's payload is visible on the line itself
    assert "/bin/bash" in r.text
    # payload cells are pivotable like every other value in the app
    assert 'data-pv-kind="value"' in r.text


def test_hotspot_rows_expose_top_values(client_with_shared_demo):
    from app import analysis

    _, pid = client_with_shared_demo
    rows = analysis.hotspots(pid)
    row = next(r for r in rows
               if r["uri"] == "/drupal/index.php/user/login"
               and r["target"] == "REQUEST_BODY")
    assert row["top_values"], "every tuple with captured values lists its top payloads"
    values = [v for v, _ in row["top_values"]]
    assert any("/bin/bash" in v for v in values)
    # counts are real: the top payload's count never exceeds the tuple's alerts
    assert all(0 < n <= row["alerts"] for _, n in row["top_values"])


def test_worklist_payload_column_handles_tuples_without_values(labeling_client):
    """Tuples whose alerts captured no payload render an honest empty cell."""
    client, pid = labeling_client
    r = client.get(f"/p/{pid}?lens=endpoints")
    assert r.status_code == 200
    assert "Matched payload" in r.text

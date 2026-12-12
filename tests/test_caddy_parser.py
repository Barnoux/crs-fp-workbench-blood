"""Caddy/Coraza log ingestion (CRS 4.x under Caddy).

The Caddy access log is JSON with no request id and no score column; the WAF
alerts live in the same file (logger http.handlers.waf). These tests pin:

- format detection (plain JSON, tls-noise-tolerant — gz is NOT supported)
- the time-window join of Coraza transactions to access entries (HTTP/2
  overlap: one window claimed by at most one transaction)
- match expansion: Coraza deduplicates one rule's multiple matches into a
  single line with [data_match_N] pairs — every match scores, so every
  match becomes its own alert
- emergency-severity custom monitor rules contribute 0 points
- verification against the rule 980170 correlation report
- unjoinable transactions (log rotation gap) become synthesized requests,
  never dropped and never mis-joined
- app scoping: a Caddy file can carry several apps (per-site loggers
  http.log.access.<name>); ingest_caddy(host=...) keeps one app — other
  apps' requests are excluded and their WAF transactions are attributed
  away via the "WAF rule violation detected" unique_id->hostname entry or
  the cross-app join
"""
import json
import re
import os

import pytest
from conftest import demo_texts

CDIR = os.path.join(os.path.dirname(__file__), "..", "..", "caddy")
PLAIN = os.path.join(CDIR, "caddy.log")
ERRLOG = os.path.join(CDIR, "caddy-error.log")


# ------------------------------------------------------------- inline sample

def _access(ts, dur, uri, ip="9.9.9.9", status=200, method="GET"):
    return json.dumps({
        "level": "info", "ts": ts, "logger": "http.log.access",
        "msg": "handled request",
        "request": {"remote_ip": ip, "client_ip": ip, "proto": "HTTP/2.0",
                    "method": method, "host": "vault.example", "uri": uri,
                    "headers": {"User-Agent": ["test/1.0"]}},
        "duration": dur, "status": status,
    })


def _waf(ts, uid, rid, sev, msg="custom event", data="", uri="/api/x",
         client="9.9.9.9", extra=""):
    return json.dumps({
        "level": "error", "ts": ts, "logger": "http.handlers.waf",
        "msg": f'[client "{client}"] Coraza: Warning. {msg} '
               f'[file "/opt/coraza/rules.d/X.conf"] [line "1"] [id "{rid}"] '
               f'[msg "{msg}"] [data "{data}"] [severity "{sev}"] '
               f'[tag "attack-sqli"] [tag "paranoia-level/1"] '
               f'[uri "{uri}"] [unique_id "{uid}"]{extra}',
    })


def test_inline_join_keeps_custom_rules_at_zero_points():
    """Custom (900-series) rules are kept at ingest — the coverage views need
    them — but their 'emergency' severity contributes 0 score points, so
    they never affect blocking or the 980170 verification."""
    from app.parsers import ingest

    text = "\n".join([
        _access(1000.0, 0.10, "/api/ciphers/abc"),          # carries the alerts
        _access(2000.0, 0.05, "/other"),                     # clean request
        _waf(999.95, "txA", "1007", "emergency"),            # custom rule: KEPT
        _waf(999.96, "txA", "942420", "warning",
             msg="SQL chars (cookies)", data="Matched Data: ==|/ found within "
                 "ARGS:json.x: 2.abc==|/def"),
        _waf(999.97, "txA", "980170", "emergency",
             msg="Anomaly Scores: (Inbound Scores: blocking=3, detection=3, "
                 "per_pl=0-0-3-0, threshold=5) - (Outbound Scores: blocking=0, "
                 "detection=0, per_pl=0-0-0-0, threshold=5)"),
    ])
    res = ingest(text, "")
    assert len(res.requests) == 2
    assert [a.rule_id for a in res.alerts] == [1007, 942420]  # custom kept
    assert all(a.unique_id == "txA" for a in res.alerts)
    rec = next(r for r in res.requests if r.unique_id == "txA")
    assert rec.score_in == 3
    assert res.verified_requests == 1
    assert res.mismatch_uids == []
    # the clean request: synthesized id, score 0
    clean = next(r for r in res.requests if r.unique_id != "txA")
    assert clean.score_in == 0


def test_inline_custom_only_transactions_are_kept():
    """A transaction whose only alerts are custom/local-conf rules is real
    activity: the alert is stored (0 points, never blocks) and joins its
    access entry; without one a request is synthesized for it."""
    from app.parsers import ingest

    text = "\n".join([
        _access(1000.0, 0.10, "/api/ciphers/abc"),
        _waf(999.95, "txC", "1007", "emergency", client="9.9.9.9"),
        _waf(4999.9, "txD", "1006", "emergency", client="8.8.8.8"),  # no access entry
    ])
    res = ingest(text, "")
    assert [a.rule_id for a in res.alerts] == [1007, 1006]
    assert all(a.severity == "emergency" for a in res.alerts)
    assert len(res.requests) == 2
    by_uid = {r.unique_id: r for r in res.requests}
    assert by_uid["txC"].score_in == 0               # joins the real access entry
    synth = next(r for r in res.requests if r.unique_id != "txC")
    assert synth.unique_id == "txD"                 # synthesized, 0 score
    assert synth.score_in == 0


def test_inline_match_expansion_scores_every_match():
    from app.parsers import ingest

    # 932236 with 2 extra matches: 3 x critical(5) = 15
    text = "\n".join([
        _access(1000.0, 0.10, "/?cmd=cat&patch=/etc/passwd"),
        _waf(999.96, "txB", "932236", "critical",
             msg="Unix Command Injection", uri="/?cmd=cat&patch=/etc/passwd",
             data="Matched Data: patch found within ARGS_NAMES:patch: patch",
             extra='[msg_match_1 "Unix Command Injection"] '
                   '[data_match_1 "Matched Data: cat found within ARGS:cmd: cat"]'
                   '[msg_match_2 "Unix Command Injection"] '
                   '[data_match_2 "Matched Data: /etc/passwd found within '
                   'ARGS:patch: /etc/passwd"]'),
        _waf(999.97, "txB", "980170", "emergency",
             msg="Inbound Scores: blocking=15, detection=15"),
    ])
    res = ingest(text, "")
    matches = [a for a in res.alerts if a.rule_id == 932236]
    assert len(matches) == 3
    targets = {a.target for a in matches}
    assert targets == {"ARGS_NAMES:patch", "ARGS:cmd", "ARGS:patch"}
    rec = next(r for r in res.requests if r.unique_id == "txB")
    assert rec.score_in == 15            # 980170-verified
    assert sum(a.points for a in matches) == 15


def test_inline_unjoined_alert_becomes_synthesized_request():
    from app.parsers import ingest

    text = "\n".join([
        _access(1000.0, 0.01, "/early", ip="1.1.1.1"),
        _waf(5000.0, "orphan", "942420", "warning", client="1.1.1.1"),
    ])
    res = ingest(text, "")
    assert len(res.requests) == 2
    orph = next(r for r in res.requests if r.unique_id == "orphan")
    assert orph.uri == "/api/x" and orph.score_in == 3
    # nothing mis-joined onto the early request
    early = next(r for r in res.requests if r.uri == "/early")
    assert early.score_in == 0 and early.unique_id.startswith("cdy-")


def test_is_caddy_log_detects_json_with_logger():
    from app.parsers import is_caddy_log

    assert is_caddy_log(_access(1.0, 0.1, "/x") + "\n")
    assert is_caddy_log('{"level":"info","ts":1.0,"logger":"tls","msg":"noise"}\n' * 10 +
                        _access(1.0, 0.1, "/x") + "\n")
    assert not is_caddy_log('127.0.0.1 - - [x] "GET / HTTP/1.1" 200\n')
    assert not is_caddy_log('[Mon] [security2] ModSecurity: Warning. x [id "1"]\n')


def test_ingest_dispatches_on_format(pid):
    """A netnea pair parses via the netnea path; caddy text via the caddy
    path — the dispatcher must never mix them."""
    from app.parsers import ingest, is_caddy_log

    caddy_text = _access(1000.0, 0.10, "/api/x") + "\n"
    res = ingest(caddy_text, "")
    assert res.requests and res.requests[0].unique_id.startswith("cdy-")

    access, error = demo_texts()
    assert not is_caddy_log(access) and not is_caddy_log(error)
    res = ingest(access[:200000], error[:200000])
    assert res.requests, "netnea pair must still parse through the old path"


# --------------------------------------------------------- app scoping

def _violation(ts, uid, hostname, client="9.9.9.9", uri="/api/x"):
    return json.dumps({
        "level": "error", "ts": ts, "logger": "http.handlers.waf",
        "msg": "WAF rule violation detected", "hostname": hostname,
        "uri": uri, "client_ip": client, "unique_id": uid,
    })


def _site_access(logger, ts, dur, uri, host, ip="9.9.9.9"):
    line = json.loads(_access(ts, dur, uri, ip=ip))
    line["logger"] = logger
    line["request"]["host"] = host
    return json.dumps(line)


def test_per_site_access_loggers_are_parsed():
    """Caddy names per-site access loggers http.log.access.<name> — those
    entries are real requests and must not be skipped."""
    from app.parsers import ingest

    text = "\n".join([
        _site_access("http.log.access.vaultwarden", 1000.0, 0.1, "/api/x",
                     "vault.example:443"),
        _site_access("http.log.access.fizzy", 2000.0, 0.1, "/fizz",
                     "fizz.example:8443"),
    ])
    res = ingest(text, "")
    assert len(res.requests) == 2
    assert {r.uri for r in res.requests} == {"/api/x", "/fizz"}


def test_caddy_apps_lists_hosts_busiest_first():
    from app.parsers import caddy_apps

    text = "\n".join([
        _site_access("http.log.access.a", 1000.0, 0.1, "/1", "a.example"),
        _site_access("http.log.access.b", 2000.0, 0.1, "/2", "b.example"),
        _site_access("http.log.access.b", 3000.0, 0.1, "/3", "b.example"),
    ])
    assert caddy_apps([text]) == [("b.example", 2), ("a.example", 1)]


def test_scoping_keeps_one_app_and_attributes_the_rest():
    """One project, one app: other apps' requests are excluded, their WAF
    transactions are dropped — attributed by the violation entry (blocked)
    or by the cross-app join (warning-only). Unattributable transactions
    stay (synthesized), never silently dropped."""
    from app.parsers import ingest_caddy

    text = "\n".join([
        # app A: a request carrying two transactions' alerts
        _site_access("http.log.access.a", 1000.0, 0.10, "/api/ciphers/abc",
                     "a.example", ip="9.9.9.9"),
        _waf(999.95, "txA", "942420", "warning", client="9.9.9.9"),
        # app B: one blocked transaction (violation entry names B)
        _site_access("http.log.access.b", 2000.0, 0.10, "/fizz",
                     "b.example", ip="7.7.7.7"),
        _waf(1999.95, "txB", "942431", "warning", client="7.7.7.7"),
        _violation(2000.0, "txB", "b.example"),
        # app B: one warning-only transaction, attributable only by the join
        _site_access("http.log.access.b", 3000.0, 0.10, "/fizz2",
                     "b.example", ip="7.7.7.7"),
        _waf(2999.95, "txC", "942436", "warning", client="7.7.7.7"),
        # no access entry at all and no violation: unattributable, kept
        _waf(9999.0, "txD", "932240", "warning", client="7.7.7.7"),
    ])
    res = ingest_caddy([text], "a.example")
    s = res.verification_summary
    assert s["filtered_requests"] == 2      # b.example's two requests
    assert s["filtered_waf"] == 2            # txB (violation) + txC (join)
    assert {r.uri for r in res.requests} == {"/api/ciphers/abc", "/api/x"}
    assert {a.unique_id for a in res.alerts} == {"txA", "txD"}
    assert s["unjoined"] == 1                # txD: synthesized, kept visible


def test_scoping_single_app_changes_nothing():
    """Scoping to the only app present must not distort the ingest."""
    from app.parsers import ingest_caddy

    text = "\n".join([
        _access(1000.0, 0.10, "/api/ciphers/abc"),
        _waf(999.95, "txA", "942420", "warning"),
    ])
    scoped = ingest_caddy([text], "vault.example")
    unscoped = ingest_caddy([text])
    assert len(scoped.requests) == len(unscoped.requests) == 1
    assert len(scoped.alerts) == len(unscoped.alerts)
    assert scoped.verification_summary["filtered_requests"] == 0
    assert scoped.verification_summary["filtered_waf"] == 0


def test_waf_handler_noise_is_skipped_not_misparsed():
    """The WAF logger also emits housekeeping lines: structured violation
    entries without a unique_id, and plugin warnings ('unclosed quotes in
    action line'). None of them is an alert or an attribution signal —
    they count as skipped, exactly like the tls/system loggers."""
    from app.parsers import ingest

    text = "\n".join([
        _access(1000.0, 0.10, "/api/x"),
        _violation(1000.0, "", "a.example"),          # no unique_id
        json.dumps({"level": "warn", "ts": 1000.0,
                    "logger": "http.handlers.waf",
                    "msg": "unclosed quotes in action line",
                    "actions": "id:'200003',phase:2,t:none,log,deny"}),
        "plain-text noise line",                      # not JSON at all
        '{"level": broken json',                      # malformed JSON
    ])
    res = ingest(text, "")
    assert len(res.requests) == 1 and not res.alerts
    assert res.skipped_access == 3


# ------------------------------------------------------- real-log integration

@pytest.mark.skipif(not (os.path.exists(PLAIN) and os.path.exists(ERRLOG)),
                    reason="real caddy logs not present")
class TestRealCaddyLogs:
    @pytest.fixture(scope="class")
    def texts(self):
        with open(PLAIN) as f:
            plain = f.read()
        with open(ERRLOG) as f:
            errlog = f.read()
        return [plain, errlog]

    @pytest.fixture(scope="class")
    def res(self, texts):
        from app.parsers import ingest_caddy

        return ingest_caddy(texts)

    def test_totals(self, res):
        assert len(res.requests) == 8234  # 8175 access + 59 synthesized
        assert len(res.alerts) == 1133    # 871 CRS + 262 custom (900-series)
        assert len(res.mismatch_uids) == 8   # interrupted multipart txns
        assert res.verified_requests == 385

    def test_blocked_at_five_matches_blocking_events(self, res):
        blocked = [r for r in res.requests if (r.score_in or 0) >= 5]
        assert len(blocked) == 353

    def test_custom_rules_kept_but_never_block(self, res):
        """Custom rules are KEPT (coverage views) — 0 points, never blocking."""
        from app.parsers import is_custom_rule
        custom = [a for a in res.alerts if is_custom_rule(a.rule_id)]
        assert len(custom) == 262
        assert all(a.severity == "emergency" for a in custom)
        assert all(a.points == 0 for a in custom)
        assert res.skipped_access >= 8000       # tls/system lines ignored

    def test_mass_consistency_outside_mismatches(self, res):
        """The mass identity holds for every transaction except the 8 the
        verification itself flags (interrupted multipart transactions whose
        980170 blocking score outruns the alerts logged)."""
        from app.parsers import is_custom_rule
        bad = set(res.mismatch_uids)
        mass_req = sum(r.score_in or 0 for r in res.requests
                       if r.unique_id not in bad)
        mass_alert = sum(a.points for a in res.alerts
                         if not is_custom_rule(a.rule_id) and a.unique_id not in bad)
        assert mass_req == mass_alert

    def test_rule_coverage(self, res):
        """CRS analysis only ever sees the CRS range; the analyst's own
        900-series ids appear in the dataset but not in CRS views."""
        from app.parsers import is_custom_rule
        rules = {a.rule_id for a in res.alerts if not is_custom_rule(a.rule_id)}
        assert {942420, 942431, 942460, 941120, 930120, 932236} <= rules
        assert all(r >= 900000 for r in rules)  # CRS range only
        assert 980170 not in rules and 949110 not in rules
        customs = {a.rule_id for a in res.alerts if is_custom_rule(a.rule_id)}
        assert customs and all(r < 900000 for r in customs)

    def test_apps_found_and_scoping(self, texts):
        """The real logs carry two apps; a project scoped to one keeps its
        traffic and attributes the other app's transactions away."""
        from app.parsers import caddy_apps, ingest_caddy

        apps = caddy_apps(texts)
        assert [h for h, _ in apps] == ["vaultwarden.one4all.icu",
                                        "fizzy.one4all.icu"]
        vw = ingest_caddy(texts, "vaultwarden.one4all.icu").verification_summary
        assert vw["requests"] == 7536 and vw["alerts"] == 1030
        assert vw["filtered_requests"] == 696 and vw["filtered_waf"] == 104
        assert vw["unjoined"] == 57
        fz = ingest_caddy(texts, "fizzy.one4all.icu").verification_summary
        assert fz["requests"] == 714 and fz["alerts"] == 149
        assert fz["filtered_requests"] == 7479 and fz["filtered_waf"] == 494
        assert fz["mismatches"] == 0


@pytest.mark.skipif(not (os.path.exists(PLAIN) and os.path.exists(ERRLOG)),
                    reason="real caddy logs not present")
class TestRealUploadEndToEnd:
    """Upload the real logs through /projects/create like the browser does;
    two apps are present, so the picker step scopes the project to one."""

    def _files(self):
        with open(PLAIN, "rb") as f:
            plain_bytes = f.read()
        with open(ERRLOG, "rb") as f:
            errlog_bytes = f.read()
        return [("access_log", ("caddy.log", plain_bytes, "application/json")),
                ("error_log", ("caddy-error.log", errlog_bytes, "application/json"))]

    def test_upload_and_browse(self):
        from fastapi.testclient import TestClient

        from app.main import app

        client = TestClient(app)
        r = client.post("/projects/create",
                        data={"name": "vaultwarden (caddy, coraza, CRS 4.18)"},
                        files=self._files(), follow_redirects=False)
        # two apps in the log: the picker asks which one the project covers
        assert r.status_code == 200 and "Which app" in r.text
        assert "vaultwarden.one4all.icu" in r.text
        assert "fizzy.one4all.icu" in r.text
        token = re.search(r'name="token" value="([^"]+)"', r.text).group(1)

        r = client.post("/projects/create-caddy",
                        data={"token": token, "name": "",
                              "app_host": "vaultwarden.one4all.icu"},
                        follow_redirects=False)
        assert r.status_code == 303
        pid = int(r.headers["location"].rsplit("/", 1)[-1])

        # dashboard renders with the verification summary stored on the project
        from app import db as adb

        verify = adb.get_project(pid)["verify"]
        assert verify["requests"] == 7536
        assert verify["app_host"] == "vaultwarden.one4all.icu"
        assert verify["filtered_requests"] == 696
        assert verify["filtered_waf"] == 104
        assert verify["mismatches"] == 8
        assert verify["independent_checked"] == 281
        r = client.get(f"/p/{pid}")
        assert r.status_code == 200 and "App scope" in r.text

        # the stash was one-shot: replaying the token fails cleanly
        r = client.post("/projects/create-caddy",
                        data={"token": token, "name": "x",
                              "app_host": "vaultwarden.one4all.icu"},
                        follow_redirects=False)
        assert r.status_code == 410

        # cluster details (CRS rules; custom-rule clusters no longer exist)
        for rid in ("942420", "942431", "932236"):
            assert client.get(f"/p/{pid}/cluster/{rid}").status_code == 200

        # the blocked attack request: inspector shows its alerts
        r = client.get(f"/p/{pid}/requests", params={"score": "ge:25"})
        row = next(tr for tr in re.findall(r"<tr>(.*?)</tr>", r.text, re.S)
                   if "cmd=cat" in tr)
        m = re.search(r'href="/p/%d/req/([A-Za-z0-9_-]+)"' % pid, row)
        assert m, "no request link on the cmd=cat row"
        r = client.get(f"/p/{pid}/req/{m.group(1)}")
        assert r.status_code == 200 and "cmd=cat" in r.text

        # hunt views
        for view in ("ips", "duplicates", "outliers"):
            assert client.get(f"/p/{pid}/hunt", params={"view": view}).status_code == 200

    def test_single_app_upload_skips_the_picker(self):
        from fastapi.testclient import TestClient

        from app.main import app

        with open(PLAIN, "rb") as f:
            plain_bytes = f.read()
        client = TestClient(app)
        r = client.post("/projects/create",
                        data={"name": "vw-only"},
                        files=[("access_log", ("caddy.log", plain_bytes,
                                               "application/json"))],
                        follow_redirects=False)
        assert r.status_code == 303          # one app: straight to the project

    def test_gz_uploads_are_rejected_not_decompressed(self):
        """Caddy JSON logs arrive as plain files: gzipped bytes are garbage,
        not a format we silently unpack."""
        import gzip

        from fastapi.testclient import TestClient

        from app.main import app

        gz_bytes = gzip.compress(
            ('{"level":"info","ts":1.0,"logger":"http.log.access","msg":"x"}\n'
             ).encode())
        client = TestClient(app)
        r = client.post("/projects/create",
                        data={"name": "gz"},
                        files=[("access_log", ("caddy.log.gz", gz_bytes,
                                                "application/gzip"))],
                        follow_redirects=False)
        assert r.status_code == 400 and "No requests could be parsed" in r.text


def test_uri_pattern_collapses_endpoint_noise(pid):
    """Sub-splits group by endpoint pattern: query strings stripped, uuid /
    long-token path segments collapsed — so a REST API is readable rows
    instead of one row per request. Numeric segments (Drupal /node/8) stay."""
    from app.analysis import uri_pattern

    assert uri_pattern("/api/ciphers/2f0daa45-8425-4401-a670-61ca5cabf177") \
        == "/api/ciphers/{id}"
    assert uri_pattern("/notifications/hub?access_token=eyJhbGci.eyJ.SflKx") \
        == "/notifications/hub"
    assert uri_pattern("/admin/diagnostics/http?code=403") == "/admin/diagnostics/http"
    assert uri_pattern("/drupal/index.php/node/8") == "/drupal/index.php/node/8"
    assert uri_pattern("/drupal/index.php/search/node") == "/drupal/index.php/search/node"


def test_pattern_combo_labels_whole_group(client_with_demo):
    """Labeling a patterned sub-split row (uuid collapsed, query stripped)
    labels every request of the group — and the demo's literal rows still
    label exactly as before."""
    import uuid as _uuid

    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    uids = [f"c-{i}" for i in range(3)]
    requests = [AccessRecord(unique_id=u, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                              method="POST", uri=f"/api/ciphers/{_uuid.uuid4()}",
                              protocol="HTTP/2.0", status=200, score_in=5)
                for u in uids]
    alerts = [AlertRecord(unique_id=u, rule_id=942460, msg="m", severity="critical",
                          uri=r.uri, target="ARGS:json.login.password",
                          matched_value="==|/", full_value="==|/abc", data="d",
                          pl=3, attack_class="attack-sqli")
              for u, r in zip(uids, requests)]
    db.insert_dataset(pid, requests, alerts)

    d = analysis.cluster_detail(pid, 942460)
    row = next(c for c in d["combos"] if c["uri"] == "/api/ciphers/{id}")
    assert row["count"] == 3                       # three uuids, one row
    assert d["n_exact_combos"] == 3                # ladder sees the real cost

    # labeling through the pattern selects all three uuid requests
    alerts = analysis.alerts_for_combo(pid, 942460, "/api/ciphers/{id}",
                                       "ARGS:json.login.password")
    assert len(alerts) == 3


def test_pattern_combo_never_overwrites_existing_verdict(client_with_demo):
    """A pattern row is a broad brush: labeling it as FP must fill only the
    UNREVIEWED alerts. A true positive already judged on one request of the
    group survives — the pattern can never silently hide a TP in the id."""
    import uuid as _uuid

    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    uids = [f"tp-{i}" for i in range(3)]
    requests = [AccessRecord(unique_id=u, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                              method="POST", uri=f"/api/ciphers/{_uuid.uuid4()}",
                              protocol="HTTP/2.0", status=200, score_in=5)
                for u in uids]
    alerts = [AlertRecord(unique_id=u, rule_id=942460, msg="m", severity="critical",
                          uri=r.uri, target="ARGS:json.login.password",
                          matched_value="==|/", full_value="==|/abc", data="d",
                          pl=3, attack_class="attack-sqli")
              for u, r in zip(uids, requests)]
    db.insert_dataset(pid, requests, alerts)

    # a human reviewed the middle request and judged it a true attack
    tp_row = next(a for a in db.alerts_iter(pid, 942460) if a["unique_id"] == uids[1])
    db.bulk_set_alert_label(pid, [tp_row["id"]], "true-positive", "real injection")

    # labeling the whole pattern row as FP must not touch that judgment
    r = client.post(f"/p/{pid}/cluster/942460/label-combo",
                    data={"uri": "/api/ciphers/{id}",
                          "target": "ARGS:json.login.password",
                          "label": "false-positive", "note": "app noise"},
                   follow_redirects=False)
    assert r.status_code == 303

    labels = {a["unique_id"]: a["label"] for a in
              analysis.alerts_for_combo(pid, 942460, "/api/ciphers/{id}",
                                        "ARGS:json.login.password")}
    assert labels[uids[0]] == "false-positive"
    assert labels[uids[1]] == "true-positive"    # the TP in the id survives
    assert labels[uids[2]] == "false-positive"

    # the cluster page shows the row breakdown honestly: 2 FP + 1 TP + uri count
    page = client.get(f"/p/{pid}/cluster/942460").text
    assert "/api/ciphers/{id}" in page
    assert "· 3 URIs" in page                    # coverage badge, not hidden ids
    assert 'class="badge l-tp"' in page          # TP badge visible in the row

    # clearing the pattern verdict also spares judged alerts (lab=None path)
    r = client.post(f"/p/{pid}/cluster/942460/label-combo",
                    data={"uri": "/api/ciphers/{id}",
                          "target": "ARGS:json.login.password",
                          "label": "unreviewed"},
                   follow_redirects=False)
    assert r.status_code == 303
    labels = {a["unique_id"]: a["label"] for a in
              analysis.alerts_for_combo(pid, 942460, "/api/ciphers/{id}",
                                        "ARGS:json.login.password")}
    assert labels[uids[0]] is None
    assert labels[uids[1]] == "true-positive"    # still intact after the clear


def test_combo_drilldown_shows_payloads_behind_pattern(client_with_demo):
    """The {id} collapse must not hide payloads: the combo drill-down shows
    every alert with its literal URI, matched payload and request link."""
    import uuid as _uuid

    from app import db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    uids = [f"dd-{i}" for i in range(3)]
    uris = [f"/api/ciphers/{_uuid.uuid4()}" for _ in range(3)]
    requests = [AccessRecord(unique_id=u, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                             method="POST", uri=r, protocol="HTTP/2.0",
                             status=200, score_in=5)
                for u, r in zip(uids, uris)]
    alerts = [AlertRecord(unique_id=u, rule_id=942460, msg="m", severity="critical",
                          uri=r, target="ARGS:json.login.password",
                          matched_value="==|/", full_value="==|/abc", data="d",
                          pl=3, attack_class="attack-sqli")
              for u, r in zip(uids, uris)]
    db.insert_dataset(pid, requests, alerts)

    r = client.get(f"/p/{pid}/cluster/942460/combo",
                   params={"uri": "/api/ciphers/{id}",
                           "target": "ARGS:json.login.password"})
    assert r.status_code == 200
    page = r.text
    for uri in uris:                            # literal URIs visible again
        assert uri in page
    assert "<mark>==|/</mark>abc" in page       # the payload, match highlighted
    for u in uids:                              # drill further into each request
        assert f"/p/{pid}/req/{u}" in page
    assert "pattern row" in page                # explains the collapse
    assert f"/p/{pid}/cluster/942460" in page    # back link

    # unknown combo 404s instead of rendering an empty table
    r = client.get(f"/p/{pid}/cluster/942460/combo",
                   params={"uri": "/api/nope/{id}", "target": "ARGS:x"})
    assert r.status_code == 404


def test_label_combo_with_empty_target(client_with_demo):
    """Chain/anomaly rules (942430/942431) fire with no target variable — the
    combo row has an empty target. FastAPI rejects required Form fields that
    arrive as empty strings (422), which made these rows impossible to label."""
    from app import db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    requests = [AccessRecord(unique_id=f"et-{i}", client_ip="9.9.9.9",
                             ts="2026-01-01 00:00:00", method="GET",
                             uri="/notifications/hub", protocol="HTTP/2.0",
                             status=200, score_in=5) for i in range(2)]
    alerts = [AlertRecord(unique_id=f"et-{i}", rule_id=942431, msg="m",
                           severity="critical", uri="/notifications/hub", target="",
                           matched_value=None, full_value=None, data="d",
                           pl=3, attack_class="attack-sqli") for i in range(2)]
    db.insert_dataset(pid, requests, alerts)

    r = client.post(f"/p/{pid}/cluster/942431/label-combo",
                    data={"uri": "/notifications/hub", "target": "",
                          "label": "false-positive", "note": "hub noise"},
                   follow_redirects=False)
    assert r.status_code == 303
    labels = {a["unique_id"]: a["label"] for a in db.alerts_iter(pid, 942431)
              if a["unique_id"].startswith("et-")}
    assert labels == {"et-0": "false-positive", "et-1": "false-positive"}

    # same trap on the request page: match-group labeling with an empty target
    db.bulk_set_alert_label(pid, [a["id"] for a in db.alerts_iter(pid, 942431)
                                  if a["unique_id"] == "et-0"], None, None)
    r = client.post(f"/p/{pid}/req/et-0/label-group",
                    data={"rule_id": "942431", "target": "",
                          "matched_value": "", "full_value": "",
                          "label": "false-positive"},
                   follow_redirects=False)
    assert r.status_code == 303
    assert next(a["label"] for a in db.alerts_iter(pid, 942431)
                if a["unique_id"] == "et-0") == "false-positive"

    # and the rendered row explains the empty target instead of a blank cell
    page = client.get(f"/p/{pid}/cluster/942431").text
    assert "(no variable)" in page


def test_bare_matched_data_recovers_target_from_query():
    """Coraza sometimes logs "Matched Data: <frag>" without the "found within
    <var>: <value>" clause (seen on 942430/942431 against Vaultwarden's hub).
    When the fragment sits inside a query param's value, the target is
    recovered from the URI — the same join the engine makes in the verbose
    format. Unlocatable fragments honestly stay targetless."""
    from app.parsers import ingest

    uri = "/notifications/hub?access_token=eyJ0eXAi.98-aSdiCG-ArdJfGKn1wORMZ.x9"
    text = "\n".join([
        _access(1000.0, 0.10, uri),
        _waf(999.96, "txA", "942431", "warning",
             msg="Restricted SQL Character Anomaly Detection (args): "
                 "# of special characters exceeded (6)",
             data="Matched Data: -aSdiCG-ArdJfGKn1wORMZ", uri=uri),
        _waf(999.97, "txB", "942431", "warning",
             msg="Restricted SQL Character Anomaly Detection (args): "
                 "# of special characters exceeded (6)",
             data="Matched Data: -totally-elsewhere",
             uri="/notifications/hub?access_token=eyJ0eXAi.other.x9"),
        # Coraza truncates [data] at a fixed byte limit, cutting the verbose
        # clause mid-sentence (real tails seen: " found withi", " found wi",
        # " found ", " found within ARGS:acces")
        _waf(999.98, "txC", "942431", "warning",
             msg="Restricted SQL Character Anomaly Detection (args): "
                 "# of special characters exceeded (6)",
             data="Matched Data: -aSdiCG-ArdJfGKn1wORMZ found withi", uri=uri),
    ])
    res = ingest(text, "")
    a, b, c = sorted(res.alerts, key=lambda x: x.unique_id)  # txA, txB, txC
    assert a.target == "ARGS:access_token"                    # recovered
    assert a.matched_value == "-aSdiCG-ArdJfGKn1wORMZ"
    assert a.full_value == "eyJ0eXAi.98-aSdiCG-ArdJfGKn1wORMZ.x9"
    assert a.data == "Matched Data: -aSdiCG-ArdJfGKn1wORMZ"   # provenance kept
    assert b.target == ""                                     # unlocatable: honest
    assert b.matched_value == "-totally-elsewhere"
    assert b.full_value is None
    assert c.target == "ARGS:access_token"                   # truncated clause stripped
    assert c.matched_value == "-aSdiCG-ArdJfGKn1wORMZ"
    assert c.full_value == "eyJ0eXAi.98-aSdiCG-ArdJfGKn1wORMZ.x9"
    assert c.data.endswith(" found withi")                   # raw stays truncated


def test_raw_logdata_kept_as_evidence(client_with_demo):
    """Rules that log their matched value directly (no "Matched Data:" prefix,
    no VAR=value format) — e.g. 920230 logs the decoded value:
    [data "%Y-%m-%d %H:%M:%S.%3f"] — must surface as match evidence, or the
    analyst has nothing to decide on. Genuinely empty data stays empty."""
    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord, ingest

    client, pid = client_with_demo
    text = "\n".join([
        _access(1000.0, 0.10, "/admin/config", method="POST"),
        _waf(999.96, "txA", "920230", "warning", msg="Multiple URL Encoding Detected",
             data="%Y-%m-%d %H:%M:%S.%3f", uri="/admin/config"),
        _waf(999.97, "txB", "920320", "notice", msg="Missing User Agent Header",
             data="", uri="/"),
    ])
    res = ingest(text, "")
    a, b = sorted(res.alerts, key=lambda x: x.unique_id)
    assert a.rule_id == 920230
    assert a.target == ""                          # request-level, honest
    assert a.matched_value == "%Y-%m-%d %H:%M:%S.%3f"   # evidence surfaced
    assert a.full_value is None
    assert b.matched_value is None                 # nothing there, honestly

    # the cluster page's payload hunt shows the value to decide on
    from app import db
    from app.parsers import AccessRecord, AlertRecord
    db.insert_dataset(pid, [AccessRecord(unique_id="cfg", client_ip="9.9.9.9",
                                         ts="2026-01-01 00:00:00", method="POST",
                                         uri="/admin/config", protocol="HTTP/2.0",
                                         status=200, score_in=3)],
                      [AlertRecord(unique_id="cfg", rule_id=920230,
                                   msg="Multiple URL Encoding Detected", severity="warning",
                                   uri="/admin/config", target="",
                                   matched_value="%Y-%m-%d %H:%M:%S.%3f", full_value=None,
                                   data="%Y-%m-%d %H:%M:%S.%3f", pl=2,
                                   attack_class="attack-protocol")])
    d = analysis.cluster_detail(pid, 920230)
    assert any(p["value"] == "%Y-%m-%d %H:%M:%S.%3f" for p in d["payloads"])


def test_custom_rules_flagged_and_hotspots_coverage(client_with_demo):
    """The 900-series rules are kept at ingest, flagged custom, excluded from
    CRS views, and shown as coverage on the hotspots worklist: a tuple the
    analyst's rule already fires on is 'covered', the rest is new work."""
    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    # one vault endpoint: CRS noise on a param + the analyst's own monitor rule
    reqs = [AccessRecord(unique_id=u, client_ip="9.9.9.9", ts="2026-01-01 00:00:00",
                         method="PUT", uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                         protocol="HTTP/2.0", status=200, score_in=5)
            for u in ("cr-0", "cr-1")]
    crs = [AlertRecord(unique_id=u, rule_id=942460, msg="m", severity="critical",
                       uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                       target="ARGS:json.login.password", matched_value="==|/",
                       full_value="==|/abc", data="d", pl=3, attack_class="attack-sqli")
           for u in ("cr-0", "cr-1")]
    customs = [AlertRecord(unique_id=u, rule_id=1007, msg="User is modifying a element in the vault.",
                           severity="emergency", uri=r.uri, target="",
                           matched_value=None, full_value=None, data="",
                           tags=[], pl=None, attack_class=None)
               for u, r in zip(("cr-0", "cr-1"), reqs)]
    # a second endpoint with CRS noise but NO covering custom rule
    crs.append(AlertRecord(unique_id="cr-2", rule_id=942460, msg="m", severity="critical",
                           uri="/api/other", target="ARGS:json.notes",
                           matched_value=None, full_value=None, data="d",
                           pl=3, attack_class="attack-sqli"))
    reqs.append(AccessRecord(unique_id="cr-2", client_ip="9.9.9.9", ts="2026-01-01 00:00:01",
                             method="POST", uri="/api/other", protocol="HTTP/2.0",
                             status=200, score_in=5))
    db.insert_dataset(pid, reqs, crs + customs)

    # custom rule visible on its own page, with the CRS-still-fires truth
    rules = analysis.custom_rules(pid)
    r1007 = next(r for r in rules if r["rule_id"] == 1007)
    assert r1007["alerts"] == 2 and r1007["reqs"] == 2
    ep = next(e for e in r1007["endpoints"] if e["endpoint"] == "/api/ciphers/{id}")
    assert ep["crs_alerts"] == 2            # the rule fires but silences nothing

    # clusters are CRS-only: the custom rule never appears there
    assert all(c["rule_id"] >= 900000 for c in analysis.clusters(pid))

    # hotspots: covered vs not covered, ranked by mass
    rows = analysis.hotspots(pid)
    covered = [r for r in rows if r["target"] == "ARGS:json.login.password"]
    assert covered and covered[0]["covered_by"] == [1007]
    uncovered = [r for r in rows if r["uri"] == "/api/other"]
    assert uncovered and uncovered[0]["covered_by"] == []

    # and the pages render the badges (top-40 window: not all tuples shown)
    page = client.get(f"/p/{pid}/hotspots").text
    assert "not covered" in page and "Tuning hotspots" in page
    page = client.get(f"/p/{pid}/custom-rules").text
    assert "User is modifying a element in the vault." in page
    assert "CRS still fires" in page


def test_custom_rule_covering_a_true_positive_is_red(client_with_demo):
    """A custom rule can be WRONG: if it fires on a request whose CRS alerts
    are labeled true positive, it covers an attack — the red judgment, shown
    on both the rules page and the hotspots worklist. And when a covered
    endpoint keeps scoring on tuples the rule's requests never touch, the
    exclusion is too narrow — the coverage gap names them."""
    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo
    # an attack request: 932240 fires, the analyst labels it TP
    reqs = [AccessRecord(unique_id="tp-x", client_ip="6.6.6.6", ts="2026-01-01 00:00:00",
                         method="POST", uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                         protocol="HTTP/2.0", status=200, score_in=5)]
    crs = [AlertRecord(unique_id="tp-x", rule_id=932240, msg="Unix command injection",
                       severity="critical",
                       uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                       target="ARGS:cmd", matched_value="cat /etc/passwd",
                       full_value="cat /etc/passwd", data="d", pl=1,
                       attack_class="attack-rce")]
    # the analyst's own rule fires on that same request (too broad: matches it)
    customs = [AlertRecord(unique_id="tp-x", rule_id=1010, msg="User is doing vault stuff",
                           severity="emergency",
                           uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                           target="", matched_value=None, full_value=None,
                           data="", tags=[], pl=None, attack_class=None)]
    # plus a same-endpoint FP tuple the custom rule's requests never touch
    reqs.append(AccessRecord(unique_id="fp-y", client_ip="6.6.6.6", ts="2026-01-01 00:00:02",
                             method="PUT", uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                             protocol="HTTP/2.0", status=200, score_in=5))
    crs.append(AlertRecord(unique_id="fp-y", rule_id=942460, msg="m", severity="critical",
                           uri="/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240",
                           target="ARGS:json.notes", matched_value=None, full_value=None,
                           data="d", pl=3, attack_class="attack-sqli"))
    db.insert_dataset(pid, reqs, crs + customs)
    db.bulk_set_alert_label(pid, [next(a["id"] for a in db.crs_alerts_iter(pid, 932240)
                                       if a["unique_id"] == "tp-x")],
                            "true-positive", "real command injection")

    # the rule is judged red: it fires on a TP request
    rules = analysis.custom_rules(pid)
    r1010 = next(r for r in rules if r["rule_id"] == 1010)
    assert r1010["verdict"] == "red"
    assert r1010["tp_alerts"] == 1 and r1010["tp_reqs"] == 1

    # the coverage gap names the uncovered tuple on the covered endpoint
    gaps = analysis.coverage_gaps(pid)
    gap = next(g for g in gaps if g["endpoint"] == "/api/ciphers/{id}")
    assert gap["tp_alerts"] == 1                    # blind-spot case first
    assert gap["tuples"] == 2 and gap["covered_tuples"] == 1
    assert gap["top_tuples"] and gap["top_tuples"][0][0] == "ARGS:json.notes"

    # and both pages surface it
    page = client.get(f"/p/{pid}/custom-rules").text
    assert "covers TP" in page and "covers what looks like a real attack" in page
    assert "Too narrow?" in page and "ARGS:json.notes" in page
    hs = client.get(f"/p/{pid}/hotspots").text
    assert "Your own rule covers what looks like a real attack" in hs


def test_coverage_gap_order_and_crs_request_alerts(client_with_demo):
    """The coverage-gap worklist is an ORDERED judgment: endpoints carrying a
    TP (the live blind spot) come first, then by CRS mass descending. And a
    request's CRS alerts never mix in the analyst's own rules."""
    from app import analysis, db
    from app.parsers import AccessRecord, AlertRecord

    client, pid = client_with_demo

    def rec(uid, uri, score):
        return AccessRecord(unique_id=uid, client_ip="7.7.7.7",
                            ts="2026-01-01 00:00:00", method="POST",
                            uri=uri, protocol="HTTP/2.0", status=200, score_in=score)

    def alert(uid, rule, uri, target):
        return AlertRecord(unique_id=uid, rule_id=rule, msg="m", severity="critical",
                           uri=uri, target=target, matched_value="x", full_value="x",
                           data="d", tags=[], pl=None, attack_class=None)

    uri_a = "/api/ciphers/2f0daa45-2b2c-4c06-9195-53b707de2240"
    uri_b = "/vault/00000000-0000-0000-0000-00000000000a"
    reqs = [rec("ord-a", uri_a, 10), rec("ord-b", uri_b, 50), rec("ord-c", "/healthz", 5)]
    alerts = [
        # endpoint A: a true positive — the blind spot, must rank first
        alert("ord-a", 932240, uri_a, "ARGS:cmd"),
        alert("ord-a", 942100, uri_a, "ARGS:keys"),
        alert("ord-a", 1020, uri_a, ""),          # the analyst's own monitor
        # endpoint B: clean but heavy CRS mass (10 x critical)
        *[alert("ord-b", 942460, uri_b, f"ARGS:k{i}") for i in range(10)],
        alert("ord-b", 1021, uri_b, ""),
        # endpoint C: clean and light
        alert("ord-c", 942460, "/healthz", "ARGS:k"),
        alert("ord-c", 1022, "/healthz", ""),
    ]
    db.insert_dataset(pid, reqs, alerts)
    tp_id = next(a["id"] for a in db.crs_alerts_iter(pid, 932240)
                 if a["unique_id"] == "ord-a")
    db.bulk_set_alert_label(pid, [tp_id], "true-positive", "real injection")

    gaps = analysis.coverage_gaps(pid)
    assert [g["endpoint"] for g in gaps] == ["/api/ciphers/{id}", "/vault/{id}", "/healthz"]
    assert gaps[0]["tp_alerts"] == 1

    # a request's CRS alerts exclude the analyst's own rules; the raw view keeps them
    assert [a["rule_id"] for a in db.crs_request_alerts(pid, "ord-a")] == [932240, 942100]
    assert [a["rule_id"] for a in db.request_alerts(pid, "ord-a", crs_only=False)] \
        == [1020, 932240, 942100]


def test_uri_disambiguates_overlapping_h2_windows():
    """Coraza alerts carry the [uri] they fired on. When HTTP/2 windows from
    the same client overlap, the URI — not the tightest time fit — decides
    which request the alert belongs to, and the join method is measured."""
    from app.parsers import ingest

    # two overlapping windows, same client; /api/a completes soonest after
    # the alert (t=999) — the pure time fit would claim it. The alert
    # fired on /api/b.
    text = "\n".join([
        _access(1000.0, 5.0, "/api/a"),
        _access(1001.0, 5.0, "/api/b"),
        _waf(999.0, "tx1", "942460", "critical", msg="x", uri="/api/b"),
    ])
    res = ingest(text, "")
    rec = next(r for r in res.requests if r.unique_id == "tx1")
    assert rec.uri == "/api/b" and rec.method == "GET"    # joined, not synthesized
    assert rec.score_in == 5
    # the join is measured, not invisible: URI-joined vs time-fit fallback
    v = res.verification_summary
    assert v["joined_by_uri"] == 1 and v["joined_by_time"] == 0

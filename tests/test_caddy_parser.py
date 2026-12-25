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
import gzip
import json
import re
import os

import pytest
from conftest import demo_texts

CDIR = os.path.join(os.path.dirname(__file__), "fixtures", "caddy")
PLAIN = os.path.join(CDIR, "caddy.log.gz")
ERRLOG = os.path.join(CDIR, "caddy-error.log.gz")


def _read_text(path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return f.read()


def _read_bytes(path):
    with gzip.open(path, "rb") as f:
        return f.read()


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
             msg="Anomaly Scores: (Inbound Scores: blocking=15, detection=15) - "
                 "(Outbound Scores: blocking=0, detection=0)"),
    ])
    res = ingest(text, "")
    matches = [a for a in res.alerts if a.rule_id == 932236]
    assert len(matches) == 3
    targets = {a.target for a in matches}
    assert targets == {"ARGS_NAMES:patch", "ARGS:cmd", "ARGS:patch"}
    rec = next(r for r in res.requests if r.unique_id == "txB")
    assert rec.score_in == 15            # 980170-verified
    assert res.verified_requests == 1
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


def test_ingest_dispatches_on_format():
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
    """WAF housekeeping and malformed JSON never become alerts or attribution
    signals. JSON noise increments skipped_access; plain non-JSON text is not
    included in that JSON-line counter."""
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
    assert res.skipped_access == 3  # violation + plugin warning + malformed JSON


# -------------------------------------------------- bundled snapshot integration

@pytest.fixture(scope="module")
def texts():
    return [_read_text(PLAIN), _read_text(ERRLOG)]


@pytest.fixture(scope="module")
def res(texts):
    from app.parsers import ingest_caddy

    return ingest_caddy(texts)


class TestSanitizedCaddyLogs:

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
        """The sanitized logs carry two apps; a project scoped to one keeps its
        traffic and attributes the other app's transactions away."""
        from app.parsers import caddy_apps, ingest_caddy

        apps = caddy_apps(texts)
        assert [h for h, _ in apps] == ["vaultwarden.example.test",
                                        "fizzy.example.test"]
        vw = ingest_caddy(texts, "vaultwarden.example.test").verification_summary
        assert vw["requests"] == 7536 and vw["alerts"] == 1030
        assert vw["filtered_requests"] == 696 and vw["filtered_waf"] == 104
        assert vw["unjoined"] == 57
        fz = ingest_caddy(texts, "fizzy.example.test").verification_summary
        assert fz["requests"] == 714 and fz["alerts"] == 149
        assert fz["filtered_requests"] == 7479 and fz["filtered_waf"] == 494
        assert fz["mismatches"] == 0


class TestSanitizedUploadEndToEnd:
    """Upload the sanitized logs through /projects/create like the browser does;
    two apps are present, so the picker step scopes the project to one."""

    def _files(self):
        return [("access_log", ("caddy.log", _read_bytes(PLAIN), "application/json")),
                ("error_log", ("caddy-error.log", _read_bytes(ERRLOG), "application/json"))]

    def test_upload_and_browse(self, project_cleanup):
        from fastapi.testclient import TestClient

        from app.main import app

        client = TestClient(app)
        r = client.post("/projects/create",
                        data={"name": "vaultwarden (caddy, coraza)"},
                        files=self._files(), follow_redirects=False)
        # two apps in the log: the picker asks which one the project covers
        assert r.status_code == 200 and "Which app" in r.text
        assert "vaultwarden.example.test" in r.text
        assert "fizzy.example.test" in r.text
        token = re.search(r'name="token" value="([^"]+)"', r.text).group(1)

        r = client.post("/projects/create-caddy",
                        data={"token": token, "name": "",
                              "app_host": "vaultwarden.example.test"},
                        follow_redirects=False)
        assert r.status_code == 303
        pid = int(r.headers["location"].rsplit("/", 1)[-1])
        project_cleanup.append(pid)

        # dashboard renders with the verification summary stored on the project
        from app import db as adb

        verify = adb.get_project(pid)["verify"]
        assert verify["requests"] == 7536
        assert verify["app_host"] == "vaultwarden.example.test"
        assert verify["filtered_requests"] == 696
        assert verify["filtered_waf"] == 104
        assert verify["mismatches"] == 8
        assert verify["independent_checked"] == 281
        r = client.get(f"/p/{pid}/overview")
        assert r.status_code == 200 and "App scope" in r.text

        # the stash was one-shot: replaying the token fails cleanly
        r = client.post("/projects/create-caddy",
                        data={"token": token, "name": "x",
                              "app_host": "vaultwarden.example.test"},
                        follow_redirects=False)
        assert r.status_code == 410

        # cluster details (CRS rules; custom-rule clusters no longer exist)
        for rid in ("942420", "942431", "932236"):
            assert client.get(f"/p/{pid}/cluster/{rid}").status_code == 200

        # the blocked attack request: inspector shows its alerts
        r = client.get(f"/p/{pid}/explore", params={"view": "requests", "score": "ge:25"})
        row = next(tr for tr in re.findall(r"<tr>(.*?)</tr>", r.text, re.S)
                   if "cmd=cat" in tr)
        m = re.search(r'href="/p/%d/req/([A-Za-z0-9_-]+)"' % pid, row)
        assert m, "no request link on the cmd=cat row"
        r = client.get(f"/p/{pid}/req/{m.group(1)}")
        assert r.status_code == 200 and "cmd=cat" in r.text

        # hunt views
        for view in ("ips", "duplicates", "outliers"):
            assert client.get(f"/p/{pid}/explore", params={"view": view}).status_code == 200

    def test_single_app_upload_skips_the_picker(self, project_cleanup):
        from fastapi.testclient import TestClient

        from app.main import app

        client = TestClient(app)
        r = client.post("/projects/create",
                        data={"name": "vw-only"},
                        files=[("access_log", ("caddy.log", _read_bytes(PLAIN),
                                               "application/json"))],
                        follow_redirects=False)
        assert r.status_code == 303          # one app: straight to the project
        pid = int(r.headers["location"].rsplit("/", 1)[-1])
        project_cleanup.append(pid)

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

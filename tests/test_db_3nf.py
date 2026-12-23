"""3NF schema invariants and the legacy-database migration.

The relational schema must hold third normal form:
- every table keyed by a determinant (no part-key or transitive
  dependencies): rule facts live in rules(project_id, rule_id), alert tags
  in alert_tags(alert_id, tag), verdict combos in atomic uri/target
  columns, ingest verification in ingest_stats scalars + a sample child
  table — with the ingest-time snapshot preserved per project;
- alerts carry only per-alert evidence: no copied rule facts
  (msg/pl/attack_class), no derived points (computed from severity at
  read), no copied request uri (joined), no CSV tag lists.
"""
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

from tests.conftest import demo_texts  # noqa: E402

LEGACY_SCHEMA = """
CREATE TABLE projects(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
  created_at TEXT NOT NULL, verify_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL,
  unique_id TEXT NOT NULL, client_ip TEXT, ts TEXT, method TEXT, uri TEXT,
  protocol TEXT, status INTEGER, referer TEXT, user_agent TEXT,
  content_type TEXT, score_in INTEGER, score_out INTEGER,
  label TEXT, label_note TEXT, labeled_at TEXT);
CREATE TABLE alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL,
  unique_id TEXT NOT NULL, rule_id INTEGER NOT NULL, msg TEXT,
  severity TEXT, points INTEGER, uri TEXT, target TEXT,
  matched_value TEXT, full_value TEXT, data TEXT, tags TEXT, pl INTEGER,
  attack_class TEXT, label TEXT, label_note TEXT);
CREATE TABLE verdicts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL,
  kind TEXT NOT NULL, value TEXT NOT NULL, label TEXT NOT NULL,
  note TEXT, created_at TEXT NOT NULL);
"""


@pytest.fixture()
def legacy_db(tmp_path, monkeypatch):
    """A pre-3NF database with real-shaped data, migrated by init_db."""
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(LEGACY_SCHEMA)
    conn.execute(
        "INSERT INTO projects(name, created_at, verify_json) VALUES ('legacy', '2026-01-01', ?)",
        (json.dumps({"requests": 2, "alerts": 3, "checked": 2, "mismatches": 0,
                     "mass_requests": 10, "mass_alerts": 10,
                     "independent_checked": 1, "mismatch_uids_sample": ["u1"]}),))
    conn.executescript("""
    INSERT INTO requests(project_id, unique_id, client_ip, uri, score_in, label, label_note, labeled_at)
    VALUES (1, 'u1', '1.1.1.1', '/x?a=1', 5, 'false-positive', 'old', '2026-01-01'),
           (1, 'u2', '1.1.1.1', '/y', 5, NULL, NULL, NULL);
    INSERT INTO alerts(project_id, unique_id, rule_id, msg, severity, points, uri,
                      target, matched_value, full_value, data, tags, pl, attack_class, label, label_note)
    VALUES (1, 'u1', 942460, 'Meta chars', 'critical', 5, '/x?a=1', 'ARGS:a', 'x', 'x', 'd',
                     'attack-sqli,paranoia-level/3', 3, 'attack-sqli', NULL, NULL),
           (1, 'u1', 942460, 'Meta chars', 'critical', 5, '/x?a=1', 'ARGS:b', 'y', 'y', 'd',
                     'attack-sqli,paranoia-level/3', 3, 'attack-sqli', 'false-positive', 'legacy note'),
           (1, 'u2', 942100, 'libinjection', 'critical', 5, '/y', 'ARGS:keys', 'z', 'z', 'd',
                     NULL, 1, 'attack-sqli', NULL, NULL);
    INSERT INTO verdicts(project_id, kind, value, label, note, created_at) VALUES
      (1, 'combo', '/x\tARGS:a', 'false-positive', 'legit', '2026-01-01'),
      (1, 'payload', 'union select', 'false-positive', 'probe', '2026-01-01'),
      (1, 'ip', '1.1.1.1', 'false-positive', 'trusted office nat', '2026-01-01');
    """)
    conn.commit()
    conn.close()
    import app.db as db
    monkeypatch.setattr(db, "DB_PATH", str(db_path))
    db.init_db()          # runs the migration
    return db, db_path


def test_migration_moves_everything_to_3nf_shape(legacy_db):
    db, db_path = legacy_db
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    acols = {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}
    rcols = {r[1] for r in conn.execute("PRAGMA table_info(requests)")}
    vcols = {r[1] for r in conn.execute("PRAGMA table_info(verdicts)")}
    # dropped: copied/derived/non-atomic columns
    assert not acols & {"msg", "pl", "attack_class", "points", "tags"}
    assert "uri" in acols          # the alert line's own [uri] evidence stays
    assert "label_source" in acols  # additive provenance; legacy labels stay explicit
    assert not rcols & {"label", "label_note", "labeled_at"}
    # atomic verdict columns for combos
    assert {"uri", "target"} <= vcols
    pcols = {r[1] for r in conn.execute("PRAGMA table_info(projects)")}
    assert "verify_json" not in pcols
    # rule facts in their own table, keyed by the determinant
    rules = [tuple(r) for r in conn.execute(
        "SELECT project_id, rule_id, msg, pl, attack_class FROM rules ORDER BY rule_id")]
    assert [(1, 942100, "libinjection", 1, "attack-sqli"),
            (1, 942460, "Meta chars", 3, "attack-sqli")] == rules
    # tags as child-table rows
    tags = [tuple(r) for r in conn.execute(
        "SELECT a.rule_id, t.tag FROM alert_tags t JOIN alerts a ON a.id=t.alert_id"
        " ORDER BY a.rule_id, t.tag")]
    assert {rule_id for rule_id, _ in tags} == {942460}  # NULL tags create no child row
    assert all(tag for _, tag in tags)
    assert (942460, "attack-sqli") in tags and (942460, "paranoia-level/3") in tags
    # ingest stats atomic + sample in child table
    stats = dict(conn.execute("SELECT * FROM ingest_stats WHERE project_id=1").fetchone())
    assert stats["requests"] == 2 and stats["alerts"] == 3 and stats["independent_checked"] == 1
    assert [tuple(r) for r in conn.execute("SELECT uid FROM ingest_mismatch_sample")] == [("u1",)]
    # verdict combos split into atomic columns
    combo = tuple(conn.execute("SELECT uri, target, value FROM verdicts WHERE kind='combo'").fetchone())
    assert combo == ("/x", "ARGS:a", None)
    payload = tuple(conn.execute("SELECT value, uri, target FROM verdicts WHERE kind='payload'").fetchone())
    assert payload == ("union select", None, None)


def test_migration_preserves_data_through_the_api(legacy_db):
    db, _ = legacy_db
    alerts = list(db.crs_alerts_iter(1, 942460))
    assert len(alerts) == 2
    by_target = {a["target"]: a for a in alerts}
    a = by_target["ARGS:a"]
    # every derived/copied field reconstructed identically
    assert a["msg"] == "Meta chars" and a["pl"] == 3 and a["attack_class"] == "attack-sqli"
    assert a["points"] == 5
    assert a["uri"] == "/x?a=1"   # alert [uri] evidence preserved
    assert len(a["tags_list"]) == 2
    assert set(a["tags_list"]) == {"attack-sqli", "paranoia-level/3"}
    assert a["label"] is None and a["label_note"] is None
    assert a["label_source"] is None
    # the labeled alert keeps its verdict/justification and remains explicit
    labeled = by_target["ARGS:b"]
    assert labeled["label"] == "false-positive"
    assert labeled["label_note"] == "legacy note"
    assert labeled["label_source"] is None
    # verdict API synthesized for combos
    v = db.verdicts(1)
    assert {x["kind"]: x["value"] for x in v} == {"combo": "/x\tARGS:a", "payload": "union select"}


def test_schema_is_3nf_on_fresh_projects(pid):
    """Ingest the demo into a fresh (new-schema) DB and check the invariants."""
    from app import db as appdb
    conn = appdb.get_db()
    with conn as c:
        # no transitive dependency: severity -> points never stored
        acols = {r["name"] for r in c.execute("PRAGMA table_info(alerts)")}
        assert "points" not in acols and "msg" not in acols
        assert "uri" in acols        # alert evidence, not a request copy
        # rule facts: one row per (project, rule) — the determinant
        n_rules = c.execute("SELECT COUNT(*) FROM rules WHERE project_id=?", (pid,)).fetchone()[0]
        n_distinct = c.execute(
            "SELECT COUNT(DISTINCT rule_id) FROM alerts WHERE project_id=?", (pid,)).fetchone()[0]
        assert n_rules == n_distinct
        # no orphan tags
        orphan = c.execute(
            "SELECT COUNT(*) FROM alert_tags t LEFT JOIN alerts a ON a.id=t.alert_id"
            " WHERE a.id IS NULL").fetchone()[0]
        assert orphan == 0


def test_new_ingest_round_trips_tags_and_rule_facts(pid):
    from app import db
    alerts = list(db.crs_alerts_iter(pid, 942100))
    assert alerts
    assert all(a["msg"] == "SQL Injection Attack Detected via libinjection" for a in alerts)
    assert all(a["points"] == 5 for a in alerts)      # computed from severity
    tagged = [a for a in db.crs_alerts_iter(pid) if a["tags_list"]]
    assert tagged, "demo CRS alerts carry tags"


def test_verdict_combo_split_round_trip(client_with_demo):
    from app import db
    client, pid = client_with_demo
    client.post(f"/p/{pid}/cluster/942431/label-combo",
                data={"uri": "/drupal/index.php/contextual/render",
                      "target": "ARGS:ids[]", "label": "false-positive",
                      "note": "structural"}, follow_redirects=False)
    v = next(x for x in db.verdicts(pid) if x["kind"] == "combo")
    assert v["value"] == "/drupal/index.php/contextual/render\tARGS:ids[]"
    with db.get_db() as c:
        row = c.execute("SELECT uri, target, value FROM verdicts WHERE id=?", (v["id"],)).fetchone()
        assert (row["uri"], row["target"], row["value"]) == (
            "/drupal/index.php/contextual/render", "ARGS:ids[]", None)


def test_legacy_ip_verdicts_are_tombstoned(legacy_db):
    """The known-good-IP fast path is withdrawn: legacy ip verdicts migrate
    to the Deleted-verdicts ledger (their labels stay operative, the reason
    stays on the record)."""
    db, _ = legacy_db
    from app import analysis
    tomb = analysis.deleted_verdicts_with_coverage(1)
    assert any(v["kind"] == "ip" for v in tomb)
    ip_v = next(v for v in tomb if v["kind"] == "ip")
    # withdrawn kinds match nothing live; the reason stays on the record
    assert ip_v["live_labels"] == 0 and ip_v["note"] == "trusted office nat"


INTERMEDIATE_SCHEMA = """
CREATE TABLE projects(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL,
  unique_id TEXT NOT NULL, client_ip TEXT, ts TEXT, method TEXT, uri TEXT,
  protocol TEXT, status INTEGER, referer TEXT, user_agent TEXT,
  content_type TEXT, score_in INTEGER, score_out INTEGER);
CREATE TABLE alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL,
  unique_id TEXT NOT NULL, rule_id INTEGER NOT NULL, severity TEXT,
  target TEXT, matched_value TEXT, full_value TEXT, data TEXT,
  label TEXT, label_note TEXT);
CREATE TABLE verdicts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL,
  kind TEXT NOT NULL, value TEXT, label TEXT NOT NULL,
  note TEXT, created_at TEXT NOT NULL, deleted_at TEXT, uri TEXT, target TEXT);
"""


def test_migration_adds_missing_alert_uri_column(tmp_path, monkeypatch):
    """An intermediate dev-build database (post-3NF alerts, but no uri column)
    is not caught by the 'msg' pre-3NF trigger — migration must still
    guarantee alerts.uri exists so ingest does not crash."""
    db_path = tmp_path / "intermediate.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(INTERMEDIATE_SCHEMA)
    conn.execute("INSERT INTO projects(name, created_at) VALUES ('mid', '2026-01-01')")
    conn.execute("INSERT INTO alerts(project_id,unique_id,rule_id,severity,target,"
                 "matched_value,full_value,data) VALUES (1,'legacy',942460,'CRITICAL',"
                 "'ARGS:x','','','d')")
    conn.commit()
    conn.close()
    import app.db as db
    monkeypatch.setattr(db, "DB_PATH", str(db_path))
    db.init_db()
    conn = sqlite3.connect(db_path)
    assert "uri" in [r[1] for r in conn.execute("PRAGMA table_info(alerts)")]
    raw = conn.execute("SELECT uri,matched_value,full_value FROM alerts"
                       " WHERE unique_id='legacy'").fetchone()
    assert raw == (None, None, None)  # missing URI stays missing; empty evidence normalizes
    conn.close()
    legacy = next(db.alerts_iter(1))
    assert legacy["uri"] == "" and legacy["msg"] == ""
    assert legacy["matched_value"] is None and legacy["full_value"] is None
    # and ingest into that DB works end to end
    from app.parsers import ingest as run_ingest
    access, error = demo_texts()
    res = run_ingest(access, error)
    pid = db.create_project("intermediate-project", res.verification_summary)
    db.insert_dataset(pid, res.requests, res.alerts)  # crashed before the fix
    assert db.crs_alerts_iter(pid) is not None


def test_migration_adds_caddy_scoping_columns(tmp_path, monkeypatch):
    """Databases created before Caddy app-scoping lack ingest_stats.app_host
    / filtered_requests / filtered_waf — migration adds them in place."""
    db_path = tmp_path / "pre-scoping.db"
    import app.db as db
    monkeypatch.setattr(db, "DB_PATH", str(db_path))
    db.init_db()                      # fresh DB: has the columns
    conn = sqlite3.connect(db_path)
    for col in ("app_host", "filtered_requests", "filtered_waf"):
        conn.execute(f"ALTER TABLE ingest_stats DROP COLUMN {col}")
    conn.commit()
    conn.close()
    db.init_db()                      # migration restores them
    conn = sqlite3.connect(db_path)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(ingest_stats)")]
    conn.close()
    assert {"app_host", "filtered_requests", "filtered_waf"} <= set(cols)
    # and a scoped caddy project stores its stats through them
    verify = {"requests": 1, "alerts": 1, "app_host": "vault.example",
              "filtered_requests": 2, "filtered_waf": 3}
    pid = db.create_project("scoped", verify)
    stats = db.ingest_stats(pid)
    assert stats["app_host"] == "vault.example"
    assert stats["filtered_requests"] == 2 and stats["filtered_waf"] == 3


def test_rule_facts_are_per_project_snapshots(labeling_client, project_cleanup, monkeypatch):
    """Regenerating the KB must not rewrite either project's ingested history."""
    from app import db, kb_generated
    from app.parsers import AccessRecord, AlertRecord

    _, pid = labeling_client
    other = db.create_project("other-ruleset", {})
    project_cleanup.append(other)
    request = AccessRecord(unique_id="other-u1", uri="/other", score_in=5)
    alert = AlertRecord(unique_id="other-u1", rule_id=942460, msg="other ruleset",
                        severity="critical", uri="/other", target="ARGS:x",
                        matched_value="a", full_value="alpha", data="d", pl=4,
                        attack_class="attack-sqli")
    db.insert_dataset(other, [request], [alert])

    assert db.rule_facts(pid)[942460]["msg"] == "m"
    assert db.rule_facts(other)[942460]["msg"] == "other ruleset"
    assert db.rule_facts(other)[942460]["pl"] == 4

    monkeypatch.setitem(kb_generated.RULES, 942460, {"name": "regenerated", "pl": 1})
    assert db.rule_facts(pid)[942460]["msg"] == "m"
    assert db.rule_facts(other)[942460]["msg"] == "other ruleset"


def test_hybrid_verdict_rebuild_preserves_atomic_combos(tmp_path, monkeypatch):
    """A hybrid table with atomic columns but legacy NOT NULL value is rebuilt."""
    db_path = tmp_path / "hybrid.db"
    conn = sqlite3.connect(db_path)
    conn.executescript("""
    CREATE TABLE verdicts(
      id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL,
      kind TEXT NOT NULL, value TEXT NOT NULL, label TEXT NOT NULL,
      note TEXT, created_at TEXT NOT NULL, deleted_at TEXT, uri TEXT, target TEXT);
    INSERT INTO verdicts(project_id, kind, value, label, note, created_at, uri, target)
    VALUES (1, 'combo', '/x' || char(9) || 'ARGS:a', 'false-positive', 'legit',
            '2026-01-01', '/x', 'ARGS:a'),
           (1, 'payload', 'union select', 'false-positive', 'probe',
            '2026-01-01', NULL, NULL);
    """)
    conn.commit()
    conn.close()

    import app.db as db
    monkeypatch.setattr(db, "DB_PATH", str(db_path))
    db.init_db()

    verdicts = db.verdicts(1)
    combo = next(v for v in verdicts if v["kind"] == "combo")
    assert combo["value"] == "/x\tARGS:a"
    with db.get_db() as conn:
        row = conn.execute("SELECT value, uri, target FROM verdicts WHERE id=?",
                           (combo["id"],)).fetchone()
        assert (row["value"], row["uri"], row["target"]) == (None, "/x", "ARGS:a")
        value_col = next(r for r in conn.execute("PRAGMA table_info(verdicts)")
                         if r["name"] == "value")
        assert value_col["notnull"] == 0
        conn.execute("INSERT INTO verdicts(project_id, kind, value, uri, target, label, created_at)"
                     " VALUES (1, 'combo', NULL, '/new', 'ARGS:b', 'false-positive', '2026-01-02')")

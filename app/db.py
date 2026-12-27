"""SQLite storage for the CRS False-Positive Workbench (local single-user tool).

Third normal form:
- every table is keyed by its determinant. Rule facts (msg, pl, attack
  class) live in rules(project_id, rule_id) — a per-PROJECT snapshot of
  what the logs actually ran, never rewritten by a later KB regeneration;
  alert tags live in alert_tags(alert_id, tag); combo verdicts in atomic
  uri/target columns; the ingest verification in ingest_stats scalars
  with the mismatch sample in a child table.
- alerts carry only per-alert evidence: no copied rule facts, no
  severity-derived points (computed at read), no CSV tag lists. alerts.uri
  is the alert line's own [uri] evidence (path only) — a different fact
  from requests.uri (which carries the query string), not a copy of it.
  label_source distinguishes explicit labels (NULL) from pattern- and
  signature-owned labels so broad actions preserve explicit judgments.
"""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager

from .parsers import AccessRecord, AlertRecord, SEVERITY_POINTS

DB_PATH = os.environ.get(
    "FPWB_DB",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "workbench.db"),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  format TEXT
);
CREATE TABLE IF NOT EXISTS ingest_stats(
  project_id INTEGER PRIMARY KEY,
  requests INTEGER NOT NULL DEFAULT 0,
  alerts INTEGER NOT NULL DEFAULT 0,
  checked INTEGER NOT NULL DEFAULT 0,
  mismatches INTEGER NOT NULL DEFAULT 0,
  mass_requests INTEGER NOT NULL DEFAULT 0,
  mass_alerts INTEGER NOT NULL DEFAULT 0,
  independent_checked INTEGER NOT NULL DEFAULT 0,
  joined_by_uri INTEGER NOT NULL DEFAULT 0,
  joined_by_time INTEGER NOT NULL DEFAULT 0,
  unjoined INTEGER NOT NULL DEFAULT 0,
  app_host TEXT,                       -- caddy: the one app this ingest covers
  filtered_requests INTEGER NOT NULL DEFAULT 0,   -- caddy: other apps' requests
  filtered_waf INTEGER NOT NULL DEFAULT 0         -- caddy: other apps' WAF txns
);
CREATE TABLE IF NOT EXISTS ingest_mismatch_sample(
  project_id INTEGER NOT NULL,
  position INTEGER NOT NULL,
  uid TEXT NOT NULL,
  PRIMARY KEY (project_id, position)
);
CREATE TABLE IF NOT EXISTS requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  unique_id TEXT NOT NULL,
  client_ip TEXT, ts TEXT, method TEXT, uri TEXT, protocol TEXT,
  status INTEGER, referer TEXT, user_agent TEXT, content_type TEXT,
  score_in INTEGER, score_out INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_req_uid ON requests(project_id, unique_id);
CREATE INDEX IF NOT EXISTS idx_req_score ON requests(project_id, score_in);
CREATE TABLE IF NOT EXISTS rules(
  project_id INTEGER NOT NULL,
  rule_id INTEGER NOT NULL,
  msg TEXT, pl INTEGER, attack_class TEXT,
  PRIMARY KEY (project_id, rule_id)
);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  unique_id TEXT NOT NULL,
  rule_id INTEGER NOT NULL,
  severity TEXT,
  uri TEXT,                     -- the alert line's own [uri] evidence (path
                                -- only — NOT the request's URI, which
                                -- carries the query string; different fact)
  target TEXT, matched_value TEXT, full_value TEXT,
  data TEXT,
  label TEXT, label_note TEXT,
  label_source TEXT              -- verdict:<id> / signature:<key>; NULL = explicit
);
CREATE INDEX IF NOT EXISTS idx_al_rule ON alerts(project_id, rule_id);
CREATE INDEX IF NOT EXISTS idx_al_uid ON alerts(project_id, unique_id);
CREATE INDEX IF NOT EXISTS idx_al_label ON alerts(project_id, label);
CREATE TABLE IF NOT EXISTS alert_tags(
  alert_id INTEGER NOT NULL,
  tag TEXT NOT NULL,
  PRIMARY KEY (alert_id, tag)
);
CREATE INDEX IF NOT EXISTS idx_al_tag ON alert_tags(tag);
CREATE TABLE IF NOT EXISTS verdicts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  kind TEXT NOT NULL,                 -- 'payload' | 'param' | 'combo' (legacy 'ip': tombstoned)
  value TEXT,                         -- payload string | ip (combo: NULL)
  uri TEXT,                           -- combo: the uri half (else NULL)
  target TEXT,                        -- combo: the target half (else NULL)
  label TEXT NOT NULL,                -- false-positive | true-positive
  note TEXT,
  created_at TEXT NOT NULL,
  deleted_at TEXT                     -- tombstone: withdrawal keeps the reason
);
CREATE INDEX IF NOT EXISTS idx_verdict_pat ON verdicts(project_id, kind, value);
"""

# per-alert reads: rule facts from rules, uri from requests, tags from
# alert_tags, points computed from severity — the 3NF joins
_ALERT_SELECT = """
SELECT a.id, a.project_id, a.unique_id, a.rule_id, a.severity,
       COALESCE(r.msg, '') AS msg, r.pl AS pl, r.attack_class AS attack_class,
       COALESCE(a.uri, '') AS uri,
       a.target, a.matched_value, a.full_value, a.data,
       COALESCE(tg.tags, '') AS tags,
       a.label, a.label_note, a.label_source
FROM alerts a
LEFT JOIN rules r ON r.project_id = a.project_id AND r.rule_id = a.rule_id
LEFT JOIN (SELECT t.alert_id, GROUP_CONCAT(t.tag) AS tags
           FROM alert_tags t JOIN alerts x ON x.id = t.alert_id
           WHERE x.project_id = ?1
           GROUP BY t.alert_id) tg ON tg.alert_id = a.id
"""

_STAT_KEYS = ("requests", "alerts", "checked", "mismatches", "mass_requests",
              "mass_alerts", "independent_checked", "joined_by_uri",
              "joined_by_time", "unjoined", "filtered_requests", "filtered_waf")


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        try:
            conn.execute("PRAGMA busy_timeout=30000")
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            # pragma contention: journal mode is persistent anyway, proceed
            pass
        conn.executescript(SCHEMA)
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_db() as db:
        _migrate(db)


def _columns(conn, table: str) -> set[str]:
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}


def _table_names(conn) -> set[str]:
    return {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}


def _add_missing_columns(conn, table: str, decls: dict):
    """ALTER TABLE ADD COLUMN for every (column -> SQL decl) not present.
    A missing table has no columns to add — nothing to do."""
    have = _columns(conn, table)
    if not have:
        return
    for col, decl in decls.items():
        if col not in have:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")


def _migrate(conn):
    """Idempotent schema evolution, including the 3NF restructure.

    Legacy shapes migrate in place: rule facts move to rules (one row per
    project+rule, MIN-sampled — a snapshot of what the logs ran), CSV tags
    explode into alert_tags, the projects.verify_json blob becomes
    ingest_stats scalars plus the mismatch-sample child table, combo
    verdicts split into atomic uri/target, and the copied/derived columns
    (alerts.msg/pl/attack_class/points/tags, requests.label*) drop.
    Later shapes only gain columns (alerts.uri and label_source; the Caddy
    app-scoping ingest_stats columns) — additive, never destructive. Legacy
    labels have NULL label_source and therefore remain explicit."""
    vinfo = {r["name"]: r for r in conn.execute("PRAGMA table_info(verdicts)")}
    if "deleted_at" not in vinfo:
        conn.execute("ALTER TABLE verdicts ADD COLUMN deleted_at TEXT")
    # rebuild when the atomic columns are missing OR when value is still
    # NOT NULL (hybrid DBs that gained uri/target additively never dropped
    # the legacy constraint, so combo inserts with value NULL fail)
    if "uri" not in vinfo or vinfo["value"]["notnull"]:
        _rebuild_verdicts_3nf(conn)

    tables = _table_names(conn)
    if "rules" not in tables:
        conn.executescript(SCHEMA)          # creates the 3NF tables
    acols = _columns(conn, "alerts")
    if "msg" in acols:                     # pre-3NF alerts table
        _migrate_alerts_3nf(conn)
    # intermediate dev builds never recorded the alert's [uri] evidence:
    # the column exists (NULL), joins fall back to time-fit
    _add_missing_columns(conn, "alerts", {"uri": "TEXT", "label_source": "TEXT"})
    # Empty match evidence means "not captured", just like NULL. Normalize it
    # once so signature filters and match-group updates share one data shape.
    conn.execute("UPDATE alerts SET matched_value=NULL WHERE matched_value=''")
    conn.execute("UPDATE alerts SET full_value=NULL WHERE full_value=''")
    rcols = _columns(conn, "requests")
    for col in ("label", "label_note", "labeled_at"):
        if col in rcols:
            conn.execute(f"ALTER TABLE requests DROP COLUMN {col}")
    if "verify_json" in _columns(conn, "projects"):
        _migrate_stats_3nf(conn)
    # caddy app-scoping columns (post-3NF databases predate them)
    _add_missing_columns(conn, "ingest_stats", {
        "app_host": "TEXT",
        "filtered_requests": "INTEGER NOT NULL DEFAULT 0",
        "filtered_waf": "INTEGER NOT NULL DEFAULT 0"})
    # the ingest format on the project itself, so format-specific UI
    # (the Caddy join diagnostics) can be shown only where it applies.
    # Backfill: a project with an app scope or any join statistic was
    # ingested from Caddy logs; everything else is the netnea Apache pair.
    _add_missing_columns(conn, "projects", {"format": "TEXT"})
    conn.execute("""UPDATE projects SET format='caddy' WHERE format IS NULL AND id IN
        (SELECT project_id FROM ingest_stats WHERE app_host IS NOT NULL
         OR joined_by_uri != 0 OR joined_by_time != 0 OR unjoined != 0)""")
    conn.execute("UPDATE projects SET format='netnea' WHERE format IS NULL")
    # the known-good-IP fast path is withdrawn: its verdicts move to the
    # Deleted-verdicts ledger (labels they applied stay operative)
    conn.execute("UPDATE verdicts SET deleted_at=COALESCE(deleted_at, ?)"
                 " WHERE kind='ip' AND deleted_at IS NULL", (_now(),))


def _rebuild_verdicts_3nf(conn):
    """Rebuild verdicts with atomic combo columns.

    The legacy table packs combos into value ('uri<TAB>target') with a NOT
    NULL constraint — a constraint change needs a table rebuild: split the
    combos into uri/target (value NULL), keep everything else."""
    conn.execute("""CREATE TABLE verdicts_3nf(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id INTEGER NOT NULL,
      kind TEXT NOT NULL,
      value TEXT,
      uri TEXT, target TEXT,
      label TEXT NOT NULL,
      note TEXT,
      created_at TEXT NOT NULL,
      deleted_at TEXT)""")
    conn.execute("""INSERT INTO verdicts_3nf
        (id, project_id, kind, value, uri, target, label, note, created_at, deleted_at)
        SELECT id, project_id, kind,
               CASE WHEN kind='combo' THEN NULL ELSE value END,
               CASE WHEN kind='combo' AND value LIKE '%' || char(9) || '%'
                    THEN substr(value, 1, instr(value, char(9)) - 1) END,
               CASE WHEN kind='combo' AND value LIKE '%' || char(9) || '%'
                    THEN substr(value, instr(value, char(9)) + 1) END,
               label, note, created_at, deleted_at
        FROM verdicts""")
    conn.execute("DROP TABLE verdicts")
    conn.execute("ALTER TABLE verdicts_3nf RENAME TO verdicts")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_verdict_pat ON verdicts(project_id, kind, value)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_verdict_combo ON verdicts(project_id, kind, uri, target)")


def _migrate_alerts_3nf(conn):
    """Rule facts -> rules, CSV tags -> alert_tags, then drop the copied
    and derived alert columns (msg/pl/attack_class/points/uri/tags)."""
    conn.execute("INSERT OR IGNORE INTO rules(project_id, rule_id, msg, pl, attack_class) "
                 "SELECT project_id, rule_id, MIN(msg), MIN(pl), MIN(attack_class) "
                 "FROM alerts GROUP BY project_id, rule_id")
    for row in conn.execute("SELECT id, tags FROM alerts WHERE tags IS NOT NULL AND tags != ''"):
        conn.executemany("INSERT OR IGNORE INTO alert_tags(alert_id, tag) VALUES (?,?)",
                         [(row["id"], t) for t in row["tags"].split(",") if t])
    for col in ("msg", "pl", "attack_class", "points", "tags"):
        conn.execute(f"ALTER TABLE alerts DROP COLUMN {col}")


def _migrate_stats_3nf(conn):
    """projects.verify_json -> ingest_stats scalars + sample child table."""
    for row in conn.execute("SELECT id, verify_json FROM projects"):
        try:
            v = json.loads(row["verify_json"] or "{}")
        except ValueError:
            v = {}
        conn.execute("INSERT OR REPLACE INTO ingest_stats(project_id, "
                     + ", ".join(_STAT_KEYS) + ") VALUES (" + str(row["id"]) + ", "
                     + ", ".join(str(v.get(k) or 0) for k in _STAT_KEYS) + ")")
        for pos, uid in enumerate(v.get("mismatch_uids_sample") or []):
            conn.execute("INSERT OR REPLACE INTO ingest_mismatch_sample"
                         "(project_id, position, uid) VALUES (?,?,?)",
                         (row["id"], pos, uid))
    conn.execute("ALTER TABLE projects DROP COLUMN verify_json")


# ------------------------------------------------------------- inserts

def create_project(name: str, verify: dict, fmt: str = "netnea") -> int:
    """Create a project and store its ingest verification (atomic stats,
    mismatch sample) as the audit record of the ingest. `fmt` is the log
    format ('netnea' Apache pair or 'caddy' JSON) — format-specific UI
    keys off it."""
    sample = verify.get("mismatch_uids_sample") or []
    with get_db() as db:
        cur = db.execute("INSERT INTO projects(name, created_at, format) VALUES (?,?,?)",
                         (name or "Untitled project", _now(), fmt))
        pid = cur.lastrowid
        db.execute("INSERT INTO ingest_stats(project_id, app_host, "
                   + ", ".join(_STAT_KEYS) + ") VALUES (?,?,"
                   + ",".join("?" * len(_STAT_KEYS)) + ")",
                   (pid, verify.get("app_host"))
                   + tuple(verify.get(k) or 0 for k in _STAT_KEYS))
        db.executemany("INSERT INTO ingest_mismatch_sample(project_id, position, uid)"
                       " VALUES (?,?,?)", [(pid, pos, uid) for pos, uid in enumerate(sample)])
        return pid


def insert_dataset(project_id: int, requests: list[AccessRecord],
                   alerts: list[AlertRecord], batch=2000):
    """Store the ingested evidence: requests, per-project rule facts,
    per-alert evidence rows, per-alert tags (child table)."""
    with get_db() as db:
        db.executemany(
            "INSERT OR IGNORE INTO requests(project_id,unique_id,client_ip,ts,method,uri,protocol,"
            "status,referer,user_agent,content_type,score_in,score_out) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(project_id, r.unique_id, r.client_ip, r.ts, r.method, r.uri, r.protocol,
              r.status, r.referer, r.user_agent, r.content_type, r.score_in, r.score_out)
             for r in requests])
        db.executemany(
            "INSERT OR IGNORE INTO rules(project_id, rule_id, msg, pl, attack_class)"
            " VALUES (?,?,?,?,?)",
            [(project_id, a.rule_id, a.msg, a.pl, a.attack_class) for a in alerts])
        db.executemany(
            "INSERT INTO alerts(project_id,unique_id,rule_id,severity,uri,target,"
            "matched_value,full_value,data) VALUES (?,?,?,?,?,?,?,?,?)",
            [(project_id, a.unique_id, a.rule_id, a.severity, a.uri, a.target,
              a.matched_value or None, a.full_value or None, a.data) for a in alerts if not a.tags])
        # tagged alerts: insert one by one to know the ids for alert_tags
        for a in (a for a in alerts if a.tags):
            cur = db.execute(
                "INSERT INTO alerts(project_id,unique_id,rule_id,severity,uri,target,"
                "matched_value,full_value,data) VALUES (?,?,?,?,?,?,?,?,?)",
                (project_id, a.unique_id, a.rule_id, a.severity, a.uri, a.target,
                 a.matched_value or None, a.full_value or None, a.data))
            db.executemany("INSERT OR IGNORE INTO alert_tags(alert_id, tag) VALUES (?,?)",
                           [(cur.lastrowid, t) for t in a.tags])


# ------------------------------------------------------------- fetchers

def projects():
    with get_db() as db:
        return [dict(r) for r in db.execute(
            "SELECT p.*, (SELECT COUNT(*) FROM requests r WHERE r.project_id=p.id) AS n_requests,"
            "(SELECT COUNT(*) FROM alerts a WHERE a.project_id=p.id) AS n_alerts"
            " FROM projects p ORDER BY p.id DESC")]


def get_project(pid: int):
    """Project row with its ingest verification record (audit snapshot)."""
    with get_db() as db:
        row = db.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
        if row is None:
            return None
        p = dict(row)
        p["verify"] = ingest_stats(pid)
        return p


def find_project_by_name(name: str):
    """Newest project with this exact name (the demo-load dedup looks here
    so repeated clicks reuse the existing demo instead of piling up
    indistinguishable copies)."""
    with get_db() as db:
        row = db.execute("SELECT * FROM projects WHERE name=? ORDER BY id DESC LIMIT 1",
                         (name,)).fetchone()
        return dict(row) if row else None


def ingest_stats(pid: int) -> dict:
    """The ingest verification record: atomic stats plus the mismatch sample."""
    with get_db() as db:
        row = db.execute("SELECT * FROM ingest_stats WHERE project_id=?", (pid,)).fetchone()
        stats = dict(row) if row else {k: 0 for k in _STAT_KEYS}
        stats["mismatch_uids_sample"] = [r["uid"] for r in db.execute(
            "SELECT uid FROM ingest_mismatch_sample WHERE project_id=? ORDER BY position",
            (pid,))]
        return stats


def delete_project(pid: int):
    with get_db() as db:
        db.execute("DELETE FROM alert_tags WHERE alert_id IN"
                   " (SELECT id FROM alerts WHERE project_id=?)", (pid,))
        for table in ("alerts", "rules", "requests", "verdicts",
                      "ingest_stats", "ingest_mismatch_sample"):
            db.execute(f"DELETE FROM {table} WHERE project_id=?", (pid,))
        db.execute("DELETE FROM projects WHERE id=?", (pid,))


def requests_iter(pid: int):
    """Yield request rows as dicts, ordered by descending incoming score."""
    with get_db() as db:
        cur = db.execute(
            "SELECT * FROM requests WHERE project_id=? ORDER BY score_in DESC, id ASC", (pid,))
        for row in cur:
            yield dict(row)


def get_request(pid: int, uid: str):
    with get_db() as db:
        row = db.execute(
            "SELECT * FROM requests WHERE project_id=? AND unique_id=?", (pid, uid)).fetchone()
        return dict(row) if row else None


def bulk_set_alert_label(pid: int, alert_ids: list[int], label: str | None,
                         note: str | None, source: str | None = None):
    """Label alerts and record their source; NULL source means explicit judgment."""
    with get_db() as db:
        db.executemany(
            "UPDATE alerts SET label=?, label_note=?, label_source=?"
            " WHERE project_id=? AND id=?",
            [(label, note, source, pid, aid) for aid in alert_ids])


def label_alert_group(pid: int, uid: str, rule_id: int, target: str,
                      matched_value: str | None, full_value: str | None,
                      label: str | None, note: str | None) -> int:
    """Label all alerts of one match group on a request (NULL-safe comparison)."""
    with get_db() as db:
        cur = db.execute(
            "UPDATE alerts SET label=?, label_note=?, label_source=NULL"
            " WHERE project_id=? AND unique_id=?"
            " AND rule_id=? AND target=? AND matched_value IS ? AND full_value IS ?",
            (label, note, pid, uid, rule_id, target, matched_value, full_value))
        return cur.rowcount


def alert_label_map(pid: int) -> dict[int, str | None]:
    """alert id -> label, for all alerts of a project."""
    with get_db() as db:
        return {r["id"]: r["label"] for r in db.execute(
            "SELECT id, label FROM alerts WHERE project_id=?", (pid,))}


def _alerts_where(pid: int, rule_id: int | None, crs_only: bool) -> tuple[str, list]:
    """The alert select with its filters. Numbered parameters (?1 = project)
    because _ALERT_SELECT's tag subquery is scoped by the project too."""
    q = _ALERT_SELECT + " WHERE a.project_id=?1"
    args: list = [pid]
    if crs_only:
        q += " AND a.rule_id >= 900000"
    if rule_id is not None:
        q += " AND a.rule_id=?2"
        args.append(rule_id)
    return q, args


def _row_to_alert(row) -> dict:
    """Alert row -> analysis dict: points computed from severity, tags split."""
    d = dict(row)
    d["tags_list"] = [t for t in (d.get("tags") or "").split(",") if t]
    d["points"] = SEVERITY_POINTS.get(d["severity"], 0)
    return d


def alerts_iter(pid: int, rule_id: int | None = None, crs_only: bool = False):
    """Yield alert rows as dicts. With `crs_only`, CRS alerts only (rule_id >=
    900000): the analyst's own 900-series rules are kept in the dataset but
    never mix into CRS analysis."""
    q, args = _alerts_where(pid, rule_id, crs_only)
    with get_db() as db:
        for row in db.execute(q, args):
            yield _row_to_alert(row)


def crs_alerts_iter(pid: int, rule_id: int | None = None):
    return alerts_iter(pid, rule_id, crs_only=True)


def request_alerts(pid: int, uid: str, crs_only: bool = True):
    """Alerts of one request. CRS only by default (the request page scores and
    labels CRS alerts); the analyst's own 900-series rules never enter the
    scoring/labeling flow."""
    q, args = _alerts_where(pid, None, crs_only)
    q += " AND a.unique_id=?2 ORDER BY a.rule_id, a.id"
    with get_db() as db:
        return [_row_to_alert(r) for r in db.execute(q, (*args, uid))]


def crs_request_alerts(pid: int, uid: str):
    return request_alerts(pid, uid, crs_only=True)


def rule_facts(pid: int) -> dict[int, dict]:
    """rule_id -> the project's snapshot of the rule facts (msg, pl, class)."""
    with get_db() as db:
        return {r["rule_id"]: dict(r) for r in db.execute(
            "SELECT * FROM rules WHERE project_id=?", (pid,))}


# ------------------------------------------------------------- verdicts

def add_verdict(pid: int, kind: str, value: str, label: str, note: str | None) -> int:
    """Record a generalizable verdict pattern (payload / param / combo).

    A verdict on a payload means "this exact content is benign (or an attack)"
    — it relates to every alert the payload triggers, under any rule.
    Last judgment wins for a given pattern."""
    uri, target = _combo_parts(kind, value)
    val = None if kind == "combo" else value
    with get_db() as db:
        db.execute("DELETE FROM verdicts WHERE project_id=? AND kind=?"
                   " AND COALESCE(value,'')=? AND COALESCE(uri,'')=? AND COALESCE(target,'')=?",
                   (pid, kind, val or "", uri or "", target or ""))
        cur = db.execute(
            "INSERT INTO verdicts(project_id,kind,value,uri,target,label,note,created_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (pid, kind, val, uri, target, label, note, _now()))
        return cur.lastrowid


def _combo_parts(kind: str, value: str):
    """Combo patterns are stored atomically: 'uri<TAB>target' -> (uri, target)."""
    if kind == "combo":
        uri, _, target = (value or "").partition("\t")
        return uri, target
    return None, None


def _row_to_verdict(row) -> dict:
    v = dict(row)
    if v["kind"] == "combo":
        v["value"] = f"{v['uri']}\t{v['target']}"
    return v


def _verdict_rows(pid: int, deleted: bool) -> list[dict]:
    cond = "deleted_at IS NOT NULL" if deleted else "deleted_at IS NULL"
    order = "deleted_at DESC, id DESC" if deleted else "id DESC"
    with get_db() as db:
        return [_row_to_verdict(r) for r in db.execute(
            f"SELECT * FROM verdicts WHERE project_id=? AND {cond}"
            f" ORDER BY {order}", (pid,))]


def verdicts(pid: int) -> list[dict]:
    """Live verdict patterns only (withdrawn ones are tombstones)."""
    return _verdict_rows(pid, deleted=False)


def deleted_verdicts(pid: int) -> list[dict]:
    """Withdrawn verdict patterns: the recorded judgment and its reason,
    kept so labels they left behind are never orphaned."""
    return _verdict_rows(pid, deleted=True)


def delete_verdict(pid: int, vid: int):
    """Withdraw a verdict pattern (tombstone, not a shred): the labels it
    applied stay operative, and the reason stays queryable."""
    with get_db() as db:
        db.execute("UPDATE verdicts SET deleted_at=? WHERE project_id=? AND id=?",
                   (_now(), pid, vid))


def clear_verdict_labels(pid: int, vid: int) -> int:
    """Undo a pattern action: withdraw the labels this verdict applied.

    Only alerts OWNED by this verdict (label_source = verdict:<id>) are
    cleared — explicit judgments (NULL source) and other patterns' labels
    are untouched, so undo can never erase a judgment it did not make."""
    with get_db() as db:
        cur = db.execute(
            "UPDATE alerts SET label=NULL, label_note=NULL, label_source=NULL"
            " WHERE project_id=? AND label_source=?",
            (pid, f"verdict:{vid}"))
        return cur.rowcount


def search_project(pid: int, q: str, limit: int = 8) -> dict:
    """Quick-jump (Ctrl+K) search across rules, requests, and payload values.

    Substring match, LIKE wildcards in the query escaped. SQL-side scans keep
    this fast on the full demo dataset (28k alerts) — no per-row Python."""
    like = ("%" + q.replace("\\", "\\\\").replace("%", "\\%")
            .replace("_", "\\_") + "%")
    esc = " ESCAPE '\\'"
    with get_db() as db:
        rules = [dict(r) for r in db.execute(
            "SELECT rule_id, msg FROM rules WHERE project_id=? AND "
            f"(CAST(rule_id AS TEXT) LIKE ?{esc} OR msg LIKE ?{esc}) "
            "ORDER BY rule_id LIMIT ?", (pid, like, like, limit))]
        reqs = [dict(r) for r in db.execute(
            "SELECT unique_id, uri, score_in FROM requests WHERE project_id=? AND "
            f"(unique_id LIKE ?{esc} OR uri LIKE ?{esc}) "
            "ORDER BY score_in DESC, id ASC LIMIT ?", (pid, like, like, limit))]
        vals = [r["v"] for r in db.execute(
            "SELECT v FROM ("
            f"  SELECT full_value AS v FROM alerts WHERE project_id=? AND full_value LIKE ?{esc}"
            f"  UNION SELECT matched_value AS v FROM alerts WHERE project_id=? AND matched_value LIKE ?{esc}"
            ") WHERE v IS NOT NULL AND v <> '' LIMIT ?",
            (pid, like, pid, like, limit))]
    return {"rules": rules, "requests": reqs, "values": vals}


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")

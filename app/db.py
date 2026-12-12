"""SQLite storage for the CRS False-Positive Workbench (local single-user tool)."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager

from .parsers import AccessRecord, AlertRecord

DB_PATH = os.environ.get(
    "FPWB_DB",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "workbench.db"),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  verify_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  unique_id TEXT NOT NULL,
  client_ip TEXT, ts TEXT, method TEXT, uri TEXT, protocol TEXT,
  status INTEGER, referer TEXT, user_agent TEXT, content_type TEXT,
  score_in INTEGER, score_out INTEGER,
  label TEXT, label_note TEXT, labeled_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_req_uid ON requests(project_id, unique_id);
CREATE INDEX IF NOT EXISTS idx_req_score ON requests(project_id, score_in);

CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  unique_id TEXT NOT NULL,
  rule_id INTEGER NOT NULL,
  msg TEXT, severity TEXT, points INTEGER,
  uri TEXT, target TEXT, matched_value TEXT, full_value TEXT,
  data TEXT, tags TEXT, pl INTEGER, attack_class TEXT,
  label TEXT, label_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_al_rule ON alerts(project_id, rule_id);
CREATE INDEX IF NOT EXISTS idx_al_uid ON alerts(project_id, unique_id);

CREATE TABLE IF NOT EXISTS verdicts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  kind TEXT NOT NULL,                 -- 'payload' | 'combo' | 'ip'
  value TEXT NOT NULL,                -- payload string | "uri<TAB>target" | ip
  label TEXT NOT NULL,                -- false-positive | true-positive | suspicious
  note TEXT,
  created_at TEXT NOT NULL,
  deleted_at TEXT                     -- tombstone: withdrawal keeps the reason
);
"""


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


def _migrate(conn):
    """Schema evolution + one-time label migration (idempotent).

    Alerts are the judgment unit: a whole-request label is a convenience that
    labels ALL of the request's alerts. Legacy stored request labels are
    converted to alert labels once; afterwards requests.label is unused
    (request verdicts are derived from alert labels at read time).
    """
    # 1. add missing columns (older databases)
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(alerts)")}
    if "label_note" not in cols:
        conn.execute("ALTER TABLE alerts ADD COLUMN label_note TEXT")
    if "label" not in cols:
        conn.execute("ALTER TABLE alerts ADD COLUMN label TEXT")
    vcols = {r["name"] for r in conn.execute("PRAGMA table_info(verdicts)")}
    if "deleted_at" not in vcols:
        conn.execute("ALTER TABLE verdicts ADD COLUMN deleted_at TEXT")
    # 1b. convert legacy request labels -> alert labels (no-op once converted)
    conn.execute(
        "UPDATE alerts SET label = (SELECT r.label FROM requests r"
        " WHERE r.project_id = alerts.project_id AND r.unique_id = alerts.unique_id),"
        " label_note = (SELECT r.label_note FROM requests r"
        " WHERE r.project_id = alerts.project_id AND r.unique_id = alerts.unique_id)"
        " WHERE label IS NULL AND (SELECT r.label FROM requests r"
        " WHERE r.project_id = alerts.project_id AND r.unique_id = alerts.unique_id)"
        " IS NOT NULL")
    conn.execute("UPDATE requests SET label=NULL, label_note=NULL WHERE label IS NOT NULL")


# ------------------------------------------------------------- inserts

def create_project(name: str, verify: dict) -> int:
    with get_db() as db:
        cur = db.execute(
            "INSERT INTO projects(name, created_at, verify_json) VALUES (?,?,?)",
            (name, _now(), json.dumps(verify)))
        return cur.lastrowid


def insert_dataset(project_id: int, requests: list[AccessRecord],
                   alerts: list[AlertRecord], batch=2000):
    with get_db() as db:
        db.executemany(
            "INSERT OR IGNORE INTO requests(project_id,unique_id,client_ip,ts,method,uri,protocol,"
            "status,referer,user_agent,content_type,score_in,score_out) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(project_id, r.unique_id, r.client_ip, r.ts, r.method, r.uri, r.protocol,
              r.status, r.referer, r.user_agent, r.content_type, r.score_in, r.score_out)
             for r in requests])
        db.executemany(
            "INSERT INTO alerts(project_id,unique_id,rule_id,msg,severity,points,uri,target,"
            "matched_value,full_value,data,tags,pl,attack_class) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(project_id, a.unique_id, a.rule_id, a.msg, a.severity, a.points, a.uri,
              a.target, a.matched_value, a.full_value, a.data, ",".join(a.tags), a.pl,
              a.attack_class) for a in alerts])


# ------------------------------------------------------------- fetchers

def projects():
    with get_db() as db:
        return [dict(r) for r in db.execute(
            "SELECT p.*, (SELECT COUNT(*) FROM requests r WHERE r.project_id=p.id) AS n_requests,"
            "(SELECT COUNT(*) FROM alerts a WHERE a.project_id=p.id) AS n_alerts"
            " FROM projects p ORDER BY p.id DESC")]


def get_project(pid: int):
    with get_db() as db:
        row = db.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
        return dict(row) if row else None


def delete_project(pid: int):
    with get_db() as db:
        for table in ("alerts", "requests"):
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


def set_request_label(pid: int, uid: str, label: str | None, note: str | None):
    """Whole-request convenience: label ALL alerts of the request."""
    bulk_set_label(pid, [uid], label, note)


def bulk_set_label(pid: int, uids: list[str], label: str, note: str | None,
                   only_unreviewed: bool = False) -> int:
    """Whole-request convenience for a set of requests: labels all their alerts.

    With `only_unreviewed`, never overwrite an existing FP/TP/suspicious
    judgment (e.g. when labeling a known-good IP). Returns rows updated."""
    q = "UPDATE alerts SET label=?, label_note=? WHERE project_id=? AND unique_id=?"
    if only_unreviewed:
        q += " AND label IS NULL"
    with get_db() as db:
        cur = db.executemany(q, [(label, note, pid, u) for u in uids])
        return cur.rowcount


def bulk_set_label_if_unreviewed(pid: int, uids: list[str], label: str, note: str | None) -> int:
    return bulk_set_label(pid, uids, label, note, only_unreviewed=True)


def bulk_set_alert_label(pid: int, alert_ids: list[int], label: str | None, note: str | None):
    """Label specific alerts — the primary, precise judgment unit."""
    with get_db() as db:
        db.executemany(
            "UPDATE alerts SET label=?, label_note=? WHERE project_id=? AND id=?",
            [(label, note, pid, aid) for aid in alert_ids])


def label_alert_group(pid: int, uid: str, rule_id: int, target: str,
                      matched_value: str | None, full_value: str | None,
                      label: str | None, note: str | None) -> int:
    """Label all alerts of one match group on a request (NULL-safe comparison)."""
    with get_db() as db:
        cur = db.execute(
            "UPDATE alerts SET label=?, label_note=? WHERE project_id=? AND unique_id=?"
            " AND rule_id=? AND target=? AND matched_value IS ? AND full_value IS ?",
            (label, note, pid, uid, rule_id, target, matched_value, full_value))
        return cur.rowcount


def alert_label_map(pid: int) -> dict[int, str | None]:
    """alert id -> label, for all alerts of a project."""
    with get_db() as db:
        return {r["id"]: r["label"] for r in db.execute(
            "SELECT id, label FROM alerts WHERE project_id=?", (pid,))}


def _row_to_alert(row) -> dict:
    d = dict(row)
    d["tags_list"] = [t for t in (d.get("tags") or "").split(",") if t]
    return d


def _alerts_where(pid: int, rule_id: int | None, crs_only: bool) -> tuple[str, list]:
    q = "SELECT * FROM alerts WHERE project_id=?"
    args: list = [pid]
    if crs_only:
        q += " AND rule_id >= 900000"
    if rule_id is not None:
        q += " AND rule_id=?"
        args.append(rule_id)
    return q, args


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
    q += " AND unique_id=? ORDER BY rule_id, id"
    with get_db() as db:
        return [_row_to_alert(r) for r in db.execute(q, (*args, uid))]


def crs_request_alerts(pid: int, uid: str):
    return request_alerts(pid, uid, crs_only=True)


# ------------------------------------------------------------- verdicts

def add_verdict(pid: int, kind: str, value: str, label: str, note: str | None) -> None:
    """Record a generalizable verdict pattern (payload / combo / ip).

    A verdict on a payload means "this exact content is benign (or an attack)"
    — it relates to every alert the payload triggers, under any rule.
    Last judgment wins for a given (kind, value)."""
    with get_db() as db:
        db.execute("DELETE FROM verdicts WHERE project_id=? AND kind=? AND value=?",
                   (pid, kind, value))
        db.execute("INSERT INTO verdicts(project_id,kind,value,label,note,created_at)"
                   " VALUES (?,?,?,?,?,?)", (pid, kind, value, label, note, _now()))


def verdicts(pid: int) -> list[dict]:
    """Live verdict patterns only (withdrawn ones are tombstones)."""
    with get_db() as db:
        return [dict(r) for r in db.execute(
            "SELECT * FROM verdicts WHERE project_id=? AND deleted_at IS NULL"
            " ORDER BY id DESC", (pid,))]


def deleted_verdicts(pid: int) -> list[dict]:
    """Withdrawn verdict patterns: the recorded judgment and its reason,
    kept so labels they left behind are never orphaned."""
    with get_db() as db:
        return [dict(r) for r in db.execute(
            "SELECT * FROM verdicts WHERE project_id=? AND deleted_at IS NOT NULL"
            " ORDER BY deleted_at DESC, id DESC", (pid,))]


def delete_verdict(pid: int, vid: int):
    """Withdraw a verdict pattern (tombstone, not a shred): the labels it
    applied stay operative, and the reason stays queryable."""
    with get_db() as db:
        db.execute("UPDATE verdicts SET deleted_at=? WHERE project_id=? AND id=?",
                   (_now(), pid, vid))


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")

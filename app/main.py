"""CRS False-Positive Workbench — FastAPI application.

Local single-user tool. Run:  .venv/bin/uvicorn app.main:app --reload
"""
from __future__ import annotations

import json
import os
import re
import secrets
import time
from urllib.parse import urlencode

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape

from . import analysis, db, kb
from .parsers import caddy_apps, ingest, ingest_caddy, is_caddy_log, parse_access_line

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DEMO_DIR = os.path.join(os.path.dirname(APP_DIR), "demo")
STAGING_DIR = os.environ.get(
    "FPWB_STAGING_DIR", os.path.join(os.path.dirname(APP_DIR), ".staging"))

app = FastAPI(title="CRS False-Positive Workbench")


@app.exception_handler(RequestValidationError)
async def form_validation_handler(request: Request, exc: RequestValidationError):
    """Form validation failures (422) answer in the app's own voice instead
    of raw JSON: what is missing and what to do about it."""
    missing = [str(e.get("loc", [])[-1]) for e in exc.errors()
               if e.get("type") == "missing"]
    hint = ""
    if "error_log" in missing or "access_log" in missing:
        hint = (" — restart the app (./run.sh) if it predates the latest update: "
                "the second log file is optional now.")
    body = ("Invalid form submission. Missing field(s): "
            + (", ".join(missing) or "unknown") + "."
            + hint + " <a href='/'>Go back</a> and fill the form.")
    return HTMLResponse(f"<h1>Invalid form submission</h1><p>{body}</p>",
                       status_code=422)
templates = Jinja2Templates(directory=os.path.join(APP_DIR, "templates"))


def _num(value):
    """Thousands separator for big counts (12,961) — scores/ids stay plain."""
    return f"{value:,}" if isinstance(value, int) and abs(value) >= 1000 else value


def _verdict_text(value):
    """Stored verdict value -> short display text (FP / TP). Unknown or
    legacy values pass through unchanged so old data stays readable."""
    if value is None:
        return ""
    return {"false-positive": "FP", "true-positive": "TP"}.get(value, value)


templates.env.filters["num"] = _num
templates.env.filters["verdict"] = _verdict_text


def _highlight(value, match):
    """Render log-controlled `value` with every occurrence of `match` wrapped
    in <mark>. Both parts are HTML-escaped first — the <mark> tags are the
    only raw HTML, so a WAF payload can never inject markup into the
    analyst's browser (escape first, mark second)."""
    if not value:
        return Markup("")
    if not match or match not in value:
        return escape(value)
    out = Markup("")
    for i, part in enumerate(value.split(match)):
        if i:
            out += Markup("<mark>") + escape(match) + Markup("</mark>")
        out += escape(part)
    return out


templates.env.filters["highlight"] = _highlight

app.mount("/static", StaticFiles(directory=os.path.join(APP_DIR, "static")), name="static")

# schema migrations run once per process start (reload re-runs this), so an
# existing workbench.db gains new columns before the first request touches them
db.init_db()

LABELS = [("false-positive", "False positive"), ("true-positive", "True positive"),
          (None, "Unreviewed")]
VERDICT_VALUES = {value for value, _ in LABELS if value}


# ------------------------------------------------------------- helpers

# Which nav stage a path belongs to — detail pages highlight the stage they
# are reached from, so the analyst always sees where they are in the pipeline.
_SECTION_BY_PREFIX = {"overview": "overview", "explore": "explore",
                      "judgments": "judgments", "coverage": "coverage",
                      "req": "worklist", "cluster": "worklist",
                      "correlate": "explore"}


def _section(path: str, pid: int) -> str:
    prefix = f"/p/{pid}"
    if path == prefix:
        return "worklist"
    if not path.startswith(prefix + "/"):
        return ""
    head = path[len(prefix) + 1:].split("/")[0]
    return _SECTION_BY_PREFIX.get(head, "")


def ctx(request: Request, pid: int | None = None, **extra):
    base = {"request": request, "labels": LABELS, "path": request.url.path}
    if pid is not None:
        base["project"] = db.get_project(pid)
        base["label_summary"] = analysis.label_summary(pid)
        base["section"] = _section(request.url.path, pid)
    base.update(extra)
    return base


def _clean_label(label: str) -> str | None:
    """Form label -> stored label ('unreviewed' / 'none' mean: clear).
    '' never reaches here from the routes — _missing_label_error rejects
    it first (UX plan 1.1: no selection is not a clear)."""
    return None if label in ("", "unreviewed", "none") else label


def _missing_label_error(label: str) -> str | None:
    """UX plan 1.1: no verdict is preselected in the forms, so an empty
    label means the analyst submitted without choosing — reject it visibly
    instead of silently treating it as a clear. 'none'/'unreviewed' remain
    the explicit clear values."""
    if label == "":
        return "Choose a verdict first — false positive, true positive, or clear."
    return None


def _justification_error(note: str) -> str | None:
    """Broad/pattern verdicts must carry a justification — the note is the
    audit trail for every alert the action labels (UX plan 0.3). Precise
    single-group labels stay note-optional; clearing needs none (the
    tombstone keeps the original justification). Returns an error or None."""
    if note and note.strip():
        return None
    return ("A justification is required for pattern and broad verdicts — "
            "it is the audit trail for every alert this action labels.")


def _redirect_back(request: Request, fallback: str,
                   undo: dict | None = None):
    """Redirect back to the referring page. With `undo` (a just-applied new
    verdict pattern), the handoff travels as one-time query params — the
    base template renders the undo toast from them and strips them from the
    URL before the scroll-keeper computes its key."""
    ref = request.headers.get("referer") or fallback
    if undo:
        sep = "&" if "?" in ref else "?"
        ref += sep + urlencode({"fpwb_undo": undo["vid"], "fpwb_n": undo["n"],
                                "fpwb_desc": undo["desc"]})
    return RedirectResponse(ref, status_code=303)


def _is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def _cluster_exists(pid: int, rid: int) -> bool:
    return next(db.crs_alerts_iter(pid, rid), None) is not None


def _cluster_ctx(pid: int, rid: int, threshold: int = 5,
                  show: str = "") -> dict | None:
    """Shared context for the cluster page and its HTMX partials.

    `show` keeps the payload/combo lists expanded across labeling actions:
    it travels in the URL (?show=payloads) on GET and as a hidden form field
    on the HTMX POSTs, so an in-place swap does not collapse the list the
    analyst is working through."""
    detail = analysis.cluster_detail(pid, rid)
    if detail is None or not detail["n"]:
        return None
    kb_e = kb.entry(rid)
    # rules of the same attack class firing on the same (endpoint, param)
    same_sig = set()
    for a in db.alerts_iter(pid):
        if (a["attack_class"] and a["attack_class"] == detail["attack_class"]
                and a["rule_id"] != rid):
            if (analysis.uri_pattern(a["uri"]), a["target"]) in detail["combo_keys"]:
                same_sig.add(a["rule_id"])
    return {"rid": rid, "threshold": threshold, "detail": detail, "kb": kb_e,
            "summary": analysis.cluster_summary(detail, kb_e),
            "group_rules": sorted(same_sig),
            "show": show if show in ("payloads", "combos", "all") else ""}


# ---------------------------------------------------------------- home

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    db.init_db()
    return templates.TemplateResponse(request, "home.html", ctx(request, projects=db.projects()))


@app.post("/projects/create")
async def create_project(request: Request, name: str = Form(...),
                         access_log: list[UploadFile] = File(...),
                         error_log: list[UploadFile] | None = File(None)):
    """Create a project from uploaded logs.

    Accepts any number of log files — the drag & drop zone sends them all as
    access_log, the no-JS form uses access_log + error_log. The format is
    detected per file: Caddy JSON logs (Coraza WAF) are merged, and a netnea
    Apache pair is split back into access vs error by content, so drop order
    does not matter. A Caddy log serving several apps goes to a host picker:
    one project, one app.
    """
    texts = []
    for uf in [*(access_log or []), *(error_log or [])]:
        if uf.filename:
            text = _decode_log(await uf.read())
            if text.strip():
                texts.append(text)
    if any(is_caddy_log(t) for t in texts):
        apps = caddy_apps(texts)
        if len(apps) > 1:
            token = _stash_upload(name, texts)
            return templates.TemplateResponse(
                request, "pick_app.html",
                {"token": token, "name": name, "apps": apps})
        host = apps[0][0] if apps else None
        res = ingest_caddy(texts, host)
        return _finish_create(request, name, res, host)
    access_text, error_text = _split_apache(texts)
    res = ingest(access_text, error_text)
    return _finish_create(request, name, res)


def _split_apache(texts: list[str]) -> tuple[str, str]:
    """Split non-Caddy files back into the Apache access log and the
    ModSecurity error log by content (a line that parses as an access entry),
    so files dropped in any order land on the right side of ingest()."""
    access_parts, error_parts = [], []
    for t in texts:
        head = [l for l in t.splitlines() if l.strip()][:50]
        if any(parse_access_line(l) is not None for l in head):
            access_parts.append(t)
        else:
            error_parts.append(t)
    return "\n".join(access_parts), "\n".join(error_parts)


def _finish_create(request: Request, name: str, res, app_host=None):
    """Shared tail of every creation path: guard, persist, redirect."""
    if not res.requests:
        return HTMLResponse("No requests could be parsed. Supported formats: the "
                            "netnea extended Apache log pair, or Caddy JSON logs "
                            "(Coraza WAF). Is this one of them?", status_code=400)
    verify = res.verification_summary
    verify["mismatch_uids_sample"] = res.mismatch_uids[:20]
    if app_host:
        verify["app_host"] = app_host
    pid = db.create_project(name or "Untitled project", verify)
    db.insert_dataset(pid, res.requests, res.alerts)
    return RedirectResponse(f"/p/{pid}", status_code=303)


def _decode_log(data: bytes) -> str:
    """Decode uploaded log bytes (plain text: Caddy JSON is never gzipped)."""
    return data.decode("utf-8", "replace")


# A multi-app Caddy upload is too big to re-send through the picker form, so
# the parsed texts wait in .staging under an unguessable token, once only.
def _stash_upload(name: str, texts: list[str]) -> str:
    os.makedirs(STAGING_DIR, exist_ok=True)
    token = secrets.token_urlsafe(16)
    with open(os.path.join(STAGING_DIR, token + ".json"), "w") as f:
        json.dump({"name": name, "texts": texts}, f)
    return token


def _pop_stash(token: str) -> dict | None:
    path = os.path.join(STAGING_DIR, token + ".json")
    try:
        with open(path) as f:
            stash = json.load(f)
    except (OSError, ValueError):
        return None
    os.unlink(path)                     # one-shot: the picker answers once
    return stash


def _sweep_staging(max_age_s: int = 24 * 3600):
    """Drop stashes abandoned by a picker the user never answered."""
    try:
        entries = os.listdir(STAGING_DIR)
    except OSError:
        return
    for e in entries:
        if not e.endswith(".json"):
            continue
        path = os.path.join(STAGING_DIR, e)
        try:
            if time.time() - os.path.getmtime(path) > max_age_s:
                os.unlink(path)
        except OSError:
            pass


_sweep_staging()


@app.post("/projects/create-caddy")
async def create_project_caddy(request: Request, token: str = Form(...),
                               app_host: str = Form(...),
                               name: str = Form("")):
    """Second step of a multi-app Caddy upload: ingest scoped to one app."""
    stash = _pop_stash(token)
    if stash is None:
        return HTMLResponse("Unknown or expired upload — please start again "
                            "from the <a href='/'>project list</a>.",
                            status_code=410)
    res = ingest_caddy(stash["texts"], app_host)
    return _finish_create(request, name or stash["name"], res, app_host)


@app.post("/projects/demo")
def create_demo(request: Request):
    with open(os.path.join(DEMO_DIR, "tutorial-8-example-access.log")) as f:
        access_text = f.read()
    with open(os.path.join(DEMO_DIR, "tutorial-8-example-error.log")) as f:
        error_text = f.read()
    res = ingest(access_text, error_text)
    verify = res.verification_summary
    verify["mismatch_uids_sample"] = res.mismatch_uids[:20]
    pid = db.create_project("Tutorial 8 demo (Drupal, CRS 3.3.0, PL4)", verify)
    db.insert_dataset(pid, res.requests, res.alerts)
    return RedirectResponse(f"/p/{pid}", status_code=303)


@app.post("/p/{pid}/delete")
def delete_project(pid: int, request: Request):
    db.delete_project(pid)
    return RedirectResponse("/", status_code=303)


# ------------------------------------------------- worklist & overview

def _worklist_rank(c: dict) -> tuple:
    """By-rule worklist order: rules with unreviewed alerts first (heaviest
    unreviewed mass — the owed judgment), then confirmed-FP rules (tuning
    candidates), then fully judged rules by total mass."""
    if c["n_unreviewed"]:
        return (0, -c["mass_unreviewed"], -c["mass"])
    if c["n_fp"]:
        return (1, -c["mass_fp"], -c["mass"])
    return (2, -c["mass"], -c["n"])


@app.get("/p/{pid}", response_class=HTMLResponse)
def worklist(request: Request, pid: int, lens: str = "rules",
             threshold: int = 5, show: str = ""):
    """The project home: one queue answering 'what needs my judgment next?'

    Two lenses on the same question — by rule (clusters ranked by owed
    judgment, then tuning candidates) and by endpoint ((endpoint, target)
    tuples, blind spots first)."""
    if lens not in ("rules", "endpoints"):
        return HTMLResponse("Unknown worklist lens", status_code=400)
    project = db.get_project(pid)
    if project is None:
        return HTMLResponse("Unknown project", status_code=404)
    extra: dict = {}
    if lens == "rules":
        cs = analysis.clusters(pid)
        cs.sort(key=_worklist_rank)
        next_up = sorted((c for c in cs if c["n_fp"]),
                         key=lambda c: -c["mass_fp"])[:5]
        extra = {"clusters": cs, "next_up": next_up}
    else:
        extra = {"rows": analysis.hotspots(pid, threshold),
                 "gaps": analysis.coverage_gaps(pid, threshold),
                 "show": show if show == "all" else ""}
    return templates.TemplateResponse(request, "worklist.html", ctx(
        request, pid, lens=lens, threshold=threshold,
        summary=analysis.worklist_summary(pid, threshold),
        verify=project["verify"], **extra))


@app.get("/p/{pid}/overview", response_class=HTMLResponse)
def overview(request: Request, pid: int, threshold: int = 5, label: str = "all"):
    """Where the noise is: score distribution, blocking threshold, and the
    ingest verification record."""
    project = db.get_project(pid)
    if project is None:
        return HTMLResponse("Unknown project", status_code=404)
    derived = analysis.request_stats(pid)
    rows = _filter_by_verdict(list(db.requests_iter(pid)), derived, label)
    dist = analysis.distribution(rows)
    blocked = analysis.blocked_count(rows, threshold)
    return templates.TemplateResponse(request, "overview.html", ctx(
        request, pid,
        dist=dist, blocked=blocked, threshold=threshold, label=label,
        dist_json=json.dumps(sorted(dist["freq"].items())),
        verify=project["verify"],
    ))


def _filter_by_verdict(rows: list[dict], derived: dict, label: str) -> list[dict]:
    """Filter requests by DERIVED verdict (computed from alert labels)."""
    if not label or label == "all":
        return rows
    want = label.split(":", 1)[1] if label.startswith("label:") else label
    return [r for r in rows
            if derived.get(r["unique_id"], {}).get("verdict", "no-alerts") == want]


# ------------------------------------------------------------ requests

_SCORE_FILTER_RE = re.compile(r"^(ge:)?(\d+)$")


def _score_filter(rows: list[dict], score: str) -> list[dict]:
    """'' = all; 'ge:N' = score at least N; 'N' = exact score.

    Anything else raises ValueError — the route answers 400 with syntax
    guidance instead of a 500 (the value comes from a free-text field)."""
    if not score:
        return rows
    m = _SCORE_FILTER_RE.match(score)
    if m is None:
        raise ValueError(f"invalid score filter: {score!r}")
    want = int(m.group(2))
    if m.group(1):
        return [r for r in rows if (r["score_in"] or 0) >= want]
    return [r for r in rows if r["score_in"] == want]


def _enrich_verdicts(rows: list[dict], derived: dict) -> list[dict]:
    """Attach each request's derived verdict and alert stats, in place."""
    for r in rows:
        st = derived.get(r["unique_id"], {"verdict": "no-alerts", "total": 0,
                                          "fp": 0, "unreviewed": 0})
        r["verdict"] = st["verdict"]
        r["alert_total"] = st["total"]
        r["alert_fp"] = st.get("fp", 0)
        r["alert_unreviewed"] = st.get("unreviewed", 0)
    return rows


def _request_rows(pid: int, score: str, label: str, q: str,
                  limit: int, page: int = 1) -> tuple[list[dict], int, int, int]:
    """The filtered request table rows (Explore's 'requests' view).

    Returns (rows, total, page, pages): the page is clamped into the valid
    range so an out-of-range ?page= never renders an empty table."""
    derived = analysis.request_stats(pid)
    rows = _score_filter(list(db.requests_iter(pid)), score)
    rows = _filter_by_verdict(rows, derived, label)
    if q:
        ql = q.lower()
        rows = [r for r in rows
                if ql in (r["uri"] or "").lower()
                or ql in (r["unique_id"] or "").lower()]
    total = len(rows)
    pages = max(1, -(-total // max(1, limit)))
    page = min(max(1, page), pages)
    start = (page - 1) * limit
    return _enrich_verdicts(rows[start:start + limit], derived), total, page, pages


@app.get("/p/{pid}/requests")
def requests_redirect(request: Request, pid: int):
    """Old bookmark: the raw request table now lives in Explore."""
    query = request.url.query
    target = f"/p/{pid}/explore?view=requests" + (f"&{query}" if query else "")
    return RedirectResponse(target, status_code=302)


@app.get("/p/{pid}/req/{uid}", response_class=HTMLResponse)
def request_detail(request: Request, pid: int, uid: str, sig_rule: int = 0,
                   sig_target: str = "", sig_value: str = ""):
    page = _request_page(request, pid, uid, sig_rule, sig_target, sig_value)
    return page


def _request_page(request: Request, pid: int, uid: str, sig_rule: int = 0,
                  sig_target: str = "", sig_value: str = ""):
    req = db.get_request(pid, uid)
    if req is None:
        return HTMLResponse("Unknown request id", status_code=404)
    return templates.TemplateResponse(request, "request_detail.html",
                                      _request_ctx(request, pid, req, sig_rule, sig_target, sig_value))


def _request_values(evidence: dict) -> set:
    """The payload values this request carries: full and matched values of
    every alert group, plus the reconstructed parameter values."""
    values = set()
    for a in evidence["score_breakdown"]:
        if a["full_value"]:
            values.add(a["full_value"])
        if a["matched_value"]:
            values.add(a["matched_value"])
    for p in evidence["params"]:
        values.update(p["values"])
    return values


def _request_ctx(request: Request, pid: int, req: dict, sig_rule: int,
                 sig_target: str, sig_value: str) -> dict:
    evidence = analysis.request_evidence(pid, req["unique_id"])
    siblings = []
    if sig_rule and sig_target:
        siblings = analysis.signature_siblings(pid, req["unique_id"], sig_rule,
                                               sig_target, sig_value or None)
    derived = analysis.request_stats(pid)
    stats = derived.get(req["unique_id"], {"verdict": "no-alerts", "total": 0,
                                           "tp": 0, "fp": 0,
                                           "unreviewed": 0})
    # known payload verdict patterns touching this request (the "relate" hints)
    values = _request_values(evidence)
    payload_verdicts = {v["value"]: v for v in db.verdicts(pid)
                        if v["kind"] == "payload" and v["value"] in values}
    return ctx(request, pid, req=req, evidence=evidence, siblings=siblings,
               sig_rule=sig_rule, sig_target=sig_target, sig_value=sig_value,
               payload_verdicts=payload_verdicts, rstats=stats,
               uri_pat=analysis.uri_pattern(req["uri"]))


def _request_respond(request: Request, pid: int, uid: str, sig_rule: int = 0,
                     sig_target: str = "", sig_value: str = ""):
    """HTMX: re-render in place; otherwise redirect, preserving signature context."""
    if _is_htmx(request):
        req = db.get_request(pid, uid)
        if req is None:
            return HTMLResponse("Unknown request id", status_code=404)
        c = _request_ctx(request, pid, req, sig_rule, sig_target, sig_value)
        c["nav_oob"] = True   # also refresh the top-nav label counters (OOB)
        return templates.TemplateResponse(request, "partials/request_content.html", c)
    fallback = f"/p/{pid}/req/{uid}"
    if sig_rule and sig_target:
        fallback += "?" + urlencode({"sig_rule": sig_rule, "sig_target": sig_target,
                                     "sig_value": sig_value})
    return _redirect_back(request, fallback)


def _request_exists(pid: int, uid: str) -> bool:
    return db.get_request(pid, uid) is not None


@app.post("/p/{pid}/req/{uid}/label")
def label_request(pid: int, uid: str, request: Request,
                  label: str = Form(""), note: str = Form(""),
                  propagate: bool = Form(False), preview: bool = Form(False),
                  sig_rule: int = Form(0), sig_target: str = Form(""),
                  sig_value: str = Form("")):
    """Whole-request labeling, or signature-scoped labeling when propagating.

    For finer judgment use the per-match-group forms in the score breakdown —
    labeling one parameter does NOT confirm the others."""
    err = _missing_label_error(label)
    if err:
        return HTMLResponse(err, status_code=400)
    if not _request_exists(pid, uid):
        return HTMLResponse("Unknown request id", status_code=404)
    lab = _clean_label(label)
    if lab is not None and lab not in VERDICT_VALUES:
        return HTMLResponse(f"Unknown verdict: {label}", status_code=400)
    if propagate:
        source = _signature_source(pid, uid, sig_rule, sig_target, sig_value)
        if source is None:
            return HTMLResponse("Unknown or incomplete signature", status_code=400)
        if preview:
            # UX plan 1.4: blast radius first, from the apply path's own
            # selection; nothing is recorded or labeled.
            alerts = _signature_action_selection(pid, uid, sig_rule, sig_target,
                                                 sig_value, lab, source)
            return _preview_response(alerts, lab)
        if lab is not None:
            err = _justification_error(note)
            if err:
                return HTMLResponse(err, status_code=400)
        _propagate_signature_label(pid, uid, sig_rule, sig_target,
                                   sig_value, lab, note or None, source)
    else:
        if preview:
            return _preview_response(db.request_alerts(pid, uid), lab)
        db.set_request_label(pid, uid, lab, note or None)
    return _request_respond(request, pid, uid, sig_rule, sig_target, sig_value)


def _alert_value(alert: dict) -> str | None:
    return alert["full_value"] if alert["full_value"] is not None else alert["matched_value"]


def _signature_alert(pid: int, uid: str, rule_id: int, target: str, value: str):
    want = value or None
    return next((a for a in db.request_alerts(pid, uid)
                 if a["rule_id"] == rule_id and a["target"] == target
                 and (want is None or _alert_value(a) == want)), None)


def _unreviewed(alerts: list[dict]) -> list[dict]:
    """Broad labeling fills open judgments; it never erases an existing one."""
    return [a for a in alerts if a["label"] is None]


def _signature_source(pid: int, uid: str, sig_rule: int,
                      sig_target: str, sig_value: str) -> str | None:
    """Identify a complete signature action and its owning anchor."""
    if not sig_rule or not sig_target:
        return None
    anchor = _signature_alert(pid, uid, sig_rule, sig_target, sig_value)
    if anchor is None or not anchor["uri"]:
        return None
    key = json.dumps([sig_rule, anchor["uri"], sig_target, sig_value or None],
                     ensure_ascii=False, separators=(",", ":"))
    return f"signature:{key}"


def _signature_owner(source: str | None) -> str:
    """Ownership is rule/URI/target; value scopes only filter the action."""
    if source is None or not source.startswith("signature:"):
        return source or ""
    try:
        parts = json.loads(source.removeprefix("signature:"))
        return json.dumps(parts[:3], ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return source


def _signature_owned_alerts(alerts: list[dict], lab: str | None,
                            source: str) -> list[dict]:
    """Fill open alerts on labeling; clear only labels owned by the action."""
    owner = _signature_owner(source)
    if lab:
        return [a for a in alerts
                if a["label"] is None
                or _signature_owner(a.get("label_source")) == owner]
    return [a for a in alerts if _signature_owner(a.get("label_source")) == owner]


def _signature_action_alerts(pid: int, uid: str, sig_rule: int,
                             sig_target: str, sig_value: str,
                             lab: str | None, source: str) -> list[dict]:
    """Matching alerts on one request that this action may fill or clear."""
    want = sig_value or None
    alerts = [a for a in db.request_alerts(pid, uid)
              if a["rule_id"] == sig_rule and a["target"] == sig_target]
    if want is not None:
        alerts = [a for a in alerts if _alert_value(a) == want]
    return _signature_owned_alerts(alerts, lab, source)


def _signature_action_selection(pid: int, uid: str, sig_rule: int,
                                sig_target: str, sig_value: str,
                                lab: str | None, source: str) -> list[dict]:
    """Every alert a signature action would touch: the anchor request plus
    its siblings. One selection, shared by the apply path and the preview
    (UX plan 1.4) so the two cannot drift."""
    sibs = analysis.signature_siblings(pid, uid, sig_rule, sig_target,
                                       sig_value or None)
    alerts: list[dict] = []
    for target_uid in [uid, *(s["unique_id"] for s in sibs)]:
        alerts += _signature_action_alerts(pid, target_uid, sig_rule,
                                           sig_target, sig_value, lab, source)
    return alerts


def _propagate_signature_label(pid: int, uid: str, sig_rule: int,
                                sig_target: str, sig_value: str,
                                lab: str | None, note: str | None,
                                source: str) -> None:
    """Fill or clear only alerts owned by this signature action.

    Other targets and explicit judgments on the anchor or siblings are never touched.
    """
    alerts = _signature_action_selection(pid, uid, sig_rule, sig_target,
                                         sig_value, lab, source)
    db.bulk_set_alert_label(pid, [a["id"] for a in alerts], lab, note,
                            source if lab else None)


@app.post("/p/{pid}/req/{uid}/label-group")
def label_alert_group_route(pid: int, uid: str, request: Request,
                             rule_id: int = Form(...), target: str = Form(""),
                             matched_value: str = Form(""),
                             full_value: str = Form(""),
                             label: str = Form(""), note: str = Form("")):
    """Per-match-group verdict: label only this (rule, target, value) alert group
    on this request — the precise, parameter-scoped judgment unit."""
    err = _missing_label_error(label)
    if err:
        return HTMLResponse(err, status_code=400)
    if not _request_exists(pid, uid):
        return HTMLResponse("Unknown request id", status_code=404)
    lab = _clean_label(label)
    if lab is not None and lab not in VERDICT_VALUES:
        return HTMLResponse(f"Unknown verdict: {label}", status_code=400)
    mv = None if matched_value == "" or matched_value == "None" else matched_value
    fv = None if full_value == "" or full_value == "None" else full_value
    db.label_alert_group(pid, uid, rule_id, target, mv, fv, lab, note or None)
    return _request_respond(request, pid, uid, rule_id, target, fv or mv or "")


# ------------------------------------------------------------ clusters

@app.get("/p/{pid}/clusters")
def clusters_redirect(request: Request, pid: int):
    """Old bookmark: the by-rule ranking is the Worklist's 'by rule' lens."""
    query = request.url.query
    target = f"/p/{pid}?lens=rules" + (f"&{query}" if query else "")
    return RedirectResponse(target, status_code=302)


@app.get("/p/{pid}/cluster/{rid}", response_class=HTMLResponse)
def cluster_detail(request: Request, pid: int, rid: int, threshold: int = 5,
                   show: str = ""):
    cctx = _cluster_ctx(pid, rid, threshold, show)
    if cctx is None:
        return HTMLResponse("No alerts for this rule", status_code=404)
    return templates.TemplateResponse(request, "cluster_detail.html", ctx(request, pid, **cctx))


def _cluster_respond(request: Request, pid: int, rid: int, threshold: int = 5,
                     show: str = "", undo: dict | None = None):
    """After a labeling action: HTMX gets the re-rendered partial (in-place
    swap, scroll position preserved); plain POSTs get the redirect fallback.

    `undo` describes a just-applied NEW verdict pattern: htmx responses
    carry it in an X-FPWB-Undo header (the toast script reads it after the
    swap), plain redirects carry it as one-time query params."""
    if _is_htmx(request):
        cctx = _cluster_ctx(pid, rid, threshold, show)
        if cctx is None:
            return HTMLResponse("No alerts for this rule", status_code=404)
        c = ctx(request, pid, **cctx)
        c["nav_oob"] = True   # also refresh the top-nav label counters (OOB)
        headers = {"X-FPWB-Undo": _undo_header(undo)} if undo else None
        return templates.TemplateResponse(request, "partials/cluster_content.html",
                                          c, headers=headers)
    return _redirect_back(request, f"/p/{pid}/cluster/{rid}", undo)


def _undo_header(undo: dict) -> str:
    """Header format: vid;n;urlencoded-desc (semicolons in desc are escaped
    by the quoting, so splitting on ';' is safe)."""
    from urllib.parse import quote
    return f"{undo['vid']};{undo['n']};{quote(str(undo['desc']), safe='')}"


@app.get("/p/{pid}/cluster/{rid}/combo", response_class=HTMLResponse)
def combo_alerts(request: Request, pid: int, rid: int, uri: str, target: str):
    """Drill-down into one (URI, target) sub-split row: every alert behind it.

    A pattern row (ids collapsed to {id}) hides N literal URIs — this view
    shows them again, each with its matched payload and a link to the request,
    so the analyst can inspect what the collapse grouped together."""
    alerts = analysis.alerts_for_combo(pid, rid, uri, target)
    if not alerts:
        return HTMLResponse("No alerts for this combo", status_code=404)
    alerts.sort(key=lambda a: (a["uri"], a["unique_id"]))
    uids = {a["unique_id"] for a in alerts}
    return templates.TemplateResponse(request, "combo_alerts.html", ctx(
        request, pid, rid=rid, uri=uri, target=target, alerts=alerts,
        n_requests=len(uids), is_pattern="{" in uri))


def _live_verdict(pid: int, kind: str, value: str) -> dict | None:
    return next((v for v in db.verdicts(pid)
                 if v["kind"] == kind and v["value"] == value), None)


def _broad_action_alerts(alerts: list[dict], lab: str | None,
                         previous: dict | None) -> list[dict]:
    """Select alerts owned by this pattern action, plus open alerts to fill.

    Explicit judgments have NULL label_source and are never selected by a
    pattern re-judgment or clear, even when their label matches the pattern.
    """
    if previous is None:
        return _unreviewed(alerts) if lab else []
    previous_source = f"verdict:{previous['id']}"
    if lab:
        return [a for a in alerts
                if a["label"] is None or a.get("label_source") == previous_source]
    return [a for a in alerts if a.get("label_source") == previous_source]


def _preview_response(alerts: list[dict], lab: str | None) -> HTMLResponse:
    """UX plan 1.4: the blast radius before a broad action — computed from
    the SAME selection the apply path uses, so the preview cannot drift
    from the action. Facts only (preservation semantics differ per
    selection path and are stated in the form copy). Mutates nothing."""
    verb = "clear" if lab is None else "label"
    n = len(alerts)
    reqs = len({a["unique_id"] for a in alerts})
    rules = len({a["rule_id"] for a in alerts})
    unrev = sum(1 for a in alerts if a["label"] is None)
    plural = lambda c, w: f"{w}{'' if c == 1 else 's'}"
    return HTMLResponse(
        f'<p class="ok preview-note">Would {verb} <b>{n}</b> '
        f'{plural(n, "alert")} across <b>{reqs}</b> '
        f'{plural(reqs, "request")} and <b>{rules}</b> '
        f'{plural(rules, "rule")} — {unrev} currently unreviewed, '
        f'{n - unrev} already judged.</p>')


def _combo_alerts_to_label(pid: int, rid: int, uri: str, target: str,
                           pattern: str, lab: str | None,
                           apply_matches: bool, previous: dict | None) -> list[dict]:
    """Which alerts a combo verdict touches.

    A row covering one literal URI is explicit: it labels what it shows.
    Rows covering several literal URIs and propagated actions are broad:
    they preserve explicit judgments instead of overwriting them."""
    if apply_matches:
        alerts = analysis.alerts_for_pattern(pid, "combo", pattern)
        return _broad_action_alerts(alerts, lab, previous)
    alerts = analysis.alerts_for_combo(pid, rid, uri, target)
    if len({a["uri"] for a in alerts}) <= 1:
        return alerts
    return _broad_action_alerts(alerts, lab, previous)


@app.post("/p/{pid}/cluster/{rid}/label-combo")
def cluster_label_combo(pid: int, rid: int, request: Request,
                        uri: str = Form(""), target: str = Form(""),
                        label: str = Form(""), note: str = Form(""),
                        apply_matches: bool = Form(False), show: str = Form(""),
                        preview: bool = Form(False)):
    """Fine-grained labeling: label the alerts of one (URI, target) sub-split.

    Records a generalizable COMBO verdict pattern. New broad actions fill only
    UNREVIEWED alerts. Re-judgment updates alerts owned by the previous pattern;
    explicit judgments are preserved. Clearing withdraws the pattern and removes
    only labels owned by it, within this rule or across ANY rule when propagated."""
    err = _missing_label_error(label)
    if err:
        return HTMLResponse(err, status_code=400)
    if not _cluster_exists(pid, rid):
        return HTMLResponse("No alerts for this rule", status_code=404)
    lab = _clean_label(label)
    if lab is not None and lab not in VERDICT_VALUES:
        return HTMLResponse(f"Unknown verdict: {label}", status_code=400)
    pattern = f"{uri}\t{target}"
    previous = _live_verdict(pid, "combo", pattern)
    if preview:
        # UX plan 1.4: blast radius first, from the apply path's own
        # selection; no verdict is recorded and nothing is labeled.
        alerts = _combo_alerts_to_label(pid, rid, uri, target, pattern, lab,
                                        apply_matches, previous)
        return _preview_response(alerts, lab)
    if lab is not None:
        err = _justification_error(note)
        if err:
            return HTMLResponse(err, status_code=400)
    source = None
    if lab:
        verdict_id = db.add_verdict(pid, "combo", pattern, lab, note or None)
        source = f"verdict:{verdict_id}"
    alerts = _combo_alerts_to_label(pid, rid, uri, target, pattern, lab,
                                    apply_matches, previous)
    db.bulk_set_alert_label(pid, [a["id"] for a in alerts], lab, note or None, source)
    if lab is None and previous is not None:
        db.delete_verdict(pid, previous["id"])
    # Undo is offered only for a NEW pattern: a re-judgment replaces the
    # previous verdict record, so there is no prior state left to restore.
    undo = ({"vid": verdict_id, "n": len(alerts),
             "desc": f"{uri} {target}".strip()}
            if lab and previous is None else None)
    return _cluster_respond(request, pid, rid, show=show, undo=undo)


def _value_alerts_to_label(pid: int, rid: int, value: str, kind: str,
                           lab: str | None, apply_matches: bool,
                           previous: dict | None) -> list[dict]:
    """Which alerts a payload/param verdict touches: the cluster's alerts, or
    with apply_matches the open and previously pattern-owned occurrences under
    ANY rule. Clear removes only labels owned by the withdrawn pattern."""
    if apply_matches:
        alerts = analysis.alerts_for_pattern(pid, kind, value)
        return _broad_action_alerts(alerts, lab, previous)
    if kind == "param":
        wanted = (f"ARGS:{value}", f"ARGS_NAMES:{value}")
        return [a for a in db.alerts_iter(pid, rid) if a["target"] in wanted]
    return analysis.alerts_for_value(pid, rid, value)


@app.post("/p/{pid}/cluster/{rid}/label-value")
def cluster_label_value(pid: int, rid: int, request: Request,
                        value: str = Form(""),
                        label: str = Form(""), note: str = Form(""),
                        apply_matches: bool = Form(False),
                        as_param: bool = Form(False), show: str = Form(""),
                        preview: bool = Form(False)):
    """Fine-grained labeling: label the alerts carrying one payload value.

    Two scopes:
    - content (default): the exact payload string, wherever it occurs
    - parameter (as_param, offered when the value IS a parameter name):
      the whole parameter — ARGS:<name> and ARGS_NAMES:<name> — because FPing
      'fields[]' means 'this parameter is benign', which must cover its value
      alerts too, not just the name echo.
    New broad actions fill only unreviewed matches. Re-judgment updates only
    alerts owned by the previous pattern; explicit judgments are preserved.
    Clearing withdraws the pattern and removes only its owned labels."""
    err = _missing_label_error(label)
    if err:
        return HTMLResponse(err, status_code=400)
    if not _cluster_exists(pid, rid):
        return HTMLResponse("No alerts for this rule", status_code=404)
    lab = _clean_label(label)
    if lab is not None and lab not in VERDICT_VALUES:
        return HTMLResponse(f"Unknown verdict: {label}", status_code=400)
    kind = "param" if as_param else "payload"
    previous = _live_verdict(pid, kind, value)
    if preview:
        # UX plan 1.4: blast radius first, from the apply path's own
        # selection; no verdict is recorded and nothing is labeled.
        alerts = _value_alerts_to_label(pid, rid, value, kind, lab,
                                        apply_matches, previous)
        return _preview_response(alerts, lab)
    if lab is not None:
        err = _justification_error(note)
        if err:
            return HTMLResponse(err, status_code=400)
    source = None
    if lab:
        verdict_id = db.add_verdict(pid, kind, value, lab, note or None)
        source = f"verdict:{verdict_id}"
    alerts = _value_alerts_to_label(pid, rid, value, kind, lab,
                                    apply_matches, previous)
    db.bulk_set_alert_label(pid, [a["id"] for a in alerts], lab, note or None, source)
    if lab is None and previous is not None:
        db.delete_verdict(pid, previous["id"])
    undo = ({"vid": verdict_id, "n": len(alerts), "desc": value}
            if lab and previous is None else None)
    return _cluster_respond(request, pid, rid, show=show, undo=undo)


@app.post("/p/{pid}/label-value")
def label_value_project(pid: int, request: Request,
                        value: str = Form(...), label: str = Form(""),
                        note: str = Form(""), as_param: bool = Form(False),
                        preview: bool = Form(False)):
    """Project-scoped payload/parameter verdict — the pivot-flow entry point
    (the verdict card on Explore/Correlate posts here).

    Broad by construction, like the cluster form with "all occurrences":
    fills unreviewed matches and alerts owned by the previous pattern under
    ANY rule; explicit judgments are preserved. Last judgment wins for the
    pattern; clearing withdraws it into the Deleted-verdicts ledger."""
    err = _missing_label_error(label)
    if err:
        return HTMLResponse(err, status_code=400)
    lab = _clean_label(label)
    if lab is not None and lab not in VERDICT_VALUES:
        return HTMLResponse(f"Unknown verdict: {label}", status_code=400)
    if not value:
        return HTMLResponse("Missing value", status_code=400)
    kind = "param" if as_param else "payload"
    previous = _live_verdict(pid, kind, value)
    if preview:
        # UX plan 1.4: blast radius first, from the apply path's own
        # selection; no verdict is recorded and nothing is labeled.
        alerts = _broad_action_alerts(
            analysis.alerts_for_pattern(pid, kind, value), lab, previous)
        return _preview_response(alerts, lab)
    if lab is not None:
        err = _justification_error(note)
        if err:
            return HTMLResponse(err, status_code=400)
    source = None
    if lab:
        verdict_id = db.add_verdict(pid, kind, value, lab, note or None)
        source = f"verdict:{verdict_id}"
    alerts = _broad_action_alerts(
        analysis.alerts_for_pattern(pid, kind, value), lab, previous)
    db.bulk_set_alert_label(pid, [a["id"] for a in alerts], lab, note or None, source)
    if lab is None and previous is not None:
        db.delete_verdict(pid, previous["id"])
    undo = ({"vid": verdict_id, "n": len(alerts), "desc": value}
            if lab and previous is None else None)
    return _redirect_back(request, f"/p/{pid}/judgments", undo)


# -------------------------------------------------------------- hotspots

@app.get("/p/{pid}/hotspots")
def hotspots_redirect(request: Request, pid: int):
    """Old bookmark: the (endpoint, target) worklist is the Worklist's
    'by endpoint' lens."""
    query = request.url.query
    target = f"/p/{pid}?lens=endpoints" + (f"&{query}" if query else "")
    return RedirectResponse(target, status_code=302)


# -------------------------------------------------------------- coverage

@app.get("/p/{pid}/coverage", response_class=HTMLResponse)
def coverage(request: Request, pid: int, threshold: int = 5):
    """What the analyst's own (900-series) rules cover, and whether CRS still
    fires on the same endpoints — a rule that fires there monitors but
    silences nothing."""
    return templates.TemplateResponse(request, "coverage.html", ctx(
        request, pid, rules=analysis.custom_rules(pid, threshold),
        gaps=analysis.coverage_gaps(pid, threshold), threshold=threshold))


@app.get("/p/{pid}/custom-rules")
def custom_rules_redirect(request: Request, pid: int):
    """Old bookmark: 'Your rules' is now the Coverage stage."""
    query = request.url.query
    target = f"/p/{pid}/coverage" + (f"?{query}" if query else "")
    return RedirectResponse(target, status_code=302)


# ----------------------------------------------------------- correlate

@app.get("/p/{pid}/correlate", response_class=HTMLResponse)
def correlate(request: Request, pid: int, kind: str = "value", value: str = "",
              target: str = "", threshold: int = 5):
    """The 'Correlate' pivot: every request sharing one value (IP, payload,
    endpoint pattern, (endpoint, target) combo, target) — reached from any
    pivotable value on the request / cluster / hotspots pages."""
    rep = analysis.correlate(pid, kind, value, target, threshold)
    if rep is None:
        return HTMLResponse("Nothing to correlate — give a value (?kind=…&value=…)",
                            status_code=400)
    return templates.TemplateResponse(request, "correlate.html", ctx(
        request, pid, rep=rep, threshold=threshold,
        pivot_card=_pivot_card(pid, value) if kind == "value" else None))


# --------------------------------------------------------------- explore

def _pivot_card(pid: int, value: str) -> dict | None:
    """Context for the pivot verdict card: the pivoted value, its live
    verdict pattern (payload/param, with coverage) if one exists, and
    whether the value is a parameter name (so the form can offer parameter
    scope). Parameter names surface as values via ARGS_NAMES echoes, so
    both verdict kinds are matched."""
    if not value:
        return None
    verdict = None
    for v in analysis.verdicts_with_coverage(pid):
        if v["value"] == value and v["kind"] in ("payload", "param"):
            verdict = v
            break
    return {"value": value, "verdict": verdict,
            "is_param": analysis.is_param_name(pid, value)}


@app.get("/p/{pid}/explore", response_class=HTMLResponse)
def explore(request: Request, pid: int, view: str = "pivot", dim: str = "target",
            q: str = "", threshold: int = 5, score: str = "", label: str = "",
            limit: int = 100, page: int = 1):
    """The same evidence from another angle: the raw request table, the
    pivot explorer, outliers, duplicates, and source-IP overview."""
    if view not in ("requests", "pivot", "outliers", "duplicates", "ips"):
        return HTMLResponse("Unknown explore view", status_code=400)
    if view == "pivot" and dim not in analysis.DIMENSIONS:
        return HTMLResponse("Unknown pivot dimension", status_code=400)
    extra: dict = {"pivot": {"rows": [], "alerts": 0, "mass": 0,
                             "requests": 0, "blocked": 0},
                   "outliers": [], "dups": None, "ips": [],
                   "rows": [], "total": 0, "page": 1, "pages": 1}
    if view == "requests":
        try:
            rows, total, page, pages = _request_rows(pid, score, label, q,
                                                     limit, page)
        except ValueError:
            # UX plan 0.4: never a 500, never a bare error page — re-render
            # the view with the syntax guidance inline, the analyst's other
            # filters preserved, and the invalid value echoed back.
            rows, total, page, pages = [], 0, 1, 1
            extra["filter_error"] = (
                f"Invalid score filter {score!r} — use ge:N (score at least N) "
                "or N (exact score).")
        extra.update(rows=rows, total=total, score=score, label=label,
                     limit=limit, page=page, pages=pages)
    elif view == "pivot":
        extra["pivot"] = analysis.pivot(pid, dim, q or None, threshold)
    elif view == "outliers":
        extra["outliers"] = analysis.outliers(pid)
    elif view == "duplicates":
        extra["dups"] = analysis.duplicates_report(pid)
    else:
        extra["ips"] = analysis.ip_overview(pid, threshold)
    return templates.TemplateResponse(request, "explore.html", ctx(
        request, pid, dims=analysis.DIMENSIONS, dim=dim, q=q, view=view,
        threshold=threshold, dim_help=analysis.DIMENSION_HELP.get(dim, ""),
        pivot_card=(
            _pivot_card(pid, q)
            if view == "pivot" and dim == "value" and q else None),
        **extra))


@app.get("/p/{pid}/hunt")
def hunt_redirect(request: Request, pid: int):
    """Old bookmark: the hunt views are now Explore views."""
    query = request.url.query
    target = f"/p/{pid}/explore" + (f"?{query}" if query else "")
    return RedirectResponse(target, status_code=302)


# ----------------------------------------------------------- quick jump

@app.get("/p/{pid}/search")
def quick_search(request: Request, pid: int, q: str = ""):
    """Quick-jump (Ctrl+K) backend: substring search across rules, requests,
    and payload values. JSON for the palette; fewer than 2 characters
    answers empty (no scan on every keystroke)."""
    if db.get_project(pid) is None:
        return HTMLResponse("Unknown project", status_code=404)
    q = q.strip()
    if len(q) < 2:
        return {"q": q, "rules": [], "requests": [], "values": []}
    return db.search_project(pid, q)


# ------------------------------------------------------------- judgments

@app.get("/p/{pid}/judgments", response_class=HTMLResponse)
def judgments(request: Request, pid: int):
    """All recorded verdict patterns with their live cross-rule coverage."""
    return templates.TemplateResponse(request, "judgments.html", ctx(
        request, pid, verdicts=analysis.verdicts_with_coverage(pid),
        deleted=analysis.deleted_verdicts_with_coverage(pid)))


@app.get("/p/{pid}/verdicts")
def verdicts_redirect(request: Request, pid: int):
    """Old bookmark: the verdict patterns page is now Judgments."""
    query = request.url.query
    target = f"/p/{pid}/judgments" + (f"?{query}" if query else "")
    return RedirectResponse(target, status_code=302)


@app.post("/p/{pid}/judgments/{vid}/delete")
@app.post("/p/{pid}/verdicts/{vid}/delete")
def verdict_delete(pid: int, vid: int, request: Request):
    """Withdraw a verdict pattern. The labels it applied stay operative, and
    the recorded judgment moves to the Deleted-verdicts ledger with its
    reason and the live count of what it left behind — nothing is orphaned."""
    db.delete_verdict(pid, vid)
    return _redirect_back(request, f"/p/{pid}/judgments")


@app.post("/p/{pid}/judgments/{vid}/undo")
def verdict_undo(pid: int, vid: int, request: Request):
    """Undo a just-applied pattern verdict (the toast's Undo button):
    clear the labels this verdict owns and withdraw the pattern.

    Unlike plain withdrawal, undo removes the labels too — but only the
    ones owned by this verdict (label_source = verdict:<id>). Explicit
    judgments and other patterns' labels are never touched."""
    if db.get_project(pid) is None:
        return HTMLResponse("Unknown project", status_code=404)
    db.clear_verdict_labels(pid, vid)
    db.delete_verdict(pid, vid)
    return _redirect_back(request, f"/p/{pid}/judgments")

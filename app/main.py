"""CRS False-Positive Workbench — FastAPI application.

Local single-user tool. Run:  .venv/bin/uvicorn app.main:app --reload
"""
from __future__ import annotations

import json
import os
import secrets
import time

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import analysis, db, kb
from .parsers import caddy_apps, ingest, ingest_caddy, is_caddy_log

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DEMO_DIR = os.path.join(os.path.dirname(APP_DIR), "demo")
STAGING_DIR = os.path.join(os.path.dirname(APP_DIR), ".staging")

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
app.mount("/static", StaticFiles(directory=os.path.join(APP_DIR, "static")), name="static")

# schema migrations run once per process start (reload re-runs this), so an
# existing workbench.db gains new columns before the first request touches them
db.init_db()

LABELS = [("false-positive", "False positive"), ("true-positive", "True positive"),
          ("suspicious", "Suspicious"), (None, "Unreviewed")]


# ------------------------------------------------------------- helpers

def ctx(request: Request, pid: int | None = None, **extra):
    base = {"request": request, "labels": LABELS}
    if pid is not None:
        base["project"] = db.get_project(pid)
        base["label_summary"] = analysis.label_summary(pid)
    base.update(extra)
    return base


def _clean_label(label: str) -> str | None:
    """Form label -> stored label ('' / 'unreviewed' / 'none' mean: clear)."""
    return None if label in ("", "unreviewed", "none") else label


def _redirect_back(request: Request, fallback: str):
    ref = request.headers.get("referer") or fallback
    return RedirectResponse(ref, status_code=303)


def _is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def _cluster_ctx(pid: int, rid: int, threshold: int = 5) -> dict | None:
    """Shared context for the cluster page and its HTMX partials."""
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
            "group_rules": sorted(same_sig)}


# ---------------------------------------------------------------- home

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    db.init_db()
    return templates.TemplateResponse(request, "home.html", ctx(request, projects=db.projects()))


@app.post("/projects/create")
async def create_project(request: Request, name: str = Form(...),
                         access_log: UploadFile = File(...),
                         error_log: UploadFile | None = File(None)):
    """Create a project from uploaded logs.

    Accepts the netnea pair (extended Apache access log + ModSecurity error
    log) or Caddy JSON logs (Coraza WAF, one or more files) — the format is
    detected per file and Caddy files are merged. A Caddy log serving
    several apps goes to a host picker: one project, one app.
    """
    access_text = _decode_log(await access_log.read())
    error_text = ""
    if error_log is not None and error_log.filename:
        error_text = _decode_log(await error_log.read())
    texts = [t for t in (access_text, error_text) if t and t.strip()]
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
    res = ingest(access_text, error_text)
    return _finish_create(request, name, res)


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


# ----------------------------------------------------------- dashboard

@app.get("/p/{pid}", response_class=HTMLResponse)
def dashboard(request: Request, pid: int, threshold: int = 5, label: str = "all"):
    derived = analysis.request_stats(pid)
    rows = _filter_by_verdict(list(db.requests_iter(pid)), derived, label)
    dist = analysis.distribution(rows)
    blocked = analysis.blocked_count(rows, threshold)
    return templates.TemplateResponse(request, "dashboard.html", ctx(
        request, pid,
        dist=dist, blocked=blocked, threshold=threshold, label=label,
        clusters=analysis.clusters(pid)[:12],
        dist_json=json.dumps(sorted(dist["freq"].items())),
        verify=db.get_project(pid)["verify"],
    ))


def _filter_by_verdict(rows: list[dict], derived: dict, label: str) -> list[dict]:
    """Filter requests by DERIVED verdict (computed from alert labels)."""
    if not label or label == "all":
        return rows
    want = label.split(":", 1)[1] if label.startswith("label:") else label
    return [r for r in rows
            if derived.get(r["unique_id"], {}).get("verdict", "no-alerts") == want]


@app.get("/p/{pid}/partial/blocked", response_class=HTMLResponse)
def partial_blocked(request: Request, pid: int, threshold: int = 5, label: str = "all"):
    derived = analysis.request_stats(pid)
    rows = _filter_by_verdict(list(db.requests_iter(pid)), derived, label)
    blocked = analysis.blocked_count(rows, threshold)
    pct = 100.0 * blocked / len(rows) if rows else 0
    return templates.TemplateResponse(request, "partials/blocked.html", {
        "request": request, "blocked": blocked, "pct": round(pct, 2),
        "threshold": threshold, "total": len(rows)})


# ------------------------------------------------------------ requests

def _score_filter(rows: list[dict], score: str) -> list[dict]:
    """'' = all; 'ge:N' = score at least N; 'N' = exact score."""
    if not score:
        return rows
    if score.startswith("ge:"):
        want = int(score[3:])
        return [r for r in rows if (r["score_in"] or 0) >= want]
    want = int(score)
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


@app.get("/p/{pid}/requests", response_class=HTMLResponse)
def requests_list(request: Request, pid: int, score: str = "", label: str = "",
                  q: str = "", limit: int = 100):
    derived = analysis.request_stats(pid)
    rows = _score_filter(list(db.requests_iter(pid)), score)
    rows = _filter_by_verdict(rows, derived, label)
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in (r["uri"] or "").lower() or ql in (r["unique_id"] or "").lower()]
    total = len(rows)
    rows = _enrich_verdicts(rows[:limit], derived)
    return templates.TemplateResponse(request, "requests.html", ctx(
        request, pid, rows=rows, total=total, score=score, label=label, q=q, limit=limit))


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
                                           "tp": 0, "suspicious": 0, "fp": 0,
                                           "unreviewed": 0})
    # known payload verdict patterns touching this request (the "relate" hints)
    values = _request_values(evidence)
    payload_verdicts = {v["value"]: v for v in db.verdicts(pid)
                        if v["kind"] == "payload" and v["value"] in values}
    return ctx(request, pid, req=req, evidence=evidence, siblings=siblings,
               sig_rule=sig_rule, sig_target=sig_target, sig_value=sig_value,
               payload_verdicts=payload_verdicts, rstats=stats)


def _request_respond(request: Request, pid: int, uid: str):
    """HTMX: re-render the request content in place; otherwise redirect back."""
    if _is_htmx(request):
        req = db.get_request(pid, uid)
        if req is None:
            return HTMLResponse("Unknown request id", status_code=404)
        c = _request_ctx(request, pid, req, 0, "", "")
        return templates.TemplateResponse(request, "partials/request_content.html", c)
    return _redirect_back(request, f"/p/{pid}/req/{uid}")


@app.post("/p/{pid}/req/{uid}/label")
def label_request(pid: int, uid: str, request: Request,
                  label: str = Form(...), note: str = Form(""),
                  propagate: bool = Form(False),
                  sig_rule: int = Form(0), sig_target: str = Form(""),
                  sig_value: str = Form("")):
    """Whole-request convenience: labels ALL alerts of this request.

    For finer judgment use the per-match-group forms in the score breakdown —
    labeling one parameter does NOT confirm the others."""
    lab = _clean_label(label)
    db.set_request_label(pid, uid, lab, note or None)
    if propagate and lab and sig_rule and sig_target:
        _propagate_signature_label(pid, uid, sig_rule, sig_target,
                                   sig_value, lab, note or None)
    return _request_respond(request, pid, uid)


def _propagate_signature_label(pid: int, uid: str, sig_rule: int,
                                sig_target: str, sig_value: str,
                                lab: str, note: str | None) -> None:
    """Propagate a signature verdict precisely: the same (rule, target, value)
    alert group on each sibling request — never the sibling's other alerts."""
    sibs = analysis.signature_siblings(pid, uid, sig_rule, sig_target,
                                        sig_value or None)
    want = sig_value or None
    for s in sibs:
        alerts = [a for a in db.request_alerts(pid, s["unique_id"])
                  if a["rule_id"] == sig_rule and a["target"] == sig_target]
        if want is not None:
            alerts = [a for a in alerts
                      if (a["full_value"] if a["full_value"] is not None
                          else a["matched_value"]) == want]
        db.bulk_set_alert_label(pid, [a["id"] for a in alerts], lab, note)


@app.post("/p/{pid}/req/{uid}/label-group")
def label_alert_group_route(pid: int, uid: str, request: Request,
                             rule_id: int = Form(...), target: str = Form(""),
                             matched_value: str = Form(""),
                             full_value: str = Form(""),
                             label: str = Form(...), note: str = Form("")):
    """Per-match-group verdict: label only this (rule, target, value) alert group
    on this request — the precise, parameter-scoped judgment unit."""
    lab = _clean_label(label)
    mv = None if matched_value == "" or matched_value == "None" else matched_value
    fv = None if full_value == "" or full_value == "None" else full_value
    db.label_alert_group(pid, uid, rule_id, target, mv, fv, lab, note or None)
    return _request_respond(request, pid, uid)


# ------------------------------------------------------------ clusters

@app.get("/p/{pid}/clusters", response_class=HTMLResponse)
def clusters(request: Request, pid: int):
    cs = analysis.clusters(pid)
    next_up = []
    for c in cs:
        if c["n_fp"]:
            next_up.append({"rule_id": c["rule_id"], "msg": c["msg"],
                            "n_fp": c["n_fp"], "mass_fp": c["mass_fp"]})
    next_up.sort(key=lambda x: -x["mass_fp"])
    return templates.TemplateResponse(request, "clusters.html", ctx(
        request, pid, clusters=cs, next_up=next_up,
        has_fp_labels=any(c["n_fp"] for c in cs)))


@app.get("/p/{pid}/cluster/{rid}", response_class=HTMLResponse)
def cluster_detail(request: Request, pid: int, rid: int, threshold: int = 5):
    cctx = _cluster_ctx(pid, rid, threshold)
    if cctx is None:
        return HTMLResponse("No alerts for this rule", status_code=404)
    return templates.TemplateResponse(request, "cluster_detail.html", ctx(request, pid, **cctx))


def _cluster_respond(request: Request, pid: int, rid: int, threshold: int = 5):
    """After a labeling action: HTMX gets the re-rendered partial (in-place
    swap, scroll position preserved); plain POSTs get the redirect fallback."""
    if _is_htmx(request):
        cctx = _cluster_ctx(pid, rid, threshold)
        if cctx is None:
            return HTMLResponse("No alerts for this rule", status_code=404)
        return templates.TemplateResponse(request, "partials/cluster_content.html",
                                          ctx(request, pid, **cctx))
    return _redirect_back(request, f"/p/{pid}/cluster/{rid}")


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


@app.post("/p/{pid}/cluster/{rid}/bulk-label")
def cluster_bulk_label(pid: int, rid: int, request: Request,
                       label: str = Form(...), note: str = Form("")):
    """Labels ALL alerts of the cluster (the whole-rule convenience)."""
    lab = _clean_label(label)
    alerts = analysis.alerts_for_cluster(pid, rid)
    db.bulk_set_alert_label(pid, [a["id"] for a in alerts], lab, note or None)
    return _cluster_respond(request, pid, rid)


def _pattern_row_alerts(pid: int, alerts: list[dict], pattern: str,
                        lab: str | None) -> list[dict]:
    """A pattern row is a broad brush: it only fills UNREVIEWED alerts — a
    judgment already made on an individual request (a TP hiding in the group)
    is never silently overwritten. Clearing the brush only undoes what it
    filled: the alerts still carrying the pattern's recorded label. Anything
    judged differently survives the clear."""
    if lab:
        return [a for a in alerts if a["label"] is None]
    prev = next((v for v in db.verdicts(pid)
                 if v["kind"] == "combo" and v["value"] == pattern), None)
    want = prev["label"] if prev else None
    return [a for a in alerts if a["label"] == want]


def _combo_alerts_to_label(pid: int, rid: int, uri: str, target: str,
                           pattern: str, lab: str | None,
                           apply_matches: bool) -> list[dict]:
    """Which alerts a combo verdict touches.

    A literal row is precise: it labels what it shows. With apply_matches the
    verdict propagates to every alert with this (URI, target) under ANY rule."""
    if apply_matches and lab:
        return analysis.alerts_for_pattern(pid, "combo", pattern)
    alerts = analysis.alerts_for_combo(pid, rid, uri, target)
    if "{" not in uri:
        return alerts
    return _pattern_row_alerts(pid, alerts, pattern, lab)


@app.post("/p/{pid}/cluster/{rid}/label-combo")
def cluster_label_combo(pid: int, rid: int, request: Request,
                        uri: str = Form(""), target: str = Form(""),
                        label: str = Form(...), note: str = Form(""),
                        apply_matches: bool = Form(False)):
    """Fine-grained labeling: label the alerts of one (URI, target) sub-split.

    Records a generalizable COMBO verdict pattern. With apply_matches, the
    verdict propagates to every alert with this (URI, target) under ANY rule.
    Pattern rows ({id}-collapsed, query-stripped) are a broad brush: they only
    fill UNREVIEWED alerts — a judgment already made on an individual request
    (a TP hiding in the group) is never silently overwritten."""
    lab = _clean_label(label)
    pattern = f"{uri}\t{target}"
    if lab:
        db.add_verdict(pid, "combo", pattern, lab, note or None)
    alerts = _combo_alerts_to_label(pid, rid, uri, target, pattern, lab, apply_matches)
    db.bulk_set_alert_label(pid, [a["id"] for a in alerts], lab, note or None)
    return _cluster_respond(request, pid, rid)


def _value_alerts_to_label(pid: int, rid: int, value: str, kind: str,
                           lab: str | None, apply_matches: bool) -> list[dict]:
    """Which alerts a payload/param verdict touches: the cluster's alerts, or
    with apply_matches every occurrence under ANY rule."""
    if apply_matches and lab:
        return analysis.alerts_for_pattern(pid, kind, value)
    if kind == "param":
        wanted = (f"ARGS:{value}", f"ARGS_NAMES:{value}")
        return [a for a in db.alerts_iter(pid, rid) if a["target"] in wanted]
    return analysis.alerts_for_value(pid, rid, value)


@app.post("/p/{pid}/cluster/{rid}/label-value")
def cluster_label_value(pid: int, rid: int, request: Request,
                        value: str = Form(""),
                        label: str = Form(...), note: str = Form(""),
                        apply_matches: bool = Form(False),
                        as_param: bool = Form(False)):
    """Fine-grained labeling: label the alerts carrying one payload value.

    Two scopes:
    - content (default): the exact payload string, wherever it occurs
    - parameter (as_param, offered when the value IS a parameter name):
      the whole parameter — ARGS:<name> and ARGS_NAMES:<name> — because FPing
      'fields[]' means 'this parameter is benign', which must cover its value
      alerts too, not just the name echo.
    With apply_matches, either scope propagates across ALL rules."""
    lab = _clean_label(label)
    kind = "param" if as_param else "payload"
    if lab:
        db.add_verdict(pid, kind, value, lab, note or None)
    alerts = _value_alerts_to_label(pid, rid, value, kind, lab, apply_matches)
    db.bulk_set_alert_label(pid, [a["id"] for a in alerts], lab, note or None)
    return _cluster_respond(request, pid, rid)


# -------------------------------------------------------------- hotspots

@app.get("/p/{pid}/hotspots", response_class=HTMLResponse)
def hotspots(request: Request, pid: int, threshold: int = 5):
    """The tuning worklist: (endpoint, target) tuples by CRS alert mass,
    with the analyst's own custom-rule coverage."""
    return templates.TemplateResponse(request, "hotspots.html", ctx(
        request, pid, rows=analysis.hotspots(pid),
        gaps=analysis.coverage_gaps(pid, threshold)))


# -------------------------------------------------------------- your rules

@app.get("/p/{pid}/custom-rules", response_class=HTMLResponse)
def custom_rules(request: Request, pid: int, threshold: int = 5):
    """The analyst's own (900-series) rules: what each covers, and whether
    CRS still fires on the same endpoints — a rule that fires there monitors
    but silences nothing."""
    return templates.TemplateResponse(request, "custom_rules.html", ctx(
        request, pid, rules=analysis.custom_rules(pid, threshold),
        gaps=analysis.coverage_gaps(pid, threshold), threshold=threshold))


# --------------------------------------------------------------- hunt

@app.get("/p/{pid}/hunt", response_class=HTMLResponse)
def hunt(request: Request, pid: int, dim: str = "target", q: str = "",
         view: str = "pivot", threshold: int = 5):
    return templates.TemplateResponse(request, "hunt.html", ctx(
        request, pid,
        dims=analysis.DIMENSIONS, dim=dim, q=q, view=view,
        pivot=analysis.pivot(pid, dim, q or None) if view == "pivot" else [],
        outliers=analysis.outliers(pid) if view == "outliers" else [],
        dups=analysis.duplicates_report(pid) if view == "duplicates" else None,
        ips=analysis.ip_overview(pid, threshold) if view == "ips" else [],
        threshold=threshold))



@app.get("/p/{pid}/verdicts", response_class=HTMLResponse)
def verdicts_page(request: Request, pid: int):
    """All recorded verdict patterns with their live cross-rule coverage."""
    return templates.TemplateResponse(request, "verdicts.html", ctx(
        request, pid, verdicts=analysis.verdicts_with_coverage(pid),
        deleted=analysis.deleted_verdicts_with_coverage(pid)))


@app.post("/p/{pid}/verdicts/{vid}/delete")
def verdict_delete(pid: int, vid: int, request: Request):
    """Withdraw a verdict pattern. The labels it applied stay operative, and
    the recorded judgment moves to the Deleted-verdicts ledger with its
    reason and the live count of what it left behind — nothing is orphaned."""
    db.delete_verdict(pid, vid)
    return _redirect_back(request, f"/p/{pid}/verdicts")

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
    of raw JSON: what is missing and what to do about it — rendered inside
    the app shell like every other full-page error."""
    missing = [str(e.get("loc", [])[-1]) for e in exc.errors()
               if e.get("type") == "missing"]
    hint = ""
    if "error_log" in missing or "access_log" in missing:
        hint = (" — restart the app (./run.sh) if it predates the latest update:"
                " the second log file is optional now.")
    body = ("Invalid form submission. Missing field"
            + ("s" if len(missing) != 1 else "") + ": "
            + (", ".join(missing) or "unknown") + "." + hint)
    return _error_page(request, body + " Go back and fill the form.",
                       status=422, back="/", back_label="Back to the project list")
templates = Jinja2Templates(directory=os.path.join(APP_DIR, "templates"))


def _num(value):
    """Thousands separator for big counts (12,961) — scores/ids stay plain."""
    return f"{value:,}" if isinstance(value, int) and abs(value) >= 1000 else value


def _verdict_text(value):
    """Stored verdict value -> short display text (FP / TP). Any other
    stored value passes through unchanged — the verdict semantics are
    FP/TP only everywhere else."""
    if value is None:
        return ""
    return {"false-positive": "FP", "true-positive": "TP"}.get(value, value)


templates.env.filters["num"] = _num
templates.env.filters["verdict"] = _verdict_text
templates.env.filters["pc"] = analysis.pc       # pluralized count: 1 alert / 12,961 alerts
templates.env.filters["ts"] = lambda v: (v or "").replace("T", " ", 1)[:19]  # second precision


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


def _error_page(request: Request, message: str, status: int = 404,
                pid: int | None = None, back: str | None = None,
                back_label: str = "Go back", tone: str = "error"):
    """Full-page errors render inside the app shell (nav, styling, a way
    back) instead of a bare text response — a dead-end page with no
    navigation strands the analyst. HTMX POST routes keep their plain-text
    errors on purpose: the responseError handler surfaces them inline
    after the acted form."""
    project = db.get_project(pid) if pid is not None else None
    if pid is not None and project is None:
        pid = None                      # unknown project: no project nav
    return templates.TemplateResponse(
        request, "error.html",
        ctx(request, pid, message=message, back=back, back_label=back_label,
            tone=tone),
        status_code=status)


def _action_error(request: Request, message: str, status: int = 400,
                  pid: int | None = None) -> HTMLResponse:
    """Error answer for a labeling POST. HTMX actions surface the plain
    text inline after the acted form (the responseError handler); a plain
    no-JS POST — the verdict card's apply button, the undo toast — would
    otherwise land on a bare text dead end, so it gets a full page inside
    the app shell with a way back to the form."""
    if _is_htmx(request):
        return HTMLResponse(message, status_code=status)
    back = request.headers.get("referer") or (f"/p/{pid}" if pid else "/")
    return _error_page(request, message, status=status, pid=pid, back=back,
                       back_label="Back to the form")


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


def _label_or_error(request: Request, pid: int, label: str, exists=None):
    """The gate every labeling POST passes, in one place: a CHOSEN verdict
    first, then the acted-on target's existence, then a known verdict
    value. `exists` is a () -> (ok, message) callable for the target check.
    Returns (cleaned label, None) — a None label is an explicit clear — or
    (None, error response) to return from the route."""
    err = _missing_label_error(label)
    if err:
        return None, _action_error(request, err, pid=pid)
    if exists is not None:
        ok, message = exists()
        if not ok:
            return None, _action_error(request, message, status=404, pid=pid)
    lab = _clean_label(label)
    if lab is not None and lab not in VERDICT_VALUES:
        return None, _action_error(request, f"Unknown verdict: {label}", pid=pid)
    return lab, None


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
        params = {"fpwb_undo": undo["vid"], "fpwb_n": undo["n"],
                  "fpwb_desc": undo["desc"], "fpwb_open": undo.get("open", 0)}
        if undo.get("zero"):
            params["fpwb_zero"] = "1"
        ref += sep + urlencode(params)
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
            # rule messages for tooltip titles on bare rule-ID lists
            "rule_msgs": {r: facts["msg"] for r, facts in db.rule_facts(pid).items()},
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
        return _finish_create(request, name, res, host, fmt="caddy")
    access_text, error_text = _split_apache(texts)
    res = ingest(access_text, error_text)
    return _finish_create(request, name, res, fmt="netnea")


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


def _finish_create(request: Request, name: str, res, app_host=None,
                   fmt: str = "netnea"):
    """Shared tail of every creation path: guard, persist, redirect."""
    if not res.requests:
        return _error_page(
            request,
            "No requests could be parsed. Supported formats: the netnea extended "
            "Apache log pair, or Caddy JSON logs (Coraza WAF). Is this one of them?",
            status=400, back="/", back_label="Back to the project list")
    verify = res.verification_summary
    verify["mismatch_uids_sample"] = res.mismatch_uids[:20]
    if app_host:
        verify["app_host"] = app_host
    pid = db.create_project(name or "Untitled project", verify, fmt)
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
        return _error_page(
            request,
            "Unknown or expired upload — please start again from the project list.",
            status=410, back="/", back_label="Back to the project list")
    res = ingest_caddy(stash["texts"], app_host)
    return _finish_create(request, name or stash["name"], res, app_host, fmt="caddy")


DEMO_NAME = "Tutorial 8 demo (Drupal, CRS 3.3.0, PL4)"


@app.post("/projects/demo")
def create_demo(request: Request):
    """Load the bundled tutorial-8 dataset. Repeated clicks reuse the
    existing demo project instead of piling up indistinguishable copies."""
    existing = db.find_project_by_name(DEMO_NAME)
    if existing is not None:
        return RedirectResponse(f"/p/{existing['id']}", status_code=303)
    with open(os.path.join(DEMO_DIR, "tutorial-8-example-access.log")) as f:
        access_text = f.read()
    with open(os.path.join(DEMO_DIR, "tutorial-8-example-error.log")) as f:
        error_text = f.read()
    res = ingest(access_text, error_text)
    return _finish_create(request, DEMO_NAME, res, fmt="netnea")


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
             threshold: int = 5, show: str = "", status: str = "all"):
    """The project home: one queue answering 'what needs my judgment next?'

    Two lenses on the same question — by rule (clusters ranked by owed
    judgment, then tuning candidates) and by endpoint ((endpoint, target)
    tuples, blind spots first). The endpoints lens carries status chips
    (all / blind spots / needs judgment / done): a server-side filter,
    so the queue answers 'what needs me' directly, without JavaScript."""
    if lens not in ("rules", "endpoints"):
        # A mistyped/bookmarked lens falls back to the default queue
        # instead of a bare error page.
        return RedirectResponse(f"/p/{pid}", status_code=302)
    project = db.get_project(pid)
    if project is None:
        return _error_page(request, f"Unknown project {pid}.", status=404,
                           back="/", back_label="Back to the project list")
    extra: dict = {}
    if lens == "rules":
        cs = analysis.clusters(pid)
        cs.sort(key=_worklist_rank)
        next_up = sorted((c for c in cs if c["n_fp"]),
                         key=lambda c: -c["mass_fp"])[:5]
        extra = {"clusters": cs, "next_up": next_up}
    else:
        all_rows = analysis.hotspots(pid, threshold)
        # the chips' counts describe the whole queue, whatever the filter
        n_blind = sum(1 for r in all_rows if r["blocked_unrev"])
        n_open = sum(1 for r in all_rows if r["n_unrev"])
        n_done = sum(1 for r in all_rows if not r["n_unrev"])
        if status not in ("all", "blind", "open", "done"):
            status = "all"
        if status == "blind":
            rows = [r for r in all_rows if r["blocked_unrev"]]
        elif status == "open":
            rows = [r for r in all_rows if r["n_unrev"]]
        elif status == "done":
            rows = [r for r in all_rows if not r["n_unrev"]]
        else:
            rows = all_rows
        extra = {"rows": rows,
                 "gaps": analysis.coverage_gaps(pid, threshold),
                 "show": show if show == "all" else "",
                 "status": status, "n_blind": n_blind,
                 "n_open": n_open, "n_done": n_done,
                 "n_total": len(all_rows)}
    return templates.TemplateResponse(request, "worklist.html", ctx(
        request, pid, lens=lens, threshold=threshold,
        summary=analysis.worklist_summary(pid, threshold),
        verify=project["verify"], **extra))


@app.get("/p/{pid}/overview", response_class=HTMLResponse)
def overview(request: Request, pid: int, threshold: int = 5, label: str = "all",
             suppress: str = ""):
    """Where the noise is: score distribution, blocking threshold, and the
    ingest verification record.

    `suppress=fp` is the noise-suppression view of the tuning: every
    confirmed-FP alert's points are removed from the scores — the
    distribution the analyst's exclusions would leave, before a single
    conf line exists."""
    project = db.get_project(pid)
    if project is None:
        return _error_page(request, f"Unknown project {pid}.", status=404,
                           back="/", back_label="Back to the project list")
    derived = analysis.request_stats(pid)
    rows = _filter_by_verdict(list(db.requests_iter(pid)), derived, label)
    suppress_fp = suppress == "fp"
    if suppress_fp:
        rows = analysis.simulate_exclusions(rows, analysis.fp_points_per_request(pid))
    dist = analysis.distribution(rows)
    blocked = analysis.blocked_count(rows, threshold)
    return templates.TemplateResponse(request, "overview.html", ctx(
        request, pid,
        dist=dist, blocked=blocked, threshold=threshold, label=label,
        suppress=suppress_fp,
        # the score/count pairs for the chart — numbers only, so the
        # autoescaped <script> insertion stays valid JS; the rest of the
        # chart config comes from the template's own variables
        dist_freq_json=json.dumps(sorted(dist["freq"].items())),
        # per-score counts split by derived verdict ([score, fp, tp,
        # partial, unrev, no-alerts]) — the chart's stacked verdict series
        verdict_freq_json=json.dumps(
            analysis.distribution_by_verdict(rows, derived)),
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
        return _error_page(request, f"Unknown request id “{uid}” in project {pid}.",
                           status=404, pid=pid,
                           back=f"/p/{pid}/explore?view=requests",
                           back_label="Back to all requests")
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
                  preview: bool = Form(False),
                  sig_rule: int = Form(0), sig_target: str = Form(""),
                  sig_value: str = Form("")):
    """Signature-scoped labeling: fill or clear the matching alerts of ONE
    signature (rule, target, value) on this request and its same-signature
    siblings.

    There is deliberately no whole-request action: alerts are the judgment
    unit, a request's verdict is derived (computed), never judged — and the
    exclusion candidates are built from alert/pattern labels. For finer
    judgment use the per-match-group forms in the score breakdown —
    labeling one parameter does NOT confirm the others."""
    lab, err = _label_or_error(request, pid, label,
                               lambda: (_request_exists(pid, uid), "Unknown request id"))
    if err:
        return err
    source = _signature_source(pid, uid, sig_rule, sig_target, sig_value)
    if source is None:
        return _action_error(
            request, "No signature selected — this action judges one signature "
            "(rule, target, value), never the whole request. Use a match group's "
            "Target link in the score breakdown to scope the signature, or label "
            "a single match group with the row's own form.", pid=pid)
    if preview:
        # UX plan 1.4: blast radius first, from the apply path's own
        # selection; nothing is recorded or labeled.
        alerts = _signature_action_selection(pid, uid, sig_rule, sig_target,
                                             sig_value, lab, source)
        return _preview_response(request, alerts, lab, pid)
    if lab is not None:
        err = _justification_error(note)
        if err:
            return _action_error(request, err, pid=pid)
    _propagate_signature_label(pid, uid, sig_rule, sig_target,
                               sig_value, lab, note or None, source)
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
    lab, err = _label_or_error(request, pid, label,
                               lambda: (_request_exists(pid, uid), "Unknown request id"))
    if err:
        return err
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
        return _error_page(request, f"No alerts for rule {rid} in project {pid}.",
                           status=404, pid=pid, back=f"/p/{pid}",
                           back_label="Back to the worklist")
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
    """Header format: vid;n;urlencoded-desc;open[;z] (semicolons in desc
    are escaped by the quoting, so splitting on ';' is safe). `open` is the
    receipt's open remainder — what the pattern still owes across all
    rules. The trailing ';z' marks a pattern that matched 0 alerts — the
    toast turns into a warning that still offers Undo."""
    from urllib.parse import quote
    h = (f"{undo['vid']};{undo['n']};"
         f"{quote(str(undo['desc']), safe='')};{undo.get('open', 0)}")
    return h + ";z" if undo.get("zero") else h


def _zero_match(undo: dict, matched) -> dict:
    """Stamp the undo payload when a NEW verdict pattern matches no alert at
    all, anywhere — almost certainly a mistake (typo'd value, wrong scope).
    The verdict is still recorded (it may be deliberate); the toast warns."""
    if undo is not None and not matched:
        undo["zero"] = True
    return undo


def _apply_pattern(request: Request, pid: int, kind: str, value: str,
                   lab: str | None, note: str, previous: dict | None,
                   selection, desc: str, respond):
    """The shared apply tail of a single pattern verdict (combo, cluster
    payload/parameter value, project value): justification first, then
    record the verdict and its source, label the selection, withdraw the
    previous pattern on clear, and offer undo only for a NEW pattern (a
    re-judgment replaces the previous verdict record, so there is no prior
    state left to restore) — stamped with a zero-match warning when the
    pattern matches nothing.
    selection() returns the alerts to label; respond(undo) renders the
    route's answer."""
    if lab is not None:
        err = _justification_error(note)
        if err:
            return _action_error(request, err, pid=pid)
    source = None
    verdict_id = None
    if lab:
        verdict_id = db.add_verdict(pid, kind, value, lab, note or None)
        source = f"verdict:{verdict_id}"
    alerts = selection()
    db.bulk_set_alert_label(pid, [a["id"] for a in alerts], lab, note or None, source)
    if lab is None and previous is not None:
        db.delete_verdict(pid, previous["id"])
    undo = ({"vid": verdict_id, "n": len(alerts), "desc": desc}
            if lab and previous is None else None)
    if undo is not None:
        scope = analysis.alerts_for_pattern(pid, kind, value)
        _zero_match(undo, scope)
        # the receipt's open remainder: what this pattern still owes
        # across ALL rules (decision #20's number, at the moment of
        # acting) — the labeled selection is already judged by now
        undo["open"] = sum(1 for a in scope
                           if a["label"] not in (analysis.FP, analysis.TP))
    return respond(undo)


@app.get("/p/{pid}/cluster/{rid}/combo", response_class=HTMLResponse)
def combo_alerts(request: Request, pid: int, rid: int, uri: str, target: str):
    """Drill-down into one (URI, target) sub-split row: every alert behind it.

    A pattern row (ids collapsed to {id}) hides N literal URIs — this view
    shows them again, each with its matched payload and a link to the request,
    so the analyst can inspect what the collapse grouped together."""
    alerts = analysis.alerts_for_combo(pid, rid, uri, target)
    if not alerts:
        return _error_page(request,
                           f"No alerts for this combo (rule {rid}, “{uri}” × “{target}”).",
                           status=404, pid=pid, back=f"/p/{pid}/cluster/{rid}",
                           back_label=f"Back to cluster {rid}")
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


def _preview_response(request: Request, alerts: list[dict], lab: str | None,
                      pid: int | None = None,
                      ladder: list[tuple] | None = None) -> HTMLResponse:
    """UX plan 1.4: the blast radius before a broad action — computed from
    the SAME selection the apply path uses, so the preview cannot drift
    from the action. Facts only (preservation semantics differ per
    selection path and are stated in the form copy). Mutates nothing.

    `ladder` (UX move 2) is the scope ladder: one row per rung the form
    can produce — (label, count, how-to-select) — so the choice between
    this rule / all occurrences / whole parameter is made with the live
    counts in view, not discovered afterwards.

    HTMX gets the inline fragment (swapped next to the form); a plain
    no-JS POST gets a full page inside the app shell with a way back —
    never a bare fragment dead end."""
    verb = "clear" if lab is None else "label"
    n = len(alerts)
    reqs = len({a["unique_id"] for a in alerts})
    rules = len({a["rule_id"] for a in alerts})
    unrev = sum(1 for a in alerts if a["label"] is None)
    counts = (analysis.pc(n, "alert"), analysis.pc(reqs, "request"),
              analysis.pc(rules, "rule"))
    tail = f"{unrev:,} currently unreviewed, {n - unrev:,} already judged."
    rungs = ""
    if ladder:
        rungs = "<br>" + " · ".join(
            f"{text} (<b>{count:,}</b>{how})"
            for text, count, how in ladder)
    if _is_htmx(request):
        return HTMLResponse(
            f'<p class="ok preview-note">Would {verb} <b>{counts[0]}</b> '
            f'across <b>{counts[1]}</b> and <b>{counts[2]}</b> — {tail}'
            f'{rungs}</p>')
    text = (f"Would {verb} {counts[0]} across "
            f"{counts[1]} and {counts[2]} — {tail}"
            + ("" if not ladder else " " + " · ".join(
                f"{text} ({count:,}{how})" for text, count, how in ladder)))
    back = request.headers.get("referer") or (f"/p/{pid}" if pid else "/")
    return _error_page(request, text, status=200, pid=pid, back=back,
                       back_label="Back to the form", tone="ok")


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
    lab, err = _label_or_error(request, pid, label,
                               lambda: (_cluster_exists(pid, rid), "No alerts for this rule"))
    if err:
        return err
    pattern = f"{uri}\t{target}"
    previous = _live_verdict(pid, "combo", pattern)
    if preview:
        # UX plan 1.4: blast radius first, from the apply path's own
        # selection; no verdict is recorded and nothing is labeled.
        alerts = _combo_alerts_to_label(pid, rid, uri, target, pattern, lab,
                                        apply_matches, previous)
        return _preview_response(request, alerts, lab, pid)
    return _apply_pattern(
        request, pid, "combo", pattern, lab, note, previous,
        selection=lambda: _combo_alerts_to_label(
            pid, rid, uri, target, pattern, lab, apply_matches, previous),
        desc=f"{uri} {target}".strip(),
        respond=lambda undo: _cluster_respond(request, pid, rid, show=show, undo=undo))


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
    lab, err = _label_or_error(request, pid, label,
                               lambda: (_cluster_exists(pid, rid), "No alerts for this rule"))
    if err:
        return err
    kind = "param" if as_param else "payload"
    previous = _live_verdict(pid, kind, value)
    if preview:
        # UX plan 1.4: blast radius first, from the apply path's own
        # selection; no verdict is recorded and nothing is labeled.
        # UX move 2: the ladder beside it — every rung the form can
        # produce, with live counts, so the scope choice is made with
        # the numbers in view (computed on demand, never per row).
        alerts = _value_alerts_to_label(pid, rid, value, kind, lab,
                                        apply_matches, previous)
        here = len(analysis.alerts_for_value(pid, rid, value))
        ladder = [(f"this rule only ({rid})", here, ""),
                  ("this value on all rules",
                   analysis.pattern_matches(pid, "payload", value)["alerts"],
                   " — check &ldquo;all occurrences&rdquo;")]
        pm = analysis.pattern_matches(pid, "param", value)
        if pm["alerts"]:
            ladder.append((f"the whole parameter &lsquo;{value}&rsquo;",
                           pm["alerts"],
                           " — check &ldquo;whole parameter&rdquo;"))
        return _preview_response(request, alerts, lab, pid, ladder=ladder)
    return _apply_pattern(
        request, pid, kind, value, lab, note, previous,
        selection=lambda: _value_alerts_to_label(
            pid, rid, value, kind, lab, apply_matches, previous),
        desc=value,
        respond=lambda undo: _cluster_respond(request, pid, rid, show=show, undo=undo))


@app.post("/p/{pid}/cluster/{rid}/label-param-echoes")
def cluster_label_param_echoes(pid: int, rid: int, request: Request,
                               label: str = Form(""), note: str = Form(""),
                               show: str = Form(""),
                               preview: bool = Form(False)):
    """Bulk fine-grained labeling: every parameter-name echo in this
    cluster's payload hunt gets the same PARAMETER-scoped verdict (the name
    and its values), filling open matches under ANY rule — the shape the
    full-demo triage repeated 21 times on one cluster.

    The preview is the blast radius of the whole batch (UX 1.4): nothing is
    recorded until apply. Explicit judgments are preserved per name; each
    verdict is withdrawable from its row form or the ledger. No undo toast:
    the batch replaces N patterns, and the re-rendered rows are the
    immediate feedback."""
    lab, err = _label_or_error(request, pid, label,
                               lambda: (_cluster_exists(pid, rid), "No alerts for this rule"))
    if err:
        return err
    detail = analysis.cluster_detail(pid, rid)
    names = [p["value"] for p in detail["payloads"] if p["is_param"]] \
        if detail else []
    if not names:
        return _action_error(request, "No parameter-name echoes in this cluster",
                             pid=pid)
    if lab is not None:
        err = _justification_error(note)
        if err:
            return _action_error(request, err, pid=pid)

    def _selection(name: str) -> list[dict]:
        previous = _live_verdict(pid, "param", name)
        matched = analysis.alerts_for_pattern(pid, "param", name)
        return _broad_action_alerts(matched, lab, previous)

    if preview:
        seen: dict[int, dict] = {}
        for name in names:
            for a in _selection(name):
                seen[a["id"]] = a          # one alert matches one param name
        return _preview_response(request, list(seen.values()), lab, pid)

    for name in names:
        previous = _live_verdict(pid, "param", name)
        source = None
        if lab:
            verdict_id = db.add_verdict(pid, "param", name, lab, note or None)
            source = f"verdict:{verdict_id}"
        alerts = _selection(name)
        db.bulk_set_alert_label(pid, [a["id"] for a in alerts],
                                lab, note or None, source)
        if lab is None and previous is not None:
            db.delete_verdict(pid, previous["id"])
    return _cluster_respond(request, pid, rid, show=show)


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
    lab, err = _label_or_error(request, pid, label)
    if err:
        return err
    if not value:
        return _action_error(request, "Missing value", pid=pid)
    kind = "param" if as_param else "payload"
    previous = _live_verdict(pid, kind, value)
    if preview:
        # UX plan 1.4: blast radius first, from the apply path's own
        # selection; no verdict is recorded and nothing is labeled.
        alerts = _broad_action_alerts(
            analysis.alerts_for_pattern(pid, kind, value), lab, previous)
        return _preview_response(request, alerts, lab, pid)
    return _apply_pattern(
        request, pid, kind, value, lab, note, previous,
        selection=lambda: _broad_action_alerts(
            analysis.alerts_for_pattern(pid, kind, value), lab, previous),
        desc=value,
        respond=lambda undo: _redirect_back(request, f"/p/{pid}/judgments", undo))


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
        return _error_page(
            request,
            "Nothing to correlate — open this page from a pivotable value "
            "(click any payload, target, URI, or IP for the pivot menu), or use "
            "the Explore pivot to pick a value first.",
            status=400, pid=pid, back=f"/p/{pid}/explore",
            back_label="Back to Explore")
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
    notice = ""
    if view not in ("requests", "pivot", "outliers", "duplicates", "ips"):
        # A mistyped/bookmarked view falls back to the pivot with an inline
        # notice — never a bare error page (same standard as UX plan 0.4).
        notice = f"Unknown explore view “{view}” — showing the pivot instead."
        view = "pivot"
    if view == "pivot" and dim not in analysis.DIMENSIONS:
        notice = (f"Unknown pivot dimension “{dim}” — showing “target” instead."
                  + (f" {notice}" if notice else ""))
        dim = "target"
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
        notice=notice,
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

def _paginate(rows: list, limit: int, page: int) -> tuple[list, int, int, int]:
    """(page_rows, total, page, pages) with the page clamped into range —
    the same contract as Explore's request table, shared by both Judgment
    lenses so a large verdict ledger never renders as one wall."""
    total = len(rows)
    pages = max(1, -(-total // max(1, limit)))
    page = min(max(1, page), pages)
    start = (page - 1) * limit
    return rows[start:start + limit], total, page, pages


@app.get("/p/{pid}/judgments", response_class=HTMLResponse)
def judgments(request: Request, pid: int, lens: str = "patterns",
              page: int = 1, threshold: int = 5):
    """What the analyst has judged, in two lenses over the same ledger:

    - patterns: the verdict patterns and their live cross-rule coverage;
    - candidates: each live false-positive pattern as the ModSecurity
      exclusion it implies, costed live from the analyst's own labels
      and the way CRS decides (FP mass, unblocked requests, attack
      requests that would slip below the threshold) — with the greedy
      rank badge as the write order. The engineer writes the conf."""
    if lens not in ("patterns", "candidates"):
        lens = "patterns"
    if lens == "candidates":
        cands = analysis.exclusion_candidates(pid, threshold)
        rows, total, page, pages = _paginate(cands["rows"], 100, page)
        return templates.TemplateResponse(request, "judgments.html", ctx(
            request, pid, lens=lens, cand=cands, cand_rows=rows,
            cand_total=total, cand_page=page, cand_pages=pages))
    verdicts = analysis.verdicts_with_coverage(pid)
    rows, total, page, pages = _paginate(verdicts, 100, page)
    return templates.TemplateResponse(request, "judgments.html", ctx(
        request, pid, lens=lens, verdicts=rows,
        v_total=total, v_page=page, v_pages=pages,
        deleted=analysis.deleted_verdicts_with_coverage(pid)))


@app.get("/p/{pid}/judgments/export")
def judgments_export(request: Request, pid: int, threshold: int = 5):
    """The green exclusion candidates as a runtime-exclusion conf file,
    justifications as audit comments, tutorial-8 placement convention.
    Red and amber candidates are never written — they are counted in the
    header instead, so the conf never silently drops a held-back judgment.

    The conf is validated before it is served, with the CRS project's
    own tooling: it must parse as SecLang (msc_pyparser) — a parse
    failure is a workbench bug and the route refuses to serve the file —
    and crs-linter's findings are recorded in the header comment."""
    from . import seclang
    project = db.get_project(pid)
    if project is None:
        return PlainTextResponse("Unknown project", status_code=404)
    cands = analysis.exclusion_candidates(pid, threshold)
    lines = [
        f"# Exclusion candidates — {project['name']} (CRS FP Workbench)",
        f"# Generated from {cands['patterns']} live false-positive"
        f" verdict pattern{'s' if cands['patterns'] != 1 else ''};"
        " every line below carries the analyst justification.",
        "# Runtime exclusions: include this file BEFORE the CRS include",
        "# (tutorial-8 placement convention). ids start at 10001 — adjust",
        "# to your conf's local id range. Red candidates are never written.",
    ]
    held = [c for c in cands["rows"] if c["verdict"] != "green"]
    if held:
        lines.append(f"# HELD BACK — {len(held)} candidate(s) not written:")
        for c in held:
            lines.append(f"#   {c['identity']}: {c['reason']}")
    for c in cands["rows"]:
        if c["verdict"] == "green":
            lines.extend(_export_block(c))
    conf = "\n".join(lines) + "\n"
    try:
        problems = seclang.lint_problems(conf)   # parses too — hard gate
    except seclang.ParseError as e:
        return PlainTextResponse(
            f"Refused to export: the generated conf is not parseable"
            f" SecLang — a workbench bug, please report it.\n{e}",
            status_code=500)
    # a comment line is inert to both the parser and the linter, so the
    # validation stamp may join the header after the fact
    import importlib.metadata
    lines.insert(5, f"# Validated: SecLang parse OK · crs-linter"
                f" {importlib.metadata.version('crs-linter')}:"
                f" {len(problems)} problem(s)")
    if problems:
        for p in problems[:3]:
            lines.insert(6, f"#   {p}")
    return PlainTextResponse("\n".join(lines) + "\n", headers={
        "Content-Disposition":
            f"attachment; filename=crs-exclusions-{pid}.conf"})


def _export_block(c: dict) -> list[str]:
    """One candidate as conf: audit comments first, then the directive.
    A directive may carry a trailing TODO remark (phase-1 companions
    owed); it moves to its own comment line — CRS conf style keeps a
    rule line free of trailing comments."""
    cost = c["cost"]
    out = ["", f"# {c['identity']} — removes {cost['n_fp']:,} alerts"
           f" ({cost['mass']:,} pts) on {c['n_rules']} rule(s)"]
    if cost["unblocks"]:
        out[1] += f", unblocks {cost['unblocks']:,} request(s) at threshold"
    if c["note"]:
        out.append(f"# justification: {c['note']}")
    if cost.get("dead_rules"):
        out.append(f"# NOTE: phase-1 rule(s)"
                   f" {', '.join(str(r) for r in cost['dead_rules'])} run"
                   " before this phase-2 exclusion — their alerts stay;"
                   " cover them with a phase-1 companion condition")
    if cost.get("n_tp"):
        out.append(f"# NOTE: silences {cost['n_tp']:,} TP alert(s) on"
                   f" {cost['n_tp_reqs']:,} attack request(s) — all stay"
                   f" blocked (their score minus this exclusion stays at or"
                   f" above the {cost['threshold']}-point threshold)")
    directive = c["directive"]
    marker = "  # TODO: "
    # the TODO remark (if any) trails the closing quote of the actions
    # string — split there, never inside a quoted operator argument
    end = directive.rfind('"')
    trailing = directive[end + 1:]
    if end != -1 and trailing.startswith(marker):
        out.extend([directive[:end + 1], f"# TODO: {trailing[len(marker):]}"])
    else:
        out.append(directive)
    return out


@app.get("/p/{pid}/sandbox")
def sandbox_form(request: Request, pid: int, threshold: int = 5):
    """The condition sandbox: replay a hand-written runtime-exclusion
    SecRule against the ingested evidence before deploying it — the same
    loop as the candidates lens, for conf the engineer writes by hand."""
    if db.get_project(pid) is None:
        return _error_page(request, f"Unknown project {pid}.", status=404,
                           back="/", back_label="Back to the project list")
    return templates.TemplateResponse(request, "sandbox.html",
                                      ctx(request, pid, threshold=threshold))


@app.post("/p/{pid}/sandbox")
def sandbox_run(request: Request, pid: int, conf: str = Form(""),
                threshold: int = 5):
    """Evaluate the pasted conf. A construct the parser cannot prove it
    understands is a hard error naming the line — the sandbox never
    guesses, because a wrong number here would deploy a bad exclusion."""
    from . import condition_eval
    if db.get_project(pid) is None:
        return _error_page(request, f"Unknown project {pid}.", status=404,
                           back="/", back_label="Back to the project list")
    try:
        blocks = condition_eval.parse_rules(conf)
        report = condition_eval.evaluate(pid, blocks, threshold) \
            if blocks else None
    except condition_eval.ParseError as e:
        return templates.TemplateResponse(request, "sandbox.html", ctx(
            request, pid, threshold=threshold, conf=conf, error=str(e)),
            status_code=422)
    return templates.TemplateResponse(request, "sandbox.html", ctx(
        request, pid, threshold=threshold, conf=conf, report=report))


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


@app.post("/p/{pid}/judgments/{vid}/fill")
def verdict_fill(pid: int, vid: int, request: Request):
    """Fill a recorded pattern's open matches with its own verdict — the
    follow-up the narrow labeling flow points at.

    The analyst judged the content from one cluster's evidence; this
    confirms the pattern's remaining OPEN occurrences under ANY rule. Safe
    by construction, so it acts directly: unreviewed matches plus alerts
    this pattern already owns are the only ones ever touched — explicit
    judgments are never overwritten, even when they carry a different
    label — and the fill is idempotent (re-running it changes nothing)."""
    if db.get_project(pid) is None:
        return _error_page(request, f"Unknown project {pid}.", status=404,
                           back="/", back_label="Back to the project list")
    verdict = next((v for v in db.verdicts(pid) if v["id"] == vid), None)
    if verdict is None:
        return _action_error(request, "Unknown verdict pattern",
                             status=404, pid=pid)
    pattern = (verdict["value"] if verdict["kind"] != "combo"
               else f"{verdict['uri']}\t{verdict['target']}")
    selection = _broad_action_alerts(
        analysis.alerts_for_pattern(pid, verdict["kind"], pattern),
        verdict["label"], verdict)
    if selection:
        db.bulk_set_alert_label(pid, [a["id"] for a in selection],
                                verdict["label"], verdict["note"] or None,
                                f"verdict:{vid}")
    return _redirect_back(request, f"/p/{pid}/judgments")


@app.post("/p/{pid}/judgments/{vid}/undo")
def verdict_undo(pid: int, vid: int, request: Request):
    """Undo a just-applied pattern verdict (the toast's Undo button):
    clear the labels this verdict owns and withdraw the pattern.

    Unlike plain withdrawal, undo removes the labels too — but only the
    ones owned by this verdict (label_source = verdict:<id>). Explicit
    judgments and other patterns' labels are never touched."""
    if db.get_project(pid) is None:
        return _error_page(request, f"Unknown project {pid}.", status=404,
                           back="/", back_label="Back to the project list")
    db.clear_verdict_labels(pid, vid)
    db.delete_verdict(pid, vid)
    return _redirect_back(request, f"/p/{pid}/judgments")

# CRS False-Positive Workbench

A local web application that implements the tuning methodology of
[Christian Folini's Tutorial 8 — Handling False Positives with the OWASP ModSecurity
Core Rule Set](https://www.netnea.com/cms/apache-tutorial-8_handling-false-positives-modsecurity-core-rule-set/):

> load logs → score distribution → highest scores first → hunt the evidence →
> label false positives → scope the exclusion as narrowly as possible →
> weigh the security cost → simulate → iterate → export.

The current emphasis is on **evidence and judgment integrity**: alert-level
labels, cross-rule pattern coverage, derived request verdicts, and custom-rule
coverage. Broad labeling preserves existing judgments; exclusion costing,
simulation, and export are roadmap items, not current features.

## Log formats

Two WAF setups are supported. Format detection is **per upload batch**: keep
Apache and Caddy logs in separate uploads rather than mixing them in one batch.

- **netnea / Apache ModSecurity** (the tutorial-8 setup): the extended access
  log (with per-request anomaly scores) + the error log with ModSecurity
  alert lines. Verified against the tutorial-8 example logs.
- **Caddy + Coraza** (CRS 4.x): Caddy's JSON logs — access entries and WAF
  alerts (`http.handlers.waf`) live in the same file; upload several files
  (plain JSON) and they are merged. One Caddy file can carry several apps
  (per-site loggers `http.log.access.<name>`): a project is scoped to
  **one app** — you pick it at upload when several are present, other
  apps' requests are excluded and their WAF transactions are attributed
  away (via the `WAF rule violation detected` entry's `unique_id` ->
  `hostname`, or the cross-app time-window join) and counted on the
  dashboard. Coraza deduplicates a rule's
  multiple matches into one line with `[data_match_N]` pairs — every match
  scores, so every match becomes its own alert. The access log has no score
  column: per-request scores are taken from the rule 980170 correlation
  report and cross-checked against the alert reconstruction (the ingest
  refuses to trust data that doesn't reconstruct). **Custom/local rules**
  (rule ids below the CRS 900000–999999 range — e.g.
  a previous conf's business-event monitor rules) are kept at ingest — they
  never mix into CRS analysis, and their 'emergency' severity scores 0 — but
  they drive the coverage views (Worklist by endpoint, Coverage) that judge them.
  WAF transactions are joined to their access entry by the alert's own
  **URI** plus the time window and client IP (the URI disambiguates
  concurrent HTTP/2 windows the time fit alone cannot); the join method is
  measured and shown on the dashboard (URI-joined / time-fit fallback /
  unjoined). Transactions whose access entry is missing (log rotation
  gaps) are kept as synthesized requests — never dropped, never mis-joined.
## Quick start

```sh
cd crs-fp-workbench
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
./run.sh                # → http://127.0.0.1:8000
```

Then click **"Load tutorial-8 demo"** on the home page. The demo dataset
(10,000 requests against a Drupal install behind CRS 3.3.0 at Paranoia Level 4,
28,313 alerts) is bundled in `demo/`.

Run the tests:

```sh
.venv/bin/python -m pytest tests/ -q     # 165 tests
```

## The workflow the app walks you through

1. **Ingest & verify** — upload the netnea extended access log + ModSecurity
   error log. The app cross-checks that every request's anomaly score equals
   the sum of its alert contributions (CRITICAL=5 / ERROR=4 / WARNING=3 / NOTICE=2)
   and refuses to trust data that doesn't reconstruct.
2. **Overview** — score distribution (table + chart), threshold slider showing
   blocked requests, label filter. Tutorial demo: 4,986 of 10,000 requests are
   blocked at the default threshold of 5.
3. **Worklist** (the project home) — one queue answering "what needs my judgment
   next?", in two lenses: *by rule* (one cluster per rule, owed judgment first,
   then confirmed-FP tuning candidates, with FP / TP / unreviewed
   counts) and *by endpoint* ((endpoint, target) tuples ranked by alert mass,
   blind spots first). Each cluster page exposes its payload, sub-split,
   residual-rule, and rule-dependency evidence.
4. **Explore** — the nitty-gritty workbench (raw request table, pivot explorer,
   outliers, duplicates, source-IP overview):
   - *Request inspector*: score breakdown per alert **grouped by match** (identical
     alerts — one per parameter instance — collapse into a ×N row that still scores),
     matched data highlighted in its full value, reconstructed parameter table
     (with per-parameter instance counts and the 921180 cross-link) and full
     urlencoded POST bodies, referer/UA/context.
   - *Sub-split patterns*: (URI, target) combos group by endpoint pattern —
     query strings stripped, uuid / long-token path segments collapsed to
     `{id}` — so a REST API (`/api/ciphers/<uuid>`) shows readable rows.
     Labeling a pattern row fills only its unreviewed alerts; the literal URI
     count and drill-down keep the grouped evidence inspectable.
   - *Payload hunt*: distinct values with counts (`0x034` × 4,646 ⇒ structural;
     `union select * from users` ⇒ content — judgment required).
   - *Outliers*: rare (rule, target) pairs where unusual FPs or real attacks hide.
   - *Duplicates*: two distinct multiplicity phenomena, both real WAF behaviour
     (never dropped — every alert counts toward the anomaly score):
     - *identical alerts* — one per parameter instance (a request with nine `ids[]`
       parameters produces nine identical `ARGS_NAMES:ids[]` alerts);
     - *parameter pollution* — the same parameter with several distinct values in
       one request (query string + body), cross-checked against rule 921180
       (the tutorial data has 76 such `keys` requests: `union select * from users`
       in the query, `union select from users` in the body).
   - *Pivot explorer*: group alerts by any dimension, with substring filter.
5. **Label** — **alerts are the judgment unit**: a verdict applies to the match
   groups you actually judged, never to the rest of the request. Label:
   - *per match group* (request inspector): one (rule, target, value) group at a
     time — labeling `fields[]` leaves `entities[]` on the same POST unreviewed
   - *per payload value* (one search term is legit, another is a probe) — with
     **two scopes**: *content* (the exact string) or, when the value is a
     **parameter name** (ARGS_NAMES echo), *as parameter* — covering
     `ARGS:<name>` + `ARGS_NAMES:<name>`, i.e. the name AND its values, so
     FPing `fields[]` confirms the whole `fields[]` parameter
   - *per (URI, parameter) sub-split* (one endpoint's usage is benign, another's isn't)
   - *whole request* — the convenience button when the entire request is
     obviously legitimate (labels all its alerts)

   There is deliberately **no labeling by source IP**: an IP is not an identity
   (one NAT address can be ten laptops) and an IP-wide verdict is the broadest
   shortcut in the tool. The Source IPs hunt view is analytics only — its alerts
   are judged like everything else. (Legacy IP verdicts migrate to the
   Deleted-verdicts ledger; the labels they had applied stay operative.)
   **Derived request verdicts** (computed, not inherited): `confirmed clean` —
   ALL alerts confirmed FP; `partial` — some confirmed, others open (shown as
   `n/m`); `true-positive` — any alert so labeled; `unreviewed` —
   nothing judged yet. The verdict values are `false-positive` and
   `true-positive` only. **Legacy labels** (e.g. `suspicious` from older
   versions) still display as stored, count as *unreviewed* in derived
   verdicts, and can be cleared or re-judged like any open alert — they are
   never silently rewritten.
   **Verdict patterns**: a payload/parameter/combo verdict records the judgment
   about the *pattern*. With "all occurrences" (default), a new broad action fills
   only matching **unreviewed** alerts under ANY rule. Re-judgment updates only
   alerts owned by the previous pattern; clearing withdraws that pattern and
   removes only labels owned by it. Explicit judgments are preserved even when
   they carry the same label, because `alerts.label_source` records ownership.
   Signature propagation uses the same source model: rule/URI/target define
   ownership, while value only filters each action. Other alerts on the same
   requests stay unreviewed, so nothing is confirmed by inheritance. Cluster pages
   show cross-rule relations, the request inspector badges known payloads, and
   **Judgments** lists live coverage.
6. **Review & correlate** — the Worklist's by-endpoint lens ranks endpoint/parameter
   tuples by alert mass and blind spots; **Coverage** shows custom-rule coverage;
   pivot and correlate views follow a payload, endpoint, parameter, combo, or
   source IP without turning analytics into an IP-wide verdict.
7. **Withdraw verdicts** — the **Judgments** page lists live patterns and their
   coverage. Withdrawal is a tombstone, not a shred: the justification stays
   queryable and the alert labels it left behind remain operative. Clearing from
   a labeling form also withdraws the pattern, but removes only labels owned by
   that action; explicit Judgments-page withdrawal leaves those labels operative.

## Keyboard & speed

- **Quick jump (Ctrl+K / Cmd+K)** — from any project page, search rule IDs,
  request URIs/unique IDs, and payload values; arrow keys navigate, Enter opens,
  Esc closes. The trigger button stays hidden without JavaScript.
- **Request inspector keyboard labeling** — Tab to a score-breakdown row, then
  **F** (false positive), **T** (true positive), **C** (clear), **↑↓** to move
  between rows. The keys drive the row's own per-match-group form — the same
  narrow judgment scope as the select + apply, without the mouse trips. Focus
  returns to the same row after each in-place swap.
- **Undo toast** — applying a NEW payload/parameter/combo verdict pattern shows
  a brief "Verdict recorded … [Undo]" toast. Undo clears only the labels owned
  by that verdict and withdraws the pattern; explicit judgments are never
  touched. Re-judgments offer no undo (the previous verdict record is replaced,
  so no prior state exists to restore). Without JavaScript the same toast is
  rendered server-side from the redirect's one-time handoff params.
- **Request list pagination** — Explore's request table pages through all
  matching requests (100 per page by default, `?limit=` overrides); out-of-range
  pages clamp into the valid range.

## Roadmap — not implemented in the current tree

These design goals are retained for a future iteration. The current app has no
routes, pages, or behavioral tests that present them as working features:

- **Scope ladder and exclusion cost model** — candidate exclusions from narrow
  per-(URI, parameter) removals to global rules, measured for FP benefit,
  exposure, collateral, residual detection, paranoia level, and armed siblings.
- **Simulation** — apply proposed exclusions and recompute the score
  distribution without re-running traffic, including treatment-gap reporting.
- **Export** — generate the exclusion configuration with justifications as
  audit comments, using the tutorial's placement convention (runtime exclusions
  before the CRS include, startup exclusions after).

## Data model

SQLite (`workbench.db`, override with `FPWB_DB`), in third normal form:

- `projects` — one row per ingested log set; its `ingest_stats` row (atomic
  scalars + `ingest_mismatch_sample` child rows) is the audit record of the
  ingest verification.
- `requests` — per-request evidence from the access log (URI as logged,
  with query string; scores).
- `rules(project_id, rule_id)` — the project's snapshot of the rule facts
  (msg, PL, attack class): a *per-project* fact keyed by its determinant,
  so regenerating the KB against a newer CRS never rewrites ingested history.
- `alerts` — per-alert evidence only: rule ref, the alert line's own `[uri]`
  (path only — a different fact from the request's URI, which carries the
  query string), target, matched/full values, `[data]`, labels. Points are
  computed from severity at read time (never stored); tags live in the
  `alert_tags(alert_id, tag)` child table. `label_source` records whether a
  label is explicit (`NULL`), pattern-owned (`verdict:<id>`), or
  signature-owned (`signature:<key>`), so broad actions cannot erase explicit
  same-label judgments. Legacy labels migrate as explicit.
- `verdicts` — generalizable judgment patterns; combos stored atomically
  (`uri`, `target` columns), withdrawal is a tombstone (`deleted_at`) that
  keeps the justification on the record.

Legacy databases migrate in place at startup (schema evolution in
`app/db.py:_migrate`).

## Honest limitations

- Parameter values are reconstructed from alert evidence (`[data]` fields);
  a parameter that never appears in an alert shows "no evidence". Future
  extension: ingest `modsec_audit.log` for full request fidelity.
- From access + error logs alone, byte-identical alerts cannot be distinguished
  from genuine log duplication; the app attributes them to multiple parameter
  instances (the sound WAF-behaviour explanation) and never drops them —
  the anomaly-score verification would break otherwise.
- Coverage and risk views are heuristics measured from *your* baseline traffic.
  Their quality depends on representative logs — ideally including real attack
  noise to measure collateral.
- Severity→points mapping is configurable in `app/parsers.py`.
- **Rule knowledge base, two layers**: mechanical facts (names, PLs, attack
  classes, sibling families) are generated from the CRS rules source into
  `app/kb_generated.py` by `tools/generate_kb.py` — regenerate against the
  ruleset your logs actually ran (`python tools/generate_kb.py
  /path/to/coreruleset/rules`). Curated analyst judgment (known FP classes,
  sibling notes, dependency warnings) lives in `app/kb.py`; curated entries,
  rule references, and explicit PL claims that contradict the generated layer
  fail the drift tests.
- **Rules are not fully independent detectors** — verified against the CRS
  source itself with `tools/verify_rule_independence.py`: 921170 (pass,nolog,
  never logs) increments the HPP parameter counters that 921180 fires on —
  exclude 921170 and 921180 silently disarms, with no log evidence (the
  cluster page carries this warning). CRS 3.3.0 additionally chains the
  http:bl reputation family (910140 → 910150/160/170/180). Everything else
  the scanner finds is setup plumbing or scoring accumulators, which the
  ingest already special-cases.

## Verified reference numbers (tutorial-8 demo)

Requests 10,000 · alerts 28,313 · score mass 126,065 (reconstruction: 0 mismatches)
· blocked at 5: 4,986 · distribution 5014×0, 3562×5, …, 701×93, 1×144, 6×171.
Rule counts: 920273×12,961 · 942432×7,277 · 942450×4,646 · 921180×1,171 ·
942431×473 · 942190/200/260/270/480×304 · 942100×152 · 932160×113.
These numbers are asserted in `tests/` and re-verified on every test run.

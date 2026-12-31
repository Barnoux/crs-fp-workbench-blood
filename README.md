# CRS False-Positive Workbench

A local web application that implements the tuning methodology of
[Christian Folini's Tutorial 8 — Handling False Positives with the OWASP ModSecurity
Core Rule Set](https://www.netnea.com/cms/apache-tutorial-8_handling-false-positives-modsecurity-core-rule-set/):

> load logs → score distribution → highest scores first → hunt the evidence →
> label false positives → scope the exclusion as narrowly as possible →
> weigh the security cost → simulate → iterate → export.

The current emphasis is on **evidence and judgment integrity**: alert-level
labels, cross-rule pattern coverage, derived request verdicts, and custom-rule
coverage — carried through to **exclusion candidates** (each live
false-positive pattern as the ModSecurity exclusion it implies, costed live
from the analyst's own labels) and the **conf export**. Simulation and the
remaining scope-ladder rungs are roadmap items, not current features.

Every deliberate behavioral rule behind that emphasis — what was decided,
why, and where it is enforced — is written up in
[`docs/decisions.md`](docs/decisions.md): 65 decisions in ten sections,
each walked with examples and reviewed one by one (64 kept, 1 dropped —
the legacy-label accommodation). Where this README describes a behavior,
the decision record explains the reasoning and carries the code
reference.

## This fork: the Blood rewrite

This repository is a from-scratch rewrite of the Python/FastAPI
application in the [original workbench](https://github.com/bbarn/crs-fp-workbench)
in the [Blood language](https://github.com/anomalyco/blood). The Python
application is the parity oracle: every route (all 34), every analysis
number, and every deliberate behavioral rule in
[`docs/decisions.md`](docs/decisions.md) carries over, pinned by an
oracle-derived test suite (152 tests) that runs green. Where the two
languages' toolchains differ the divergence is honest and recorded in
the decision log — e.g. the sandbox's never-guess parser replaces
msc_pyparser, and the export's hard gate is a structural SecRule shape
gate (decision 40a).

Run it with the Blood toolchain:

```
blood check        # type- and convention-check the whole workspace
blood test         # the 152-test suite (demo data, loopback HTTP)
blood test -k "property:" --seeds 0:100   # the 11 property tests over more seeds
```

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
  report and cross-checked against the alert reconstruction — mismatches
  are counted, sampled, and warned, never ignored (a request without an
  independent score gets the reconstruction, never a guess). **Custom/local rules**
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
.venv/bin/python -m pytest tests/ -q     # 281 tests
```

## The workflow the app walks you through

1. **Ingest & verify** — upload the netnea extended access log + ModSecurity
   error log. The app cross-checks that every request's anomaly score equals
   the sum of its alert contributions (CRITICAL=5 / ERROR=4 / WARNING=3 / NOTICE=2).
   Mismatches are counted, sampled (kept permanently in the project's audit
   record), and warned on the Overview — the upload still loads, so a
   slightly noisy log stays workable with the doubt visible; a request
   without an independent score gets the reconstruction, never a guess.
2. **Overview** — score distribution (table + chart), threshold slider showing
   blocked requests, label filter. The chart shows the decision, not just the
   data: the blocked side of the threshold is a shaded, labeled zone, and
   every bar stacks the requests' analyst verdicts (confirmed clean / true
   positives / partial / unreviewed / no-alerts, in the app's badge hues) —
   the score where the clean traffic ends and the judged attacks begin is
   visible at a glance. Each segment clicks through to exactly those
   requests in Explore (score + verdict filter); the tooltip carries the
   table's numbers (count, %, cumulative) and shows the hovered score's
   whole verdict breakdown; colors follow the browser theme
   live; an empty filter answers an inline message instead of an empty
   chart. Bars auto-fit the gap between adjacent scores — a bar never
   paints over its neighbor (close scores touch, histogram-style) — and
   every segment is outlined, with true positives hatched, so the verdict
   split survives color-blind viewing; the legend is a key, not a filter
   (hiding a series would silently shorten the stacks). Dragging the
   threshold slider moves the blocked zone and recomputes the blocked
   count live, and the chart script is swap-safe, so the canvas keeps
   rendering through every live filter change. The ordinate is logarithmic — the dominant low-score mass and the
   thin attack tail both stay readable (the axis says "log scale", and the
   table keeps the exact numbers). After the verdicts are done, the
   **suppress confirmed-FP noise**
   switch recomputes every score with its confirmed-FP alert points removed
   — the distribution the exclusions would leave, with the still-blocked
   count as the residual; the simulated table drops its drill links (they
   filter raw scores) rather than point at the wrong requests.
   Tutorial demo: 4,986 of 10,000 requests are
   blocked at the default threshold of 5.
3. **Worklist** (the project home) — one queue answering "what needs my judgment
   next?", in two lenses: *by rule* (one cluster per rule, owed judgment first,
   then confirmed-FP tuning candidates, with FP / TP / unreviewed
   counts) and *by endpoint* ((endpoint, target) tuples ranked by alert mass,
   blind spots first — each row leads with the action verb: *review N blocked*
   for blind spots, *judge N open* for work, *done* when fully judged, *WAF
   stopped real attacks* when the blocked traffic was judged true-positive; a
   stacked FP/TP/open progress bar with text counts rides each row, and status
   chips (all / blind spots / needs judgment / done) scope the queue
   server-side; the verb reflects the tuple's own alerts — a fully judged
   tuple whose blocked requests still carry unreviewed alerts from other
   rules says *done* with a note linking to that evidence). Each cluster page
   exposes its payload and sub-split
   evidence and its rule dependencies; the summary states which rules stay
   armed on the same requests if the cluster is excluded (residual detection).
4. **Explore** — the nitty-gritty workbench (raw request table, pivot explorer,
   outliers, duplicates, source-IP overview):
   - *Request inspector*: score breakdown per alert **grouped by match** (identical
     alerts — one per parameter instance — collapse into a ×N row that still scores),
     matched data highlighted in its full value, raw alert lines per group
     (reconstructed in ModSecurity log order from the stored fields — the
     untruncated [msg]/[data], severity, tags; the ingest keeps parsed fields,
     not the original bytes), reconstructed parameter table
     (with per-parameter instance counts and the 921180 cross-link) and full
     urlencoded POST bodies, referer/UA/context.
   - *Sub-split patterns*: (URI, target) combos group by endpoint pattern —
     query strings stripped, uuid / long-token path segments collapsed to
     `{id}` — so a REST API (`/api/ciphers/<uuid>`) shows readable rows.
     Labeling a pattern row fills only its unreviewed alerts; the literal URI
     count and drill-down keep the grouped evidence inspectable.
   - *Payload hunt*: distinct values with counts (`0x034` × 4,646 ⇒ structural;
     `union select * from users` ⇒ content — judgment required) and sample
     request links per value, so a suspicious payload can be inspected in
     its request without re-filtering. A REQUEST_BODY value lists the
     parameters inside the body ("request body — parameters inside: `fields[]`,
     `entities[]`") instead of "no parameter evidence" — and when a live
     parameter verdict exists for one of them, the endpoint's (URI, body)
     sub-split row states that it doesn't reach body alerts and points at
     the combo label, the scope that does. A `TX:paramcounter_ARGS_NAMES:<p>`
     value is shown as the repetition counter for parameter `<p>`, and when
     a parameter verdict on `<p>` exists, one click applies that same
     judgment to the counter. When the cluster carries several
     parameter-name echoes, one bulk action labels them all — parameter-
     scoped, no preselection, justification required, the preview shows
     the whole batch's blast radius first.
   - *Outliers*: rare (rule, target) pairs where unusual FPs or real attacks hide.
   - *Duplicates*: two distinct multiplicity phenomena, both real WAF behaviour
     (never dropped — every alert counts toward the anomaly score):
     - *identical alerts* — one per parameter instance (a request with nine `ids[]`
       parameters produces nine identical `ARGS_NAMES:ids[]` alerts);
     - *parameter pollution* — the same parameter with several distinct values in
       one request (query string + body), cross-checked against rule 921180
       (the tutorial data has 76 such `keys` requests: `union select * from users`
       in the query, `union select from users` in the body).
   - *Pivot explorer*: group alerts by any dimension, with substring filter —
     each group links up to three sample requests so a pivot can be
     inspected, not just counted.
5. **Label** — **alerts are the judgment unit**: a verdict applies to the match
   groups you actually judged, never to the rest of the request. Label:
   - *per match group* (request inspector): one (rule, target, value) group at a
     time — labeling `fields[]` leaves `entities[]` on the same POST unreviewed
   - *per payload value* (one search term is legit, another is a probe) — with
     **two scopes**: *content* (the exact string) or, when the value is a
     **parameter name** (ARGS_NAMES echo), *whole parameter* — covering
     `ARGS:<name>` + `ARGS_NAMES:<name>`, i.e. the name AND its values, so
     FPing `fields[]` confirms the whole `fields[]` parameter
   - *per (URI, parameter) sub-split* (one endpoint's usage is benign, another's isn't)
   - *per signature* (request inspector): one (rule, target, value) group and its
     same-signature sibling requests, from a match group's drill-down — the broadest
     action the inspector offers.

   There is deliberately **no whole-request labeling**: a request's verdict is
   derived (computed from its alert labels), never judged — the exclusion
   candidates are built from alert/pattern labels. There is also deliberately
   **no labeling by source IP**: an IP is not an identity
   (one NAT address can be ten laptops) and an IP-wide verdict is the broadest
   shortcut in the tool. The Source IPs hunt view is analytics only — its alerts
   are judged like everything else. (Legacy IP verdicts migrate to the
   Deleted-verdicts ledger; the labels they had applied stay operative.)
   **Derived request verdicts** (computed, not inherited): `confirmed clean` —
   ALL alerts confirmed FP; `partial` — some confirmed, others open (shown as
   `n/m`); `true-positive` — any alert so labeled; `unreviewed` —
   nothing judged yet. The verdict values are `false-positive` and
   `true-positive` only; any other stored value counts as *unreviewed*
   in derived verdicts — the judgment is still owed, and the counts
   always sum to n.
   **Verdict patterns**: a payload/parameter/combo verdict records the judgment
   about the *pattern*. A cluster-scoped label confirms only what that cluster
   shows; the row then displays the pattern's **open remainder** — "912 open
   alerts remain across all rules" — with a **fill** action that confirms the
   pattern's remaining occurrences, so the broad step is taken with the
   evidence visible, never guessed at label time. The fill (like the "all
   occurrences" checkbox, like every broad action) fills only matching
   **unreviewed** alerts under ANY rule; it is safe by construction — explicit
   judgments are never touched — and idempotent. Re-judgment updates only
   alerts owned by the previous pattern; clearing withdraws that pattern and
   removes only labels owned by it. Explicit judgments are preserved even when
   they carry the same label, because `alerts.label_source` records ownership.
   Signature propagation uses the same source model: rule/URI/target define
   ownership, while value only filters each action. Other alerts on the same
   requests stay unreviewed, so nothing is confirmed by inheritance. Cluster pages
   show cross-rule relations, the request inspector badges known payloads, and
   **Judgments** lists live coverage — including each pattern's open matches,
   with the same fill affordance on the ledger.
6. **Review & correlate** — the Worklist's by-endpoint lens ranks endpoint/parameter
   tuples by alert mass and blind spots; **Coverage** shows custom-rule coverage;
   pivot and correlate views follow a payload, endpoint, parameter, combo, or
   source IP without turning analytics into an IP-wide verdict.
7. **Withdraw verdicts** — the **Judgments** page lists live patterns and their
   coverage. Withdrawal is a tombstone, not a shred: the justification stays
   queryable and the alert labels it left behind remain operative. Clearing from
   a labeling form also withdraws the pattern, but removes only labels owned by
   that action; explicit Judgments-page withdrawal leaves those labels operative.
8. **Write the exclusions** — the Judgments page's *Exclusion candidates* lens
   turns each live false-positive pattern into the ModSecurity exclusion it
   implies, **costed live from the analyst's own labels** before a single conf
   line is written, and costed the way CRS decides: FP mass removed, requests
   unblocked at the threshold, blocked attack requests that would slip below
   the threshold once the scope's points come off (red — never written), TP
   alerts silenced on requests that stay blocked (green — but the export
   notes them), unreviewed alerts also matching the scope (amber — judge
   them first or keep the narrow lines), and the other rules still firing on
   the same requests (residual detection). The lens badges every green
   candidate with its **greedy pick rank** (#1 buys the most now — marginal
   unblocked requests, then FP mass; every later rank is re-costed in
   the margin of the earlier picks, so the badges are the order the
   greedy loop would write them in) and carries the
   verified feeder-chain flags: covering a
   feeder rule (921170 → 921180, `kb.FEEDERS`, chains proven against the
   CRS source) silently disarms its dependents with no log evidence,
   while covering only the dependent is contained — its feeder stays
   armed. Candidates are **phase-aware**: a ctl action only disarms rules
   that execute after it, so a phase-2 parameter exclusion can never
   remove a phase-1 rule — those ctl lines would be silent no-ops. The
   dead rules are split out (KB phase fact, generated from the CRS
   source), never written; the cost counts only the alerts the condition
   can actually silence (the benefit, the TP slips, the residual), the
   directive carries a TODO naming the phase-1 companion owed, and a
   pattern whose rules are all phase 1 exports as an honest comment
   instead of a rule with empty actions. Phase-1 conditions (endpoint,
   cookie name) reach every rule — the shape of the WordPress plugin's
   wp-cron and cookie exclusions. The conf itself is the engineer's to write.
   **Export conf** writes the green candidates as a runtime-exclusion
   file with justifications as audit comments (tutorial-8 placement: include
   before the CRS include); held-back candidates are counted in the header,
   never silently dropped. Before the file is served it is validated with
   the CRS project's own tooling: it must parse as SecLang (msc_pyparser —
   a parse failure is a workbench bug and the route refuses to serve), and
   **crs-linter** (the linter the CRS project runs over its ruleset) is run
   in-process with its findings recorded in a `# Validated:` header line.
   Directives target what the alerts actually hit:
   a payload that only ever fired on `REQUEST_COOKIES` is scoped by the
   observed cookie name (`SecRule REQUEST_COOKIES_NAMES "@streq …"`,
   `ruleRemoveTargetById=…;REQUEST_COOKIES:<name>`, phase 1), never an ARGS
   condition that cannot match. The **condition sandbox**
   (`/p/{pid}/sandbox`, "Test a rule…" on the candidates lens) is the
   same loop for conf the engineer writes by hand: paste a
   runtime-exclusion `SecRule` — or a whole package file — and it is
   replayed against the ingested evidence, one cost card per rule in the
   same grammar (FP mass, unblocks, attack slips red, unreviewed amber,
   residual, dead phase-1 ctl lines) plus the paste's aggregate
   blocked-before → blocked-after. The sandbox never executes the rule
   and never guesses: v1 evaluates endpoint conditions
   (`REQUEST_URI`/`REQUEST_FILENAME`/`REQUEST_METHOD`/`REQUEST_PROTOCOL`,
   `@rx/@streq/@beginsWith/@endsWith/@contains/@unconditionalMatch`,
   chained stanzas, `ruleRemoveById` id-or-range / `ruleRemoveTargetById` /
   `ruleRemoveByTag` / `ruleRemoveTargetByTag`) plus the **startup-time
   exclusion directives** the tutorial-8 conf mixes into the same file
   (`SecRuleRemoveById` id-or-range, `SecRuleRemoveByTag`,
   `SecRuleUpdateTarget*` with a negated target — modeled as
   unconditional blocks, because a config-load removal hits every
   request before any phase) and the **section gates** the WordPress
   plugin uses (`SecMarker` labels are inert; a matching
   `skipAfter:LABEL` rule switches the rules between it and the marker
   off for that request, per phase, in file order — replayed faithfully
   per request, and the cards say which requests switched a rule off);
   anything else — ARGS or
   cookie conditions, counters, transformations other than `t:none` —
   is a hard error naming the line, because a
   wrong number here would deploy a bad exclusion. With the whole file
   evaluating, the response carries the **package audit** — the paste
   judged against the analyst's own labels: which of the confirmed FPs
   it covers (redundant with your own conf), which it leaves (your
   residual worklist, per rule), and which true-positive alerts it
   would silence (the damage, per rule). Parsing itself is the
   CRS project's own SecLang parser (**msc_pyparser**, the engine under
   the CRS linter) with two never-guess guards on top: a construct
   truncated at end-of-input — which the parser would otherwise accept
   silently — fails the line-accounting check, and CRLF pastes parse
   identically to LF. The Coverage page is the feedback half of
   the same loop: it audits the deployed rules against the CRS evidence.

## Keyboard & speed

- **Plain language at point of use** — the app's vocabulary is fixed:
  a *judgment* is the act, *false positive / true positive* the values,
  a *pattern* the generalization. Bespoke terms (mass, blind spot,
  residual detection, feeder, threshold, sub-split, tuning candidate,
  phase-1 rules) render with a dotted underline: hover or keyboard-focus
  reveals a one-line plain-language definition (no JavaScript; the
  definition is always in the accessibility tree), so no term decides
  something without being defined where it appears.
- **Quick jump (Ctrl+K / Cmd+K)** — from any project page, search rule IDs,
  request URIs/unique IDs, and payload values; arrow keys navigate, Enter opens,
  Esc closes. The trigger button stays hidden without JavaScript.
- **Request inspector keyboard labeling** — with focus anywhere in a
  score-breakdown row (the row, a link, a pivot value), **F** (false
  positive), **T** (true positive), **C** (clear), **↑↓** move between rows.
  A focused verdict select keeps all of its native keys — its type-ahead
  letters must not apply verdicts by accident, so F/T/C wait until focus
  leaves the select. The keys drive the row's own per-match-group form — the
  same narrow judgment scope as the select + apply, without the mouse trips.
  After each judgment, focus advances to the next unreviewed row.
- **Cluster page keyboard labeling (assist mode)** — payload-hunt and
  sub-split rows work the same way, except pattern verdicts require a
  justification note, so **F**/**T**/**C** open the row's Label… form with
  the verdict preselected and the cursor in the note field; type the
  justification and press Enter to apply. **Esc** closes the form, **↑↓**
  move between rows, and focus advances to the next row that still has
  unreviewed alerts after each applied verdict.
- **Undo toast — a plain-language receipt** — applying a NEW payload/parameter/combo
  judgment pattern shows a brief "Judgment recorded … [Undo]" toast that is also
  the receipt: what was decided, how many alerts it covered, and the pattern's
  open remainder across ALL rules ("1,064 alerts labeled · 912 still open across
  all rules" — or "nothing left open for this pattern" when the fill covered it).
  Undo clears only the labels owned
  by that verdict and withdraws the pattern; explicit judgments are never
  touched. Re-judgments offer no undo (the previous verdict record is replaced,
  so no prior state exists to restore). Without JavaScript the same toast is
  rendered server-side from the redirect's one-time handoff params.
  A pattern that matches **0 alerts anywhere** is still recorded but the toast
  turns into a warning — "matched 0 alerts — check the value and scope"
  (role=alert, Undo still offered): a dead pattern is almost always a typo'd
  value or a mangled scope, not a judgment.
- **The scope ladder in the preview** — the cluster label form's *preview*
  shows every rung it can produce with live counts — *this rule only (152) ·
  this value on all rules (1,064 — check "all occurrences") · the whole
  parameter 'keys' (1,976 — check "whole parameter")* — so the scope choice is
  made with the numbers in view (computed on demand, never per row), and the
  blast radius line above it comes from the apply path's own selection, so
  the preview cannot drift from the action.
- **Request list pagination** — Explore's request table pages through all
  matching requests (100 per page by default, `?limit=` overrides); out-of-range
  pages clamp into the valid range.

## Roadmap — not implemented in the current tree

These design goals are retained for a future iteration. The current app has no
routes, pages, or behavioral tests that present them as working features:

- **Remaining scope-ladder rungs** — the candidates lens costs
  payload/parameter/endpoint candidates, and each candidate covering
  five or more rules now carries its **tag alternative** costed
  (`tag scope: +N unobserved rule(s)` — a
  `ruleRemoveTargetByTag=OWASP_CRS` line on the same scope would also
  disarm every CRS rule that never fired on this traffic; the count
  comes from `kb.rules_with_tag`, answered from the KB's mechanical
  facts — OWASP_CRS = every generated rule, an `attack-*` tag = the
  rule's attack class, anything else honestly unanswered). The sandbox
  shows the same number on every tag-based ctl it evaluates. Remaining:
  rule-global candidates
  with exposure measured across URIs, paranoia-level weighting, and
  armed-sibling warnings carried from the cluster pages into the export.
- **Simulation** — apply proposed exclusions and recompute the score
  distribution without re-running traffic, including treatment-gap reporting
  (the candidates lens already computes the exact per-candidate blocking
  outcome — requests unblocked, and blocked attack requests slipping below
  the threshold; the aggregate before/after distribution is not recomputed).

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
  same-label judgments. Migrated labels are explicit.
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
  classes, phases, sibling families) are generated from the CRS rules source into
  `app/kb_generated.py` by `tools/generate_kb.py` — regenerate against the
  ruleset your logs actually ran (`python tools/generate_kb.py
  /path/to/coreruleset/rules`). The phase facts drive the candidates'
  reachability arithmetic and the sandbox's dead-line detection;
  `kb.rules_with_tag` answers tag coverage from the same generated facts
  (OWASP_CRS = every rule, `attack-*` = the attack class, anything else
  honestly unanswered). Curated analyst judgment (known FP classes,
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

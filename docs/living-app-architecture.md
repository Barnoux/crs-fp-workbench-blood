# The Living-App Architecture — design reference

**Status:** design, agreed in discussion; not yet implemented. Phase 1 is the
first cut. This document freezes the ideas so the phases have a reference.

The workbench today is a tuning loop over a frozen snapshot: a project is one
ingest batch of one app's logs, and every judgment — labels, verdict
patterns, exclusion candidates, the exported conf — lives inside that
project. That is the right shape for **day 0**: the first tuning of a WAF
for a new application. This document is about what happens **when the
protected app lives**: new traffic arrives, exclusions age, CRS gets
upgraded, endpoints appear and disappear, and people forget why a conf
line exists.

---

## 1. The coverage thesis

The app's goal was never "write exclusions". The analyst's decision is a
**coverage decision**, and coverage is the invariant the whole system
computes:

- **FP coverage** — benign traffic that passes: covered (unblocked) vs
  *residual* (still blocked).
- **TP coverage** — attack traffic that is caught: detected vs *slipping*.

Every exclusion is a transfer between the ledgers: FP coverage bought at
the risk of TP coverage. The cost grammar (FP mass, unblocks, TP slips,
residual, dead lines) *is* coverage accounting. So:

- **Baseline** = *establish* coverage (judge, exclude, deploy).
- **Living** = *verify* coverage, continuously: does the deployed setup
  still cover what we judged — and only what we judged?

The honest coverage sentence is always three numbers, never two:
**covered, slipping, unjudged**. Coverage never claims completeness; the
unjudged remainder is part of the reading.

The loop-closing feature: **predicted vs. realized**. Every conf line
leaves with a cost card (the prediction). Fresh evidence recomputes the
same card (the reality). The diff is what builds trust in the tool and
the analyst's decisions — and what flags drift before it becomes loss.

---

## 2. The model: split the entity, anchor judgment to the app

Diagnosis: the `projects` table does four jobs — it names the protected
app, scopes one evidence window, owns all judgment, and is the export
context. Every lifecycle gap is that one foreign key anchoring judgment
to a window.

```mermaid
erDiagram
    APP ||--o{ WINDOW : "accumulates evidence"
    APP ||--o{ VERDICT_PATTERN : "owns judgment"
    APP ||--o{ CONF_REVISION : "versions"
    CONF_REVISION ||--o{ DEPLOYMENT : "marked live"
    WINDOW ||--o{ REQUEST : ""
    REQUEST ||--o{ ALERT : ""
    VERDICT_PATTERN ||--o{ PATTERN_EVAL : "tested by"
    WINDOW ||--o{ PATTERN_EVAL : ""
    VERDICT_PATTERN ||--o{ CONF_REVISION : "costed into"
    CONF_REVISION ||--o{ VERIFICATION_RUN : "audited by"
    WINDOW ||--o{ VERIFICATION_RUN : ""
    VERIFICATION_RUN ||--o{ FINDING : ""
```

Key decisions:

- **Windows stay** immutable, append-only, verified evidence (today's
  projects, renamed). No stream: **file-only ingest** (netnea, Caddy),
  by decision. Higher frequency is an ops choice (cron + the upload
  endpoint), never architecture.
- **Verdict patterns lift to app level.** A pattern is a *falsifiable
  hypothesis about the application* ("`redirect_to` on /wp-login.php
  legitimately carries URLs"), not a fact about one window.
- **`pattern_eval`** — each new window *re-tests* every active pattern
  and records the result. Novelty signals (a pattern never flags itself
  as wrong — that needs an incident):
  1. a rule id the pattern never fired on before,
  2. an endpoint shape never seen under the pattern,
  3. a match on a request whose score the pattern does not explain,
  4. an overlap with a pattern of the opposite label.
  Zero-novelty replays confirm silently; anything novel needs a click.
- **Two-state labels**: *suggested* (pattern-authored on new evidence,
  visible, excluded from candidate costing) and *confirmed* (counted).
  The instrument never decides; auto-relabeling is the one thing the
  workbench must never do.
- **Conf becomes a versioned artifact**: revisions carry their cost
  cards; a manual **deployment ack** marks one live. The conf ledger
  knows what is deployed, when, and why — and enables **delta exports**
  (only what changed) with justifications carried from the original
  patterns.
- Labels stay evidence-time facts (per-alert); `label_source` points at
  the app-level pattern. Old labels never flip silently — patterns have
  status (active / retired with reason); the tombstone ledger keeps
  institutional memory.

---

## 3. The verification pipeline

Verification runs automatically on every window ingest (and on demand;
stored runs are re-runnable and deterministic):

```
ingest file → window (verify, unchanged ethics)
   → pattern replay        → pattern_eval + novelty flags + suggested labels
   → deployed-conf replay  → per-line realized coverage (THE SANDBOX ENGINE)
   → residual split        → uncovered FP vs. unjudged mass
   → predicted vs realized → per conf line
   → findings              → the review queue
```

The engine is the existing condition sandbox, promoted: it already
parses arbitrary SecLang (msc_pyparser), replays it against evidence,
and produces per-line cost cards with phase reachability, dead lines and
never-matches warnings. What is added is the ledger (runs, findings),
not the engine.

Findings vocabulary (typed rows, each a known micro-decision):

| Finding | Meaning |
|---|---|
| `delivered` | line realized ≈ predicted (silent, healthy) |
| `over_delivered` | the exclusion's scope quietly widened (new endpoints under a `beginsWith`) |
| `slip_candidate` | the line silences attack-shaped or unjudged traffic |
| `residual_fp` | benign-pattern traffic still blocked — a coverage gap |
| `latent_fp` | passing traffic nearing the threshold on FP patterns — "about to block" |
| `dead_line` | ctl lines referencing retired rule ids / matching nothing |
| `pattern_conflict` | an FP pattern now matches TP-shaped evidence |
| `unjudged_mass` | blocked traffic no pattern explains (the honest remainder) |
| `thin_margin` | worst TP-scored request passes within N points of the threshold |
| `judgment_overturned` | an incident proved an FP judgment wrong |

---

## 4. Judgment tiers

Volume makes request-walking of passing traffic impossible; honesty
makes ignoring it dishonest. Two tiers, distinguished by the *unit* of
judgment:

- **Tier 1 — blocked traffic (score ≥ threshold): request-level,
  mandatory.** Today's loop. Exclusions are costed and written here.
- **Tier 2 — passing traffic (score ≤ threshold): pattern-level,
  opportunistic.** Judge rules and value clusters from the worklist,
  not requests. One judgment covers thousands. Buys *knowledge*: a
  benign pattern scoring 4 today blocks tomorrow (threshold, PL, CRS
  change) — judged now, the exclusion is a confirm instead of a re-hunt.
  Attack-shaped passing traffic is the detection-gap signal (`thin_margin`,
  `tp_erosion`).

**Knowledge and artifact split**: patterns are cheap insurance and grow
with Tier-2 work; the conf stays exactly as big as the current pain.
A zero-unblock pattern is knowledge, not a conf line — exported when a
config change makes it actionable (`latent_fp` findings, the CRS-upgrade
check).

---

## 5. The TP ledger: three states, and the incident trilogy

| TP state | Meaning | How it is known |
|---|---|---|
| detected & blocked | alert + score ≥ threshold | verified by replay (the standing loop) |
| detected, passing | alert, score < threshold | `thin_margin` worklist (pre-incident); incident record (post) |
| undetected | no alert at all | **learned only from external discovery** |

Coverage's declared boundary: alert-less incidents cannot be found by
this instrument. What it owes is fast learning and full attribution. All
three incident cases share one post-incident machinery — **locate →
attribute → overturn/narrow → re-cost → delta-revert → remember**:

**a) Missed TP (no alert).** The request row exists (it passed); an
**incident record** holds the externally-sourced fact (schema gap today:
labels are alert-anchored — an incident needs a request-level judgment
home). Attribution needs the real engine (Coraza tier): would CRS have
alerted — at the deployed PL? at a higher PL? **with the deployed conf?
** (the gravest case: `exclusion_enabled_incident` — our own line
silenced what would have caught it). Outcomes: a 900-series custom
monitor rule, a PL proposal with priced cost, or accept-documented. The
incident's shape becomes a TP pattern so the class is detected from
then on.

**b) Thin margin (alert, passed under threshold).** Fully in the
evidence: attribution is arithmetic (points, PL-disarmed rules via the
KB, exclusion-silenced alerts via the sandbox replay). Pre-incident this
is foreseeable: the standing `thin_margin` report. The remediation
options each have a price tag the app already computes: threshold move
(the slider + verdict-stacked chart price it live), PL raise (KB facts
price what newly fires), custom rule, accept-documented.

**c) Overturned judgment (alerts were labeled FP).** The system's ground
truth was wrong; only the incident reveals it. The provenance chain names
every link: judgment → pattern → conf line → silenced points → passed
attack. Split the pattern (benign stays, attack becomes TP) or retire it
(tombstone: "retired: incident #N"). The exclusion's card re-costs red
instantly; the delta reverts or narrows the line; the pattern's whole
scope re-enters the review queue (blast radius, contained and visible).
The lesson the incident teaches, permanently: **an exclusion on
alert-indistinguishable traffic is a hole by construction** — the honest
answers are narrower scope, custom detection, or an app-side fix.

One permanent wording rule after case (c): FP coverage is **"covered by
judgment"**, never "verified benign" — the instrument's confidence is
exactly as good as the judgments it traces, and the ledger names which
one to distrust.

---

## 6. What exists vs. what is built

| Piece | Status |
|---|---|
| Evidence ingest + verification (both formats) | **built** |
| Window = immutable verified evidence (`projects`, per-window `rules` snapshot) | **built** (needs the `apps` anchor) |
| Pattern machinery (matcher, fill/undo, provenance `label_source`, tombstones) | **built** — window-scoped |
| Cost grammar (`_candidate_cost`, phase reachability) | **built** |
| Candidate generation, audited export, crs-linter gate | **built** |
| **The verification engine (condition sandbox: parse + replay + cost)** | **built** — takes pasted conf, stores nothing |
| KB per CRS version + regeneration tool | **built** |
| `apps` anchor, app-level pattern lift, `pattern_eval`, novelty flags | to build (phase 2) |
| Suggested/confirmed label state | to build (phase 2) |
| Conf revisions with stored cost cards, deployments ledger | to build (phase 1) |
| Verification runs / findings, review queue | to build (phase 1 UI, phase 3 continuous) |
| Predicted vs realized, trend dashboard | to build (phase 3) |
| CRS-upgrade regression runs | to build (phase 4) |
| Coraza engine-verified tier (incident attribution) | to build (phase 4) |
| Incident records, request-level judgment | to build (phase 4) |

The one-line read: everything intellectual is built; what is missing is
time and bookkeeping — schema, orchestration, UI. No new algorithms.

---

## 7. Phases

1. **Prove the loop with zero new plumbing.** The sandbox gains "mark as
   deployed" (deployment + revision with stored cost cards) and "verify
   deployed revision" (run the evaluator on a window, store the run,
   show findings). Manual, demo-testable.
2. **The time spine.** `apps`; verdict patterns lift to app level;
   `pattern_eval` + novelty flags; suggested/confirmed labels. The
   honesty rules re-argued for the time dimension.
3. **Verification as the product.** Runs on every ingest; findings
   queue; predicted-vs-realized; trend dashboard; delta exports.
4. **The incident path.** CRS-upgrade regression runs; the Coraza
   engine-verified tier; incident records and the missed-TP /
   thin-margin / overturned-judgment machinery.

---

## 8. The UI: two modes, and what gets subtracted

Today's navigation is the workflow made chrome: five steps
(`Overview → Worklist → Explore → Judgments → Coverage`), every page
keyed to one window (`/p/{pid}`). That is right for day 0 — and it is
what dissolves once the app lives.

**Baseline mode** (new app, no deployment yet): today's walkthrough UI,
wrapped as the baseline wizard. Nothing removed.

**Living mode** (from the first deployment ack): the app home becomes
the coverage state — the standing question is *"is my coverage still
what we judged?"*

```
/                          Apps list (today's project list, reframed)
/app/{aid}
  ├─ Coverage    ← home: FP covered · residual | TP caught · slipping | unjudged
  │                trend across windows · deployed revision card · [Verify now]
  ├─ Queue       ← typed findings, each with its one-click path
  ├─ Patterns    ← app-level judgment knowledge + history (tombstones)
  ├─ Draft       ← delta candidates → export (appears only when non-empty)
  ├─ Windows     ← timeline; each window keeps the evidence pages
  └─ Audit       ← the sandbox: paste-drift check; engine replay (phase 4)
```

The evidence pages (Overview, Explore, Worklist, clusters, request
detail) live under a window, unchanged as tools — they become
deep-linked destinations that findings open with context preloaded:

| Finding | Opens |
|---|---|
| novel rule under pattern P | cluster view, filtered to that rule, that window |
| `residual_fp` on endpoint E | Explore → blocked requests at E |
| `over_delivered` on line L | Audit with L loaded + the newly-matching requests |
| clean replay (no novelty) | the queue row itself — Confirm all, one click |

The subtraction list — nothing analytical is removed, only the
scaffolding that assumed judgment starts from zero every time:

1. **The persistent workflow chrome** — the walkthrough is a *mode*
   (baseline), not the app's permanent skeleton; after the first
   deployment it is replaced by Coverage + Queue.
2. **The window-scoped five-item top nav** — the top nav becomes
   app-scoped; window pages get a slim evidence sub-nav.
3. **Judgments as a nav destination** — splits into Patterns
   (knowledge) and Draft (artifact, arrived at from a finding). The
   deleted-verdicts ledger becomes Patterns → history.
4. **The suppress-FP switch on Overview** — subsumed by deployed-conf
   replay once a deployment exists; baseline mode only.
5. **Explore's always-on tabs** — outliers/duplicates/IPs appear only
   when non-empty for that window; requests and pivot stay.
6. **Threshold as a URL parameter** — becomes app-level state from the
   ledger; the Overview slider stays as decision support.
7. **The "new project" ceremony** — becomes "Add window"; the Caddy
   app-picker runs once, at baseline.
8. **Coverage as a custom-rules page** — merged into the app Coverage
   view (deployed conf + custom rules, one picture).

Untouched by design: quick-jump (Ctrl+K), keyboard labeling, every
ingest-verification notice, the sandbox paste box (the Audit view's
heart), and the demo loader.

---

## 9. Rejected alternatives (and why)

- **Naive copy-forward** (clone old verdicts into new projects) —
  re-applies stale judgment with no falsifiability; poisons the cost
  numbers' provenance.
- **Conf-replay-only monitoring** — audits but cannot re-tune; the
  labeling effort is the scarce resource and must accumulate.
- **Knowledge outside the DB** (YAML/git) — severs live costing, the
  tool's differentiator. Portable export (CRS plugin format) is an
  artifact, not the source of truth.
- **Live log streaming** (Caddy `output net`) — dropped by decision:
  turn a local tool into always-on infrastructure for latency FP tuning
  does not need. Cron + upload endpoint covers the demand as an ops
  choice.
- **Full event sourcing** — conf revisions + pattern evals are the
  right middle; a full event log is complexity without a needed query.

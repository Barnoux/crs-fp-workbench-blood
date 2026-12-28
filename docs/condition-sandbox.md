# Design — the condition sandbox (improvement #2)

**Status:** v1 SHIPPED (`app/condition_eval.py`, route
`/p/{pid}/sandbox`, `tests/test_condition_sandbox.py`). The shipped cut
is the "make it work first" version: endpoint conditions only
(REQUEST_URI / REQUEST_FILENAME / REQUEST_METHOD / REQUEST_PROTOCOL),
`@rx/@streq/@beginsWith/@endsWith/@contains/@unconditionalMatch`,
chained stanzas, the four ruleRemove* ctl forms, AND the startup-time
exclusion directives the tutorial-8 conf mixes into the same file
(SecRuleRemoveById id-or-range, SecRuleRemoveByTag,
SecRuleUpdateTarget* with a negated target — unconditional blocks,
no phase penalty); everything else is
a hard ParseError naming the line. Strict parser, phase reachability,
the candidates' cost grammar, and the honest never-fires warning are in.
The open questions below are answered as shipped: (1) v1 is the narrow
variable scope — ARGS/cookie conditions are hard errors until the
audit-log ingest gives full parameter fidelity (then they become
three-valued, per the design below); (2) overlapping rules aggregate on
the union of silenced alerts, and the paste's aggregate blocked count
includes red rules' attack slips (the WAF does not know the labels);
(3) stateless — a POST form, nothing persisted.

The rest of this document is the forward design the v1 grows into.

## The problem

The exclusion candidates lens costs and writes the rungs the app itself
generates (payload / parameter / endpoint-combo). But real confs — and the
upstream WordPress/Drupal exclusion packages — are hand-built: chained
conditions (`ARGS:action "@streq resetpass"` + `&ARGS:action "@eq 1"`),
filename operators (`REQUEST_FILENAME "@endsWith /wp-login.php"`),
tag-based removals (`ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:content`),
many ctl actions under one condition. Today, every such line is an act of
faith: nothing replays it against the ingested evidence before it is
deployed.

**Goal:** paste any runtime-exclusion `SecRule` (one rule or a whole package
file) into a box; the app replays it over the project's ingested requests and
reports, with the same cost grammar as the candidates lens — FP mass
removed, requests unblocked at the threshold, blocked attack requests that
would slip (red), unreviewed exposure (amber), residual detection, dead
ctl lines (phase reachability). The conf is never executed; it is
*evaluated against evidence*.

## Non-negotiable design rules

1. **Strict parser, hard errors.** Anything the evaluator cannot prove it
   understands (unknown variable, unsupported operator, a transformation
   other than `t:none`, a ctl form it can't resolve) is a hard error naming
   the construct — never a silent mis-evaluation. A wrong number in this
   tool is worse than no number.
2. **Three-valued condition logic.** The evidence store has full request
   fidelity only for what the logs carry: URI, method, status, referer, UA,
   content-type, scores; parameter/cookie *values* exist only where an
   alert fired on them (alert `target`/`full_value`). So every condition
   evaluates to **match / no-match / UNKNOWN**. A rule conditioned on
   `ARGS:action` cannot be verified on requests where `action` never
   alerted — those requests are counted as *unverifiable*, listed with
   drill-down, never folded into "matched" or "not matched". The honest
   answer to "what does this rule do?" includes what the evidence cannot
   show.
3. **Reuse the cost engine.** The output is `_candidate_cost`'s grammar
   (red/amber/green, unblocks, TP slips, residual, threshold), applied to
   the alerts the pasted rule would silence — the same badges, the same
   sentences, the same export notes. The sandbox is the candidates lens
   for arbitrary conf text, not a new mental model.
4. **Phase reachability applies** (shipped with improvement #1): a
   phase-2 condition cannot silence a phase-1 rule; the sandbox flags
   those ctl lines as dead and keeps their points out of the arithmetic.

## What the evaluator knows, per variable

| Variable | Fidelity | Notes |
|---|---|---|
| `REQUEST_URI`, `THE_URI` | full | as logged, query string included |
| `REQUEST_URI_RAW` | full | same bytes, no decoding applied (store raw too) |
| `REQUEST_FILENAME` | derived | URI minus query string (`@endsWith`/`@rx`/`@beginsWith` on it work exactly) |
| `REQUEST_METHOD`, `REQUEST_PROTOCOL` | full | |
| `REQUEST_STATUS` | full | |
| `REQUEST_HEADERS:Referer/User-Agent/Content-Type` | full | the three headers the access log carries |
| `REQUEST_HEADERS:*` (others) | UNKNOWN | listed as unverifiable, not guessed |
| `ARGS`, `ARGS_NAMES`, `&ARGS:name` | evidence-limited | only names/values that appear in alert targets/values; everything else UNKNOWN |
| `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES` | evidence-limited | same — cookie names appear only where a rule fired on them |
| `REQUEST_BODY`, `FILES` | UNKNOWN (v1) | body bytes are not stored |

Operators v1: `@rx` (Python `re`, applied with the same semantics
documented), `@streq`, `@eq`/`@ge`/`@le` (for `&ARGS:x` counters),
`@contains`, `@beginsWith`, `@endsWith`, `@within`, `@unconditionalMatch`,
and negation (`!`). Chained stanzas: every stanza must evaluate to match
(UNKNOWN anywhere ⇒ the request is unverifiable, with the failing stanza
named). Transformations: `t:none` only; any other `t:` is a hard error
(v2: implement `t:lowercase` etc. — the small, spec'd subset the WP plugin
actually uses).

## ctl semantics (the silencing model)

For each matched request, the block's ctl actions silence alerts:

- `ctl:ruleRemoveById=R` (id or `A-B` range) — all alerts of those rules;
- `ctl:ruleRemoveTargetById=R;TARGET` — alerts of rule R whose target
  matches TARGET (`ARGS` = the whole collection, `ARGS:name`,
  `ARGS_NAMES`, `REQUEST_BODY`, …; the grammar the alerts' `target`
  column already uses);
- `ctl:ruleRemoveTargetByTag=T;TARGET` — alerts carrying tag T
  (the `alert_tags` table) whose target matches; `attack-sqli` and
  `OWASP_CRS` are already distinguishable there;
- `ctl:ruleRemoveByTag=T` — every alert carrying tag T.

Unknown rule ids / tags / target grammar ⇒ hard error naming the line.

## The report

Per pasted rule block, one card in the candidates-lens grammar:

- **coverage:** N requests matched (X% of project traffic), M unverifiable
  (named stanza, drill-down list) — the two numbers are always shown
  together, so an analyst never mistakes "no TPs touched" for "the
  condition never fires";
- **cost:** FP mass removed, requests unblocked at the threshold, TP slips
  (red — the rule must not be deployed as written), silenced TPs on
  still-blocked requests (green, noted), unreviewed exposure (amber),
  residual detection, dead ctl lines;
- **aggregate:** the whole paste's before/after blocked count at the
  project threshold (the number the Overview slider would show).

A rule that matches nothing is a warning, not a pass ("this condition
never fires on your traffic — typo or a package meant for a different
setup?").

## Placement and rollout

- New page `/p/{pid}/sandbox` ("Test a rule"), linked from the candidates
  lens header next to Export conf — the loop becomes: cost the generated
  candidates → hand-adjust the conf (chains, tags, merges) → verify the
  adjusted conf against the same evidence → deploy.
- New module `app/condition_eval.py`: `parse(text) -> [RuleBlock]`
  (strict, line-numbered errors) and `evaluate(pid, blocks) -> report`;
  no template logic beyond rendering the existing cost badges.
- Multi-rule paste (a whole plugin file) is the same input shape — the
  **package audit** (improvement #6) becomes a thin wrapper: paste the
  WordPress plugin, get one card per rule plus the aggregate; rules that
  overlap your own confirmed FPs, rules that remove protection on
  endpoints where your traffic shows TPs, and your FPs the package does
  not cover.
- Guard mining (improvement #3) feeds this in the other direction: it
  proposes candidate chain guards, and the sandbox is where the proposal
  gets verified before it is written.

## Test strategy

- Parser: golden accept/reject suites — the WP plugin's rule shapes
  (ends-with filename, chained `&ARGS` guards, tag removals, ranges) must
  parse; unknown constructs must fail with the line number and the
  construct named.
- Evaluator: hand-built tiny projects (the `_phase_carrier` pattern) with
  deterministic scores — matched/unverifiable/TP-slip/dead-line numbers
  asserted exactly; the demo dataset for one end-to-end card with
  verified totals.
- No test may assert an approximate match — the sandbox's contract is
  exactness or a hard error.

## Decisions taken (v1, keep it simple)

1. **v1 variable scope** — endpoint conditions only; ARGS/cookie
   conditions are hard errors. The three-valued logic below is the v2
   design, unlocked by the `modsec_audit.log` ingest (full parameter
   fidelity); without it, "UNKNOWN" would dominate every ARGS-conditioned
   rule and the tool would answer almost nothing.
2. **Aggregation of overlapping rules** — silencing is a union
   (ModSecurity applies every matching rule's ctl); the aggregate
   blocked-before → blocked-after counts FP unblocks AND red rules'
   attack slips, because the paste is costed "as written" — the WAF does
   not know the analyst's labels. Each card keeps its own verdict.
3. **Stateless** — a POST form, results rendered on the response page,
   nothing persisted. A persisted "conf under review" with a diff
   against the live export is a possible v2.
4. **Shipped since this design was written** (the "make it work" pass):
   startup-time directives (`SecRuleRemoveById`,
   `SecRuleUpdateTarget*` with negated targets — unconditional blocks,
   no phase penalty); `SecMarker`/`skipAfter` section gates, applied
   per request per phase in file order (the WP plugin's
   front-end/wp-admin sectioning, replayed faithfully); the package
   audit (covered FPs, the residual-worklist gaps, the disarmed TPs);
   and the tag exposure — every tag-based ctl card carries the
   UNOBSERVED count: the tag covers N CRS rules, M fired here, N−M
   would also be disarmed on this scope with zero observed alerts
   (`kb.rules_with_tag`, answered from the KB's mechanical facts —
   OWASP_CRS = every generated rule, `attack-*` = the rule's attack
   class, other tags honestly unanswered). The candidates lens offers
   the same number as each broad candidate's tag alternative.

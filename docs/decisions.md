# The workbench's logical & functional decisions

Every deliberate behavioral rule in the app, for review: what we decided,
why, and where it is enforced. Where a decision has an edge you want to
revisit, the file reference takes you to the argument.

> **Review outcome (decision walk, one by one):** all 65 decisions
> walked with examples and voted on. **64 kept, 1 dropped** — #17's
> legacy-label accommodation (removed: any non-FP/TP label now simply
> counts as unreviewed, wherever it came from). Two decisions were
> corrected against the code rather than merely kept: #1 (the ingest
> verifies, warns, and keeps a permanent audit record — it does NOT
> reject a mismatching dataset; the doc had overstated it) and #46's
> aggregate ("the paste as written", attack slips included — kept after
> a full explanation). #59 (legend is a key, not a filter) and #56 were
> also explained in full before keeping.

---

## 1. Evidence integrity — what the app refuses to trust

1. **A request's score is cross-checked against its alert reconstruction —
   mismatches are counted, sampled, and warned, never ignored.** Every
   request's independently-logged score (the netnea access column / the
   980170 correlation report) is compared with the sum of its alert
   contributions (CRITICAL=5 / ERROR=4 / WARNING=3 / NOTICE=2). Equal →
   verified; unequal → counted, up to 20 sample uids stored permanently
   in `ingest_stats`, and a warning banner on the Overview ("analysis
   may be unreliable"). A request with NO independent score gets its
   score from the reconstruction — never from a guess. The upload is
   not rejected: refusing would punish the honest case (slightly noisy
   log) to catch the hopeless one; the banner keeps the doubt visible
   (`parsers._assign_scores`, `overview.html` banner, `ingest_stats`).
2. **The join method is measured, not assumed.** WAF transactions are
   joined to access entries by the alert's own URI + time window +
   client IP (the URI disambiguates concurrent HTTP/2 windows); the
   dashboard shows how many were URI-joined vs time-fit fallback
   (`parsers.py`).
3. **Unjoined transactions become synthesized requests** — never
   dropped, never mis-joined (log-rotation gaps stay visible)
   (`parsers.py`).
4. **Coraza's deduplicated alert lines are expanded.** `[data_match_N]`
   pairs mean one line, N real matches; every match scores and every
   match becomes its own alert (`parsers.py`).
5. **Byte-identical alerts are attributed to multiple parameter
   instances, not deduplicated.** From access + error logs alone,
   duplication cannot be distinguished from multiplicity; multiplicity
   is real WAF behavior and every alert counts toward the score
   (`parsers.py`, duplicates view).
6. **One project = one app.** A Caddy file carrying several apps'
   loggers is scoped to one app at upload; other apps' transactions are
   attributed away (unique_id → hostname, or the cross-app time-window
   join) and counted on the dashboard (`parsers.py`).
7. **Formats are detected per upload batch.** Apache and Caddy logs are
   never mixed in one batch (`parsers.py`, README "Log formats").
8. **Custom/local rules (below the CRS 900000–999999 range) are kept but
   never mix into CRS analysis**; their 'emergency' severity scores 0;
   they drive the coverage views that judge them (`db.crs_alerts_iter`,
   coverage views).
9. **Points are computed from severity at read time, never stored** — a
   severity-to-points change is a query, not a migration (`db.py`).
10. **Per-project rule facts are a snapshot keyed by their determinant.**
    Regenerating the KB against a newer CRS never rewrites ingested
    history (`db.py` schema comment).
11. **The alert's `[uri]` and the request's URI are different facts**
    (path only vs. path + query string) and are stored separately
    (`db.py` schema comments).
12. **Parameter values are reconstructed from alert evidence only.** A
    parameter that never appears in an alert shows "no evidence" — the
    honest limitation, stated in place, not hidden (`analysis.py`
    payload hunt; README "Honest limitations").

## 2. The judgment model — what may be labeled, by whom

13. **Alerts are the judgment unit.** A verdict applies to the match
    groups actually judged, never to the rest of the request
    (`analysis.py:1209`, label-group route).
14. **No whole-request labeling.** A request's verdict is *derived*
    (computed from its alert labels), never judged (`main.py:660`).
15. **No labeling by source IP.** An IP is not an identity (one NAT
    address can be ten laptops); the Source IPs view is analytics only.
    Legacy IP verdicts tombstone into the Deleted-verdicts ledger; the
    labels they applied stay operative (`main.py` IP routes, README
    step 5).
16. **The verdict values are `false-positive` and `true-positive`
    only.** Everything else is a state, not a verdict (label forms).
17. **[reviewed — legacy accommodation dropped]** Any stored label that
    isn't `false-positive` or `true-positive` counts as *unreviewed* —
    the judgment is still owed, and n_fp + n_tp + n_unreviewed always
    sums to n (`analysis.py:455`). There is no legacy-value
    accommodation: the rule is generic (the review dropped the
    "legacy labels display as stored / migrate as explicit" framing —
    a non-FP/TP value is just an open judgment, wherever it came from).
18. **Derived request verdicts are computed, not inherited:**
    `confirmed clean` = ALL alerts FP; `partial` = some confirmed
    (shown as n/m); `true-positive` = any TP alert; `unreviewed` =
    nothing judged (`analysis.py`).
19. **Label scopes, narrowest to broadest:** match group (request
    inspector) → payload value, with two scopes — exact *content* or,
    for a parameter-name echo, *whole parameter* (name AND values:
    `ARGS:<name>` + `ARGS_NAMES:<name>`) → (URI, parameter) combo →
    signature (one rule/target/value across its sibling requests — the
    broadest action the inspector offers) (`analysis.py
    _pattern_matcher`, label routes).
20. **A cluster-scoped label confirms only what that cluster shows.**
    The row displays the pattern's *open remainder* ("912 open alerts
    remain across all rules") — the broad step is taken with the
    evidence visible, never guessed at label time (sub-split rows, the
    fill action). [UX move 2] The remainder now rides the action too:
    the undo toast is a plain-language receipt — what was decided, how
    many alerts it covered, and how many are still open across all
    rules (`_apply_pattern`'s `undo["open"]`, carried by the toast and
    the X-FPWB-Undo header) — and the label form's preview shows the
    scope ladder's rungs with live counts at decision time (this rule /
    all occurrences / whole parameter), so the scope choice is made
    with the numbers in view.
21. **The fill / "all occurrences" / every broad action touches only
    matching UNREVIEWED alerts under ANY rule, and is idempotent** —
    safe by construction: explicit judgments are never overwritten,
    even when they carry the same label (`main.py` broad actions,
    `label_source`).
22. **Ownership is recorded: `label_source`** is explicit (`NULL`),
    pattern-owned (`verdict:<id>`) or signature-owned
    (`signature:<key>`); withdrawal/clearing removes only labels owned
    by that action; explicit Judgments-page withdrawal leaves the
    labels operative — a tombstone, not a shred, and the justification
    stays queryable (`db.py`, `main.py`).
23. **Undo exists only where a prior state exists.** Applying a NEW
    pattern verdict is undoable (clears only owned labels + withdraws);
    re-judgment is not (the previous record is replaced). A pattern
    matching 0 alerts is recorded but flagged as a warning — a dead
    pattern is almost always a typo (`main.py` undo route).
24. **Keyboard labeling drives the row's own form** — the same narrow
    scope as the mouse path; a focused verdict select keeps its native
    keys, so type-ahead letters cannot apply verdicts by accident
    (inspector/cluster keyboard handlers).
25. **Judgment debt is owed even where the conf can't reach it.** A
    candidate with unreviewed alerts anywhere in its pattern scope
    stays amber, including alerts on rules the written line cannot
    silence (`analysis._candidate_cost` all_alerts).

## 3. The cost model — how exclusions are judged

26. **Cost is computed the way CRS decides, not the way the analyst
    labels.** The exclusion removes every scope alert's points from its
    request; an attack request (a TP anywhere on it) slips only if its
    score crosses below the threshold with those points gone
    (`analysis._candidate_cost`).
27. **The verdict grammar is three-valued:** red = a blocked attack
    request would slip (never written); amber = unreviewed alerts also
    match (judge first or keep the narrow lines); green = no observed
    attack slips — silenced TPs on requests that stay blocked are green
    but always noted (`analysis._cost_verdict/_cost_reason`).
28. **Phase reachability: a ctl only disarms rules that execute after
    it.** A phase-2 parameter/content condition can never remove a
    phase-1 rule; those ctl lines are split out and never written; the
    cost counts only the alerts the condition can silence; the directive
    names the phase-1 companion owed; an all-dead pattern exports as an
    honest comment, never a rule with empty actions
    (`analysis._reachable_split`, `_candidate_for`).
29. **Unknown rule phase is treated as reachable** — no dead-marking
    without evidence (`kb.phase` docstring).
30. **The greedy pick rank is the write order:** #1 buys the most
    (marginal unblocked requests, then FP mass), every later rank
    re-costed in the margin of the earlier picks — badges are the order
    the greedy loop would write them in, not a static sort
    (`analysis.exclusion_candidates`).
31. **Residual detection is always shown:** which other rules stay armed
    on the same requests — defense in depth is part of the cost
    (`_candidate_cost` resid_pct/residual).
32. **Feeder chains are flagged from verified facts, not suspicion.**
    `kb.FEEDERS` (921170 → 921180, proven against the CRS source with
    `tools/verify_rule_independence.py`): covering a feeder silently
    disarms its dependents with no log evidence; covering only the
    dependent is contained (`analysis.exclusion_candidates`).
33. **Directives target what the alerts actually hit.** A payload that
    only ever fired on `REQUEST_COOKIES` gets the cookie-name condition
    at phase 1, never an ARGS condition that cannot match
    (`analysis._payload_directive`).

## 4. Tag-based scope — how broad is costed

34. **The tag alternative is offered when the per-rule list gets long**
    (≥5 covered rules); below that the per-rule list is already the
    right width (`analysis._tag_alternative`).
35. **The decision number is the unobserved exposure:** the tag covers
    N CRS rules, M fired on this traffic, N−M would also be disarmed on
    the scope with zero observed alerts (`analysis._tag_alternative`,
    `condition_eval._tag_exposure`).
36. **`kb.rules_with_tag` never guesses.** `OWASP_CRS` = every generated
    rule; `attack-*` = the rule's attack class; anything else
    (`paranoia-level-*`, `language-*`) is answered `None` — an
    undercount would understate what a tag line disarms (`kb.py`).

## 5. Export — what gets written

37. **Only green candidates are written; red and amber are counted in
    the header, never silently dropped** (`main.judgments_export`).
38. **Justifications travel as audit comments**; ids start at 10001
    (adjust to your local range); placement is tutorial-8 (include
    BEFORE the CRS include) (`_export_block`, export header).
39. **Silenced TPs are noted in the conf** even when green — the
    engineer sees what the line does on attack traffic (`_export_block`).
40. **Dead phase-1 ctl lines are never written**; the export carries
    the NOTE naming the companion owed (`_export_block`).
40a. **The export's hard gate is a structural SecRule shape gate.** The
    Python oracle refuses to serve the conf unless msc_pyparser parses
    it; this port has no msc_pyparser, and its never-guess sandbox
    parser deliberately refuses ARGS payload rules (the v1 endpoint
    contract, decision 43) — so the export validates the shapes it
    emits instead: every non-comment line a SecRule directive with
    balanced quotes, operator and actions arguments, and the
    id/phase/ctl:ruleRemove actions (`export_shape_gates`). The header
    stamp records that gate; the advisory crs-linter pass is not run.

## 6. The condition sandbox — replay without execution

41. **The pasted rule is never executed; it is evaluated against the
    ingested evidence** (`condition_eval` module docstring).
42. **Strict parser, hard errors.** Anything the evaluator cannot prove
    it understands is a `ParseError` naming the construct and the line;
    a wrong number here would deploy a bad exclusion. Parsing is the
    CRS project's own engine (msc_pyparser) with a line-accounting guard
    against silent truncation, and CRLF pastes parse identically to LF
    (`seclang.py`).
43. **v1 evaluates endpoint conditions only** (REQUEST_URI /
    REQUEST_FILENAME / REQUEST_METHOD / REQUEST_PROTOCOL, six
    operators, chained stanzas). ARGS/cookie conditions are hard
    errors — the honest boundary, rather than a three-valued guess on
    evidence the logs don't carry (`condition_eval`).
44. **Startup-time directives are modeled as unconditional blocks at
    phase 1** — a config-load removal hits every request before any
    phase; a non-negated `SecRuleUpdateTarget*` spec ADDS a target, is
    not an exclusion, and is refused (`_startup_block`).
45. **skipAfter/SecMarker gates replay per request, per phase, in file
    order:** when a skip rule matches, the rules between it and the
    marker are switched off for that request; the label must exist and
    jump forward (`parse_rules`, `evaluate`).
46. **The aggregate is "the paste as written":** FP unblocks AND red
    rules' attack slips count — the WAF does not know the analyst's
    labels; each card keeps its own verdict (`evaluate`).
46a. **The aggregate's two slots are counted honestly — a deliberate
    divergence from the Python oracle.** The oracle counts the
    requests that BECOME UNBLOCKED into `blocked_after` (`s - pts <
    threshold`) and prints it as "→ N blocked", with `before - after`
    (the STILL BLOCKED) printed as "M unblocked" — the slots are
    swapped, so a paste that silences points without unblocking
    anything reads as "0 blocked (all unblocked)". Found while using
    the demo as an analyst: the per-rule card (the candidates grammar)
    said "unblocks 1,091" while the aggregate displayed the same 1,091
    in its "blocked" slot. This port counts the still-blocked into
    `blocked_after` and the became-unblocked into `unblocked`
    (`evaluate`), pinned by the demo numbers (4,986 blocked → 3,895
    blocked, 1,091 unblocked).
47. **A condition that matches nothing is a warning, not a pass** — a
    typo or a package for a different setup (`_card_warning`).
48. **Unknown rule ids/tags in ctl actions are not errors** — they
    silence nothing, and the card says so (`evaluate`).
49. **The package audit answers three questions against the analyst's
    own labels:** covered (redundant with your conf), gaps (your
    residual worklist, per rule), damage (TPs silenced, per rule)
    (`evaluate.audit`).

## 7. The knowledge base

50. **Two layers, generated facts under curated judgment.** Mechanical
    facts (name, PL, attack class, severity, phase, siblings) are
    generated from the CRS source — regenerate against the ruleset your
    logs actually ran; curated entries overlay and win (`kb.py`).
51. **The KB cannot go stale silently:** a curated entry naming a rule
    the generated layer no longer contains fails the drift test
    (`tests/test_kb_generation.py`).
52. **Siblings are derived mechanically** (same attack class + id
    prefix) unless curated overrides where the true family crosses the
    prefix (e.g. 9411xx) (`kb.py`).
53. **An unknown rule degrades to a synthesized stub** with generic
    investigation questions — the analyst is never left without a next
    step (`kb._stub`, DEFAULT_QUESTIONS).

## 8. Ranking & worklists — what the app surfaces first

54. **Cost owed first.** Candidates sort red → amber → green by FP
    mass; the worklist ranks judgment-owed clusters first, blind spots
    first (`exclusion_candidates`, worklist).
55. **A blocked request with unreviewed CRS alerts is a blind spot** —
    ranked first among endpoint tuples; the label filter makes the
    intended scope explicit (`analysis` hotspot/coverage code).
56. **Unknown/legacy label values count as unreviewed** — the judgment
    is still owed, and n_fp + n_tp + n_unreviewed always sums to n
    (`analysis.py:455`).
57. **The coverage lens's honest check is what CRS still fires where
    your own rules fire:** a custom rule covering a TP request is the
    wrong-custom-rule case, a live blind spot, first in the list
    (`analysis.coverage_gaps`).

## 9. UI honesty rules

58. **The overview chart shows the decision, not just the data:** the
    blocked side of the threshold is a labeled zone; verdict splits are
    color-AND-shape (hatched TPs, outlined segments) so they survive
    color-blind viewing; the legend is a key, not a filter (hiding a
    series would silently shorten the stacks) (overview chart).
66. **[added in the UX pass] One noun per concept, defined at point of
    use.** The UI speaks *judgment* (the act), *false positive /
    true positive* (the values, spelled out in prose; FP/TP only in
    compact badges), *pattern* (the generalization) — never the
    verdict/label/judgment soup. Bespoke terms (mass, blind spot,
    residual detection, feeder, threshold, sub-split, tuning
    candidate, phase-1 rules) render as defined terms (`<dfn>`): the
    one-line plain-language definition is always in the accessibility
    tree (opacity, never display:none) and revealed on hover AND
    keyboard focus; the popover is absolutely positioned, so revealing
    it never shifts layout; no JavaScript is involved
    (`templates/_glossary.html`, `.term`/`.term-def` in style.css).
67. **[worklist by-endpoint pass] The queue leads with the verb.** Each
    endpoint-tuple row opens with the decision owed, as a link to the
    place it is made: *review N blocked* (blind spot → the combo
    drill-down), *judge N open* (→ the labeling), or *done* — muted, no
    link owed. A fully-judged tuple whose blocked requests were all
    labeled true-positive says *WAF stopped real attacks*, so the
    analyst reads success, not noise. Judgment progress is a stacked
    FP/TP/open bar WITH text counts (never color-only — the #58 grammar);
    status chips (all / blind spots / needs judgment / done) are
    server-side links whose counts describe the whole queue, never the
    filtered slice; the blind-spot banner is a one-line count — the
    table is the queue and already sorts blind spots first
    (`worklist` endpoints lens, `tests/test_worklist_endpoints_ux.py`).
68. **[worklist by-endpoint pass] The verb is the tuple's own state;
    the request-level blind spot never disappears.** When a tuple's
    alerts are all judged but its blocked requests still carry
    unreviewed CRS alerts from *other* rules, the row says *done* (its
    own state) plus a quiet note — "open alerts from other rules still
    sit on N blocked requests here" — linking to a blocked request's
    evidence; the *review N blocked* verb belongs to the rows where
    those alerts actually live. `blocked_unrev` is therefore
    tuple-scoped: blocked requests carrying THIS tuple's unreviewed
    alerts (`analysis._hotspot_row`, decision 55 refined).
59. **The ordinate is logarithmic and says so;** the table keeps the
    exact numbers (overview).
60. **The suppress-confirmed-FP-noise switch drops its drill links**
    (they filter raw scores) rather than point at the wrong requests
    (overview simulation table).
61. **Every link and number answers an inline message when its filter
    is empty** — no empty charts, no dead ends (empty-state handling).
62. **JavaScript is an enhancement, never a requirement:** the undo
    toast renders server-side from redirect handoff params; quick-jump
    stays hidden without JS; keyboard labeling is the same form the
    mouse drives (templates).

## 10. Data model

63. **Third normal form; combo verdicts stored atomically** (uri,
    target columns); withdrawal is a tombstone (`deleted_at`) that
    keeps the reason on the record (`db.py`).
64. **Legacy databases migrate in place at startup**; additive columns
    never drop old data (`db.py:_migrate`).
65. **Alert tags live in a child table** (`alert_tags`), exploded from
    the log line's CSV - the tag-based exclusions are judged from the
    tags the logs actually carried (`db.py`).
69. **[Blood port] Opening the database keeps a write-ahead log on it**
    (an engine workaround, not a schema rule). The Blood SQL engine reads
    the main database file several times slower on Windows when no
    write-ahead log exists beside it - after a clean exit (which
    checkpoints the log away) or any other tool touching the file - and
    reads at normal speed as soon as one frame is in the log (demo
    database, release build: overview 1,170 ms without a log, 162 ms
    with one; no such effect on Linux). `init_db` therefore ends with a
    header-only write that creates the log: the SQLite header's
    `user_version`, the application's own field, which nothing reads and
    which is flipped between 0 and 1 (any other value is left alone). No
    data is touched and the schema is unchanged; the entry goes when the
    engine's main-file reads no longer pay that cost (`db.keep_wal`,
    `db_tests` "opening an existing database keeps a write-ahead log on
    it", `tools/perf_pages.ps1`).
70. **[Blood port] One upload carries up to 512 MB of log, all files
    together.** The HTTP server's default refuses any request body over
    1 MiB, and a log upload is one request body (the tutorial-8 pair is
    28 MB; a Caddy access log is larger per request), so no real log
    could be uploaded — the demo loaded only because its button reads the
    files inside the server. The workbench serves under a limit of its
    own (`web.MAX_UPLOAD_BYTES`, `web.serve_config`). The body is
    buffered whole in memory and a few copies of it are alive while it
    is parsed and stored, so the limit also bounds what one upload can
    make the server hold; the upload form states it. A larger set has to
    be split by time into separate projects (`web_tests` "a log upload
    larger than the server's default body limit loads").
71. **[Blood port] The overview chart's program is a static file; the
    page carries only its numbers.** The chart's script was built into
    every overview page as two text blocks glued around one line of
    per-request numbers, and the first block ended in a comment with no
    line break after it: the numbers line was appended to that comment,
    the browser refused the whole script, and the chart was never drawn
    - from the first day of the port (the test looked for the numbers'
    text, which was still there, inside the comment). The drawing
    program now lives in `static/overview-chart.js`, unchanged, loaded
    once and deferred like the other scripts; the page emits one data
    line that starts right after the script tag (nothing can swallow
    it), holds numbers only, and calls the program. The overview page
    went from 24,389 to 11,872 bytes. Proved by `web_tests` "overview
    shows the distribution and filters by verdict" (the data line, the
    program's address, and that the program is no longer inline) and
    "static serves css and refuses traversal" (the program is served as
    a script), and in a headless browser: the chart is drawn on load,
    drawn again after the threshold slider's live re-render and after a
    filter change, follows the dark theme, with no page errors.
72. **[Blood port] The page shell loads the original shell's scripts
    again.** The port's shell loaded htmx, the chart library and
    `undo.js` only. The original's shell also loads `pivot.js` (the
    menu on any payload value, URI or address), `quickjump.js`
    (Ctrl+K), `labelkeys.js` (the F / T / C verdict keys) and its own
    inline script (scroll kept across live updates, focus moved to the
    re-rendered region, the progress bar, the error box for a refused
    action), and its home page loads `dropzone.js`. No port page ever
    loaded them, and the page parts they read were missing too (the
    project's id on `<body>`, the quick-jump dialog, the progress-bar
    element): clicking a value, the verdict keys, the quick jump and
    the drag-and-drop upload did nothing, and a refused action looked
    like no reaction. All of it is back as in the original - the
    scripts are the original's own files, unchanged; the shell script
    is its inline script moved into `static/shell.js` as it was written
    (only the template's indentation is left out). Proved by `web_tests`
    "home renders the create form and the demo button", "overview shows
    the distribution and filters by verdict" and "static serves css and
    refuses traversal", and in a headless browser with real clicks and
    key presses: the menu opens on a value and closes on Escape, F
    opens the cluster Label form with the verdict chosen, F labels a
    request's match group at once, a refused action shows its message
    under the form while the progress bar follows the request, Ctrl+K
    finds a rule and Enter opens it, and two log files dragged onto the
    drop zone are listed (a second drop adds no duplicate, removing
    them disables the upload again), enable the upload and land on the
    new project. The tab icon the original's shell declares is back
    too (an inline drawing; without it the browser asked for
    `/favicon.ico` on every page and got a 404). Two behaviours are the
    original's own, with the same files, and are left as they are:
    after F on the request page, focus lands on the re-rendered region
    and not on the next row, because the swap event of the bundled htmx
    does not name the form that sent the verdict; and Escape does
    nothing while the cursor is in the note field, because the keys
    script leaves text fields alone. One gap is left for its own
    change: the undo notice after a plain form post (the path of a
    browser without JavaScript) is not rendered - the port redirects
    with the same one-time parameters, but no page reads them yet.

---

## Standing questions (the deliberate boundaries to revisit)

- **#3 guard mining** waits on `modsec_audit.log` ingest: the app can
  *propose* `ARGS:action @streq resetpass` guards from FP evidence, but
  cannot *verify* them on requests where nothing fired — the three-valued
  design in `docs/condition-sandbox.md` is the plan.
- **#4 candidate merging** (same-endpoint greens → one chained rule with
  a joint re-cost) is open — conf hygiene, not decision value.
- **Rule-global candidates with cross-URI exposure** remain a roadmap
  rung (the tag alternative is per-candidate scope today).
- **Byte-fidelity of request bodies** is the root limitation behind 12,
  43, and the guard-mining gap — the audit-log ingest is the single
  unlock.

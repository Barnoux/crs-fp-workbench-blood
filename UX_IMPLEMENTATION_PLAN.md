# UX Implementation Plan — CRS False-Positive Workbench

> Companion to `UX_RECOMMENDATIONS.md`. Each item below was verified against the
> current codebase (branch `master`, commit `413bbfa`); line references are
> accurate as of that commit. Status: **no items implemented yet**.
>
> Phases follow the "Suggested implementation order" in the recommendations doc.
> Check items off as they land; update line references when code moves.

## Phase 0 — P0 trust blockers (security + correctness)

### 0.1 Fix stored XSS in evidence rendering
- **Problem:** `app/templates/partials/request_content.html:88` and
  `app/templates/combo_alerts.html:28` render log-controlled values via
  `replace(...) | safe`. A payload containing HTML injects markup into an
  analyst's browser.
- **Approach:** stop using `replace() | safe`. Compute the match offset in
  Python (helper or Jinja filter), split the value into before/match/after, and
  render `{{ before }}<mark>{{ match }}</mark>{{ after }}` with autoescape ON so
  only the `<mark>` tags are raw. Escape first, mark second — never mark then
  escape.
- **Tests:** regression test with an HTML-bearing payload (e.g.
  `<img src=x onerror=alert(1)>` as `full_value`/`matched_value`) asserting the
  output contains escaped entities and exactly one `<mark>` pair. Cover both
  templates.

### 0.2 Make failed actions visible
- **Problem:** labeling routes return bare `HTMLResponse(..., status_code=400/404)`
  (`app/main.py:358, 404, 430, 435, 533, 562, 573, 589, 647, 696, 748, 759, 761`).
  HTMX does not swap non-2xx responses, so failures look like nothing happened.
- **Approach:** two layers:
  1. Add a global `htmx:responseError` listener (in `base.html` or a static JS
     file) that surfaces an inline `role="alert"` message near the acted control.
  2. For form-validation failures (see 0.3, 0.4), re-render the form partial
     with an accessible inline error and status 200 so HTMX swaps it in,
     preserving the analyst's input.
- **Tests:** extend `tests/test_htmx_labels.py` — assert error responses carry a
  visible `role="alert"` message and that input values are preserved.

### 0.3 Enforce justification server-side
- **Problem:** all four labeling routes accept `note: str = Form("")`
  (`app/main.py:421, 529, 638, 681`); "Justification (required)" is only
  placeholder text.
- **Approach:** require a non-blank note for broad/pattern verdicts
  (`label-group`, `label-combo`, `label-value`, and request labels with
  `propagate=true`). On failure, re-render the form with an inline error tied to
  the textarea via `aria-describedby` (depends on 0.2's error pattern). Mark the
  field `required` + `aria-required` in the templates.
- **Tests:** blank-note submissions rejected with inline error; valid note
  accepted; single-alert labels remain note-optional if that is the intended
  policy (decide and document).

### 0.4 Validate score filters gracefully
- **Problem:** `_score_filter()` (`app/main.py:309-316`) calls `int()` directly;
  `?score=ge:abc` raises and yields a 500.
- **Approach:** parse inside try/except; on invalid input re-render
  `requests.html` with a specific error and syntax guidance (`ge:N` or exact
  `N`), preserving the analyst's other filters.
- **Tests:** `ge:abc`, `abc`, `ge:` (empty), negative numbers — each yields a
  200 with guidance, never a 500.

## Phase 1 — P0/P1 neutral, explicit, reversible verdicts

### 1.1 Remove preselected verdicts
- **Problem:** FP radio is preselected (`request_content.html:47`); propagation
  checkbox is `checked` by default (`request_content.html:53`).
- **Approach:** no radio `checked` by default; server rejects submissions with no
  valid `label` (check `_clean_label`, `app/main.py:76`). Remove `checked` from
  the propagate checkbox (opt-in broad actions).

### 1.2 Add Suspicious consistently — DECIDED AGAINST (superseded)
- **Decision:** the `suspicious` verdict value was REMOVED entirely (LABELS,
  derived verdicts, stats) instead of being added to the forms. Two values —
  `false-positive` / `true-positive` — keep the judgment binary and honest;
  "suspicious" was a third state that anchored analysts without adding
  information the TP verdict does not carry.
- **Legacy handling:** existing databases may carry `suspicious` labels. They
  display as stored (pass-through), count as *unreviewed* in derived verdicts
  (`analysis.request_stats` documents this), and can be cleared or re-judged
  like any open alert. No migration rewrites them. README documents this.
- ~~Problem:~~ `suspicious` exists in stats (`app/main.py:386`) but not in the
  visible verdict radios or filters.
- ~~Approach:~~ add a Suspicious radio to every verdict form
  (`request_content.html`, cluster/combo/value forms, `verdicts.html` filters);
  extend `_clean_label` and any verdict enums; verify `analysis.request_stats`
  and dashboard filters handle it.

### 1.3 Rename cluster page
- **Problem:** "False-positive clusters" includes unjudged rules, anchoring
  analysts toward FP.
- **Approach:** rename to "Rule clusters" / "Alert clusters" in
  `clusters.html`, `cluster_detail.html`, and nav (`partials/nav_labels.html`);
  update any tests referencing the old title.

### 1.4 Blast-radius preview before broad actions
- **Approach:** before applying a broad/pattern label, show:
  "Labels N unreviewed alerts across M requests and K rules. Explicit judgments
  will be preserved." Compute counts server-side (preview endpoint or
  confirmation step re-using `_propagate_signature_label` /
  `_combo_alerts_to_label` / `_value_alerts_to_label` selection logic,
  `app/main.py:506, 618, 663`).

### 1.5 Confirmation + Undo for unusually broad actions
- **Approach:** threshold-based confirm (e.g. >X alerts or >Y requests);
  implement undo as a compensating action restoring previous values (depends on
  1.6 history); announce success via `HX-Trigger` header + a polite
  `role="status"` toast region in `base.html`.

### 1.6 Append-only verdict history
- **Approach:** record verdict, rationale, scope, timestamp, and previous value
  on every labeling action (schema change in `app/db.py` + migration, following
  the pattern of commit `242df8d`); re-judgment appends rather than erasing.
  Surface history in `verdicts.html` / request detail.

## Phase 2 — P1 streamline the triage loop

### 2.1 Paginate requests
- **Problem:** `requests_list` slices to `limit=100` (`app/main.py:333-342`);
  `requests.html` has no pager — matches beyond 100 are unreachable.
- **Approach:** add `offset` param, prev/next pager in `requests.html`
  preserving `score`/`label`/`q`, and previous/next request navigation in
  `request_detail.html`.

### 2.2 Preserve context everywhere
- **Approach:** carry filters, `?show=`, signature params, and return URLs
  through backlinks and drill-downs; "All requests" returns to the filtered
  list, not an unfiltered one. Audit every `href` in `request_detail.html`,
  `cluster_detail.html`, `requests.html`.

### 2.3 Preserve row state after HTMX labeling
- **Problem:** after a label swap, focus moves to the top of the container, row
  disclosures close, inner table scroll resets.
- **Approach:** focus-restore script (return focus to the acted row or advance
  to the next unreviewed group); use `hx-swap` strategies / `hx-preserve` for
  disclosures and scroll position.

### 2.4 Separate navigation from pivoting
- **Approach:** normal click on inspect/drill-down links navigates; pivot
  actions move to a separate clearly labeled button/menu (`app/static/pivot.js`);
  fix the sub-split link that promises drill-down but opens a menu without that
  destination.

### 2.5 Optional expert shortcuts
- **Approach:** `j`/`k` next/previous, `f`/`t`/`s` verdicts, `?` help overlay;
  every shortcut has a visible, accessible button equivalent; ignore shortcuts
  while typing in inputs.

## Phase 3 — P1 dashboards as decision queues

### 3.1 Review / Tune / Validate queues
- **Approach:** build on `hotspots.html`; three distinct queues:
  - **Review:** blocked requests with unreviewed alerts, possible TPs, outliers,
    data-quality gaps
  - **Tune:** confirmed-FP candidates ranked by removable noise and narrow
    exclusion potential
  - **Validate:** proposed exclusions awaiting simulation or export
- Every prioritized item explains **why it appears** (blocked impact, unreviewed
  score mass, rare payload, cross-rule coverage, dependency risk) — no opaque
  "risk score."

### 3.2 Clickable dashboard numbers
- **Approach:** dashboard answers "how many blocked requests remain unreviewed /
  confirmed clean / contain TP-suspicious evidence / what changes when the
  threshold moves"; each number links into the corresponding filtered evidence
  view (depends on 2.2 context preservation).

## Phase 4 — P1/P2 complete the tuning decision loop

### 4.1 Exclusion simulation preview
- **Approach:** before an exclusion is accepted, show: FP noise removed,
  TP/suspicious traffic potentially affected, residual rules still detecting,
  rule dependencies and coverage gaps, before/after blocking distribution,
  exact configuration scope.

### 4.2 Export with audit trail
- **Approach:** export the exclusion with its justification and audit history
  (depends on 1.6).

## Phase 5 — P2 accessibility basics

- [ ] Restore focus after the dashboard threshold slider swaps `<main>`
      (`dashboard.html` / `partials/blocked.html`)
- [ ] Skip link before navigation (`base.html`)
- [ ] Unique accessible names for repeated "Label…" controls (include
      rule/target/value)
- [ ] Table header `scope` attributes; empty states with "Clear filters"
- [ ] Consistent keyboard behavior for pivot menus (`pivot.js`)
- [ ] Contextual status announcements ("FP applied to 12 alerts across 4
      requests") via a `role="status"` region, not just changing counters
- [ ] Browser-based keyboard and axe smoke tests (source-token tests cannot
      prove focus or menu behavior)

## Cross-cutting notes

- **Out of scope for code:** the "Validate with analysts" section (5–8 analyst
  study) — schedule separately.
- **Sequencing dependencies:** 0.2's error pattern is reused by 0.3 and 0.4;
  1.5 (undo) depends on 1.6 (history); 3.2 depends on 2.2; 4.2 depends on 1.6.
- **Test conventions:** pytest suite in `tests/`; HTMX label behavior in
  `tests/test_htmx_labels.py`, labeling safety in `tests/test_labeling_safety.py`,
  UI polish in `tests/test_ui_polish.py`. Run the full suite after each phase.
- **Skill guidance:** for template/UX changes, run focused
  `ui-ux-pro-max` domain searches (e.g. `"error summary validation" --domain ux`,
  `"keyboard focus modal" --domain ux`) rather than generic accessibility
  advice; the stack is FastAPI + Jinja + HTMX (use `--stack html-tailwind`-style
  guidance only where applicable — this project uses custom CSS in
  `app/static/style.css`, not Tailwind).

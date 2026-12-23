# UX Recommendations — CRS False-Positive Workbench

> **Status:** Proposed recommendations from a read-only product review. These items are not implemented unless separately tracked and completed.
>
> File references are relative to this project's root.

## Guiding principle

For cybersecurity engineers and analysts, good UX means **fast evidence review, explicit judgment, visible impact, and easy recovery**—not just a cleaner dashboard.

The application already has strong foundations: alert-level verdicts, score reconstruction, cross-rule evidence, pivot/correlation views, and protection against broad labels overwriting explicit judgments. Build on those rather than replacing them.

## 1. Clarify the primary job

These are related but different workflows:

- **SOC analyst:** “Is this alert malicious, and what should I do next?”  
  Needs triage queues, prioritization, escalation, asset context, and handoff.
- **WAF/CRS engineer:** “Is this detection misfiring, and can I tune it safely?”  
  Needs evidence, narrow exclusion scope, residual-risk analysis, simulation, and export.

The application currently serves the **second** workflow best. If both audiences matter, give them distinct entry points and queues rather than putting every metric on one dashboard.

## 2. Fix trust blockers before visual polish — P0

- **Potential stored XSS in evidence rendering:**  
  `app/templates/partials/request_content.html:88` and `app/templates/combo_alerts.html:28` render log-controlled values using `replace(...) | safe`. A malicious payload could inject HTML into an analyst's browser. Verify and fix this immediately: escape the evidence first and add `<mark>` only around the exact matched offset. Add an HTML-bearing-payload regression test.
- **Make failed actions visible:**  
  Several labeling routes return plain 400/404 responses. HTMX normally does not swap non-2xx responses, so an action can appear to do nothing. Return an inline `role="alert"` error or handle `htmx:responseError`, preserving the analyst's input.
- **Enforce what the UI promises:**  
  “Justification (required)” is currently only placeholder text; blank notes are accepted. Enforce justification server-side for broad/pattern verdicts, with an accessible inline error.
- **Validate filters gracefully:**  
  `_score_filter()` calls `int()` directly, so input such as `ge:abc` can produce a 500. Re-render the filter with a specific error and syntax guidance instead.

## 3. Make verdicts neutral, explicit, and reversible — P0/P1

The current interface can inadvertently anchor analysts toward “false positive”:

- “False-positive clusters” includes rules that have not been judged.
- FP is preselected in several forms.
- “All occurrences,” “as parameter,” and sibling propagation can be checked by default.
- **Suspicious** is displayed and supported by the data model, but is absent from the visible verdict choices and filters.

Recommended changes:

1. Rename the page to **“Rule clusters”** or **“Alert clusters.”**
2. Require an explicit verdict selection—no preselected FP or TP.
3. Add **Suspicious** consistently to forms and filters.
4. Make broad propagation opt-in.
5. Show the blast radius before applying:  
   **“Labels 124 unreviewed alerts across 31 requests and 4 rules. Explicit judgments will be preserved.”**
6. Require confirmation for unusually broad actions and provide **Undo** with a concise success announcement.
7. Keep an append-only history of verdict, rationale, scope, timestamp, and previous value. Re-judgment should not erase the only explanation.

## 4. Streamline the repeated triage loop — P1

- **Paginate requests.** `app/main.py:334-342` slices results to 100, but `app/templates/requests.html` has no pager. Most matches can therefore be unreachable. Add offset/limit pagination and previous/next request navigation.
- **Preserve context everywhere.** Carry filters, `?show=`, signature parameters, and return URLs through backlinks and drill-downs. “All requests” should return to the analyst's filtered list, not an unfiltered one.
- **Preserve row state after HTMX labeling.** Currently focus moves to the top of the swapped container, row disclosures close, and inner table scrolling can reset. Restore focus to the acted row—or advance directly to the next unreviewed group—and preserve table scroll.
- **Separate navigation from pivoting.** A normal click on an inspect/drill-down link should navigate. Offer pivot actions through a separate, clearly labeled button or context menu. One sub-split link currently promises drill-down but opens a menu without that destination.
- **Add optional expert shortcuts:** `j/k` for next/previous, `f/t/s` for verdicts, and `?` for help. Every shortcut must also have a visible, accessible button equivalent.

## 5. Turn dashboards into decision queues — P1

Build on the existing Hotspots work, but distinguish:

- **Review:** blocked requests with unreviewed alerts, possible true positives, outliers, and data-quality gaps.
- **Tune:** confirmed-FP candidates ranked by removable noise and narrow exclusion potential.
- **Validate:** proposed exclusions awaiting simulation or export.

For every prioritized item, explain **why it appears**: blocked impact, unreviewed score mass, rare payload, cross-rule coverage, or dependency risk. Avoid an opaque “risk score.”

The dashboard should answer:

- How many blocked requests remain unreviewed?
- How many blocked requests are confirmed clean?
- How many contain TP/suspicious evidence?
- What changes when the blocking threshold moves?

Make each number clickable into the corresponding filtered evidence.

## 6. Complete the tuning decision loop — P1/P2

The roadmap's **simulation and export** features are not merely extra functionality—they complete the user's job.

Before an exclusion is accepted, show:

- False-positive noise removed
- TP/suspicious traffic potentially affected
- Residual rules still detecting the attack
- Rule dependencies and coverage gaps
- Before/after blocking distribution
- Exact configuration scope

Then export the exclusion with its justification and audit history. This is where UX can directly prevent security regressions.

## 7. Finish the accessibility basics — P2

Concrete fixes include:

- Restore focus after the dashboard threshold slider swaps `<main>`; currently keyboard adjustment can drop focus.
- Add a skip link before the navigation.
- Give repeated “Label…” controls unique accessible names containing the rule/target/value.
- Add table header scopes and useful empty states with “Clear filters.”
- Implement consistent keyboard behavior for pivot menus.
- Announce one contextual status such as “FP applied to 12 alerts across 4 requests,” rather than relying only on changing counters.
- Add browser-based keyboard and axe smoke tests; source-token tests cannot prove focus or menu behavior.

## Suggested implementation order

1. **First:** XSS risk, visible errors, validation, justification enforcement, neutral defaults, Suspicious support, and pagination.
2. **Next:** context preservation, row focus, pivot-link behavior, and explicit Review/Tune queues.
3. **Then:** saved views, simulation/export, verdict history, and team handoff.

## Validate with analysts

Test with 5–8 analysts using realistic logs. Measure:

- Task completion and investigation time
- Overbroad or incorrect labels
- Undo and re-judgment rates
- Justification coverage
- Keyboard task completion
- Analyst confidence and understanding of action scope

Do not rely only on satisfaction surveys.

## Review notes

- The product review was read-only; no application code was changed as part of that review.
- The local UX dataset had no verified entries for triage prioritization or undo, so those recommendations are general analyst-workflow guidance rather than dataset-backed rules.

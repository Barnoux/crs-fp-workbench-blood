"""UI audit fixes, pinned by tests: the five HIGH-severity findings from the
ui-ux-pro-max review must not regress.

H1  control boundaries: input/select/textarea borders must clear WCAG
    1.4.11's 3:1 — the old var(--line) was 1.31:1 on white (light) and
    1.64:1 on the input background (dark). Fixed with --line-input
    (#7c8a9e light = 3.51:1, #53658a dark = 3.21:1).
H2  muted text: --muted carries 12.5px small text and dipped to 4.26:1 on
    hovered rows / 4.39:1 on the page background. Fixed: #5f6e80
    (>=4.63:1 on every surface it renders on).
H3  accent links: #0f62fe dipped to 4.48:1 on hovered table rows. Fixed:
    #0a56d6 (>=5.67:1 everywhere; button text improves to 6.33:1).
H4  accessible names: the per-row verdict selects and the justification
    inputs used placeholders only — screen readers announced bare combo
    boxes. Fixed with aria-labels (controls inside <label> were fine).
H5  Overview's live filters swap <main> itself, which has no *-content id
    the focus keeper matches — every slider/select change destroyed the
    focused control and focus fell back to <body>. Fixed: the same
    control is refocused by name from the swapped-in markup.

MEDIUM fixes (same review):
M1  quick-jump results were silent for screen readers — a visually hidden
    role="status" now announces the match count atomically (WCAG 4.1.3).
M2  the undo toast auto-dismissed even while keyboard-focused — focusin
    now pauses the timer exactly like hover does.
M3  the nav label counters were an aria-live region re-announcing all five
    counters on every action — removed: the undo toast already announces
    the action result; competing chatter is not signal.
M4  the dropzone's fetch-error box had no role="alert" (the htmx path in
    base.html had one), and the pick-app swap left focus on <body>.
M5  cluster pattern-verdict justifications lived in hover-only title
    attributes — audit content now renders as visible text.
M6  the toast dismiss and chip remove targets were ~20px — now 24px
    minimum (WCAG 2.5.8).
M7  F/T/C fired while a verdict select was focused, where the same letters
    drive native type-ahead — a focused select now keeps all its keys.
"""
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_STYLE = _ROOT / "app" / "static" / "style.css"
_JS = _ROOT / "app" / "static"
_TPL = _ROOT / "app" / "templates" / "partials"


def test_contrast_tokens_pinned():
    """H1–H3: the WCAG-verified token values, and the old failing values
    gone. Contrast numbers are asserted in the audit trail above; this
    pins the tokens so a palette edit cannot silently regress them."""
    css = _STYLE.read_text()
    # control boundaries clear 3:1 in both themes
    assert "--line-input: #7c8a9e" in css          # light: 3.51:1 on white
    assert "--line-input: #53658a" in css          # dark: 3.21:1 on #0b1220
    assert "border: 1px solid var(--line-input)" in css
    # muted small text and accent links hold 4.5:1 everywhere
    assert "--muted: #5f6e80" in css
    assert "--accent: #0a56d6" in css
    # the old sub-AA values are gone
    assert "--accent: #0f62fe" not in css
    assert "--muted: #64748b" not in css


def test_form_controls_have_accessible_names(client_with_shared_demo):
    """H4: every verdict select and justification input announces itself —
    aria-label where space is tight, wrapping <label> elsewhere."""
    client, pid = client_with_shared_demo

    # cluster page: payload-hunt and sub-split row forms
    r = client.get(f"/p/{pid}/cluster/942100")
    assert r.status_code == 200
    assert 'select name="label" aria-label="Verdict"' in r.text
    assert 'name="note" aria-label="Justification"' in r.text

    # request inspector: the per-match-group form
    listing = client.get(f"/p/{pid}/explore",
                         params={"view": "requests", "score": "ge:93"})
    match = re.search(rf'href="/p/{pid}/req/([A-Za-z0-9_-]+)"', listing.text)
    assert match
    detail = client.get(f"/p/{pid}/req/{match.group(1)}")
    assert detail.status_code == 200
    assert 'select name="label" aria-label="Verdict"' in detail.text

    # correlate's verdict card: the justification input there too
    corr = client.get(f"/p/{pid}/correlate",
                      params={"kind": "value", "value": "union select from users"})
    assert corr.status_code == 200
    assert 'name="note" aria-label="Justification"' in corr.text


def test_overview_focus_keeper_present(client_with_shared_demo):
    """H5: the live-swap focus restoration ships on every project page
    (the base template script) — markers in the scroll-keeper's style."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/overview")
    assert r.status_code == 200
    body = r.text
    assert 't.tagName === "MAIN"' in body          # main swaps are covered
    assert 'getAttribute("name")' in body           # refocus by control name
    assert "preventScroll: true" in body            # no scroll jump either


# ---------------------------------------------------------------- MEDIUM

def test_medium_targets_and_badge_completion():
    """M6 + dark riskbox border + the .v-orange completion: 24px targets on
    the small × glyphs, a 3:1 error-box border in dark mode, and the orange
    badge rung defined in BOTH themes (it was dark-only and unused)."""
    css = _STYLE.read_text()
    assert css.count("min-width: 24px") >= 2        # .dz-x and .fpwb-toast-x
    assert "rgba(248, 113, 113, .7)" in css        # dark riskbox border: 3.54:1
    assert "--accent: #0a56d6" in css               # H3 still pinned
    # .v-orange complete in light (4.5:1 on its fill) and dark
    assert ".v-orange { background: #ffedd5; color: var(--ink-orange); }" in css
    assert "rgba(251, 146, 60, .14); color: var(--ink-orange)" in css
    # the visually-hidden helper for the quick-jump status
    assert ".vh {" in css


def test_quickjump_results_announced(client_with_shared_demo):
    """M1: a role="status" region announces the match count — the result
    links arriving silently is a WCAG 4.1.3 status-message failure."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}")
    assert r.status_code == 200
    assert 'id="fpwb-jump-status"' in r.text
    assert 'class="vh" role="status"' in r.text
    js = (_JS / "quickjump.js").read_text()
    assert "fpwb-jump-status" in js                  # render() updates it
    assert " match" in js                            # "N matches" message


def test_nav_counters_are_not_a_live_region():
    """M3: the counters must not compete with the undo toast — the toast
    (role="status") already announces each action's result."""
    html = (_TPL / "nav_labels.html").read_text()
    assert "aria-live" not in html


def test_undo_toast_pauses_for_keyboard_focus():
    """M2: tabbing to the Undo button must not have the toast vanish
    mid-focus — focusin pauses the auto-dismiss like hover does."""
    js = (_JS / "undo.js").read_text()
    assert '"focusin"' in js
    assert '"focusout"' in js


def test_dropzone_errors_announced_and_swap_focuses(client_with_shared_demo):
    """M4: the fetch-error path gets role="alert" (the htmx path in
    base.html already had one), and the swapped-in pick-app page receives
    focus so Tab continues inside it."""
    client, pid = client_with_shared_demo
    js = (_JS / "dropzone.js").read_text()
    assert 'role="alert"' in js                      # the network-error box
    assert 'main.setAttribute("tabindex", "-1")' in js
    assert "main.focus({ preventScroll: true })" in js


def test_labelkeys_select_keeps_native_keys():
    """M7: F/T/C must not fire while a verdict select is focused — the same
    letters drive the select's native type-ahead, and a stray keypress
    would apply a verdict behind the analyst's back."""
    js = (_JS / "labelkeys.js").read_text()
    assert 'if (tag === "SELECT") return;' in js


def test_cluster_pattern_notes_visible_not_hover_only(client_with_demo):
    """M5: the pattern justification is audit content — it renders as
    visible text next to the badge, never as a title-only tooltip."""
    client, pid = client_with_demo

    assert client.post(f"/p/{pid}/cluster/942190/label-value",
                       data={"value": "union select from users",
                             "label": "false-positive",
                             "note": "visible audit note alpha",
                             "apply_matches": "true"},
                       follow_redirects=False).status_code == 303
    body = client.get(f"/p/{pid}/cluster/942190").text
    assert '<span class="small">visible audit note alpha</span>' in body
    assert 'title="visible audit note alpha"' not in body

    assert client.post(f"/p/{pid}/cluster/942100/label-combo",
                       data={"uri": "/drupal/index.php/search/node",
                             "target": "ARGS:keys", "label": "false-positive",
                             "note": "visible audit note beta",
                             "apply_matches": "true"},
                       follow_redirects=False).status_code == 303
    body = client.get(f"/p/{pid}/cluster/942100").text
    assert '<span class="small">visible audit note beta</span>' in body
    assert 'title="visible audit note beta"' not in body

"""The Overview score-distribution chart, reworked from the triage-driven
UX review (skill guidance: threshold marker line + clearly differentiated
zones; never color alone; hover/cursor feedback on clickable elements; the
data table stays the a11y fallback):

- the THRESHOLD is on the chart: a shaded blocked zone, a marker line, and
  a text label — the page's whole purpose is picking that threshold, and
  the chart now shows the decision, not just the data;
- the ORDINATE is logarithmic: the dominant low-score mass and the thin
  attack tail both stay readable (stacking math stays linear — segments
  are cumulative sums mapped through the log axis; the axis title, the
  note and the aria-label all say "log" so the shape is never misread,
  and the table keeps the exact numbers);
- each bar STACKS the requests' analyst judgments (confirmed clean / true
  positives / partial / unreviewed / no-alerts — the app's badge hues), so
  the score where the clean traffic ends and the judged attacks begin is
  visible at a glance;
- bars are colored by side (pass vs blocked) and CLICK through to the
  matching requests in Explore — a segment drills into that score AND
  that verdict (cursor: pointer over bars);
- the tooltip mirrors the table: requests, % of filtered, cumulative %,
  and the blocked/passes verdict at the current threshold;
- the NOISE-SUPPRESSION switch (after the verdicts are done): suppress=fp
  recomputes every request's score with its confirmed-FP alert points
  removed — the distribution the exclusions would leave, before a conf
  line exists; the still-blocked count is the residual the verdicts do
  not cover yet, and the suppressed table drops its drill links (they
  filter the raw score) instead of lying;

- colors follow the CSS custom properties and the live theme switch (one
  matchMedia listener for the page's lifetime);
- an empty filter answers an inline message instead of an empty chart.

Chart UX pass (skill-guided: never color alone; keyboard focus reveals the
same detail as hover; data table as the a11y fallback; reduced motion):

- bars AUTO-FIT the gap between adjacent scores (maxBarThickness caps them
  at 34px when scores are sparse) — the old fixed 34px bars painted over
  their neighbors wherever scores sat closer than ~5 units (the demo's 78
  and 79 are 1 unit apart);
- segments are OUTLINED in the badge inks and true positives carry a
  diagonal HATCH — the FP/TP split stays readable without color vision
  (deuteranopia collapses red and green) and the faint no-alert fill
  (~1.2:1 alone) gets its 3:1 shape;
- the blocked zone is drawn BEHIND the bars (context, not a tint over the
  verdict colors); the line and label stay on top; the label is badge-ink
  red (4.5:1 small text) and rides the threshold line;
- the threshold slider previews LIVE: the zone, label and blocked count
  move under the pointer with the server's own math (the debounced htmx
  swap then lands identical values);
- the tooltip shows the whole score column's verdict breakdown (a mirror
  of the table row, zero-count series filtered); clicks resolve the
  nearest segment of the column within a few pixels of aim — a sub-pixel
  TP sliver is visible (border + hatch) but unclickable on its exact
  geometry, so exact-only resolution made the tooltip's "click to
  inspect" promise a dead click;
- the legend is a KEY, not a filter — hiding a series would silently
  shorten every stack, so bar height would no longer mean request count;
  the verdict filter above isolates a verdict honestly;
- no mount animation (it replayed on every swap, and JS animations bypass
  the CSS prefers-reduced-motion rule);
- the whole script is IIFE-wrapped: htmx re-executes swapped scripts as
  fresh <script> elements in global scope, and top-level const would throw
  a redeclaration SyntaxError on the second run — the chart used to go
  blank after the first live filter/threshold change;
- the canvas is focusable and its aria-label names the table (the keyboard
  path) which carries the same numbers and links.
"""
import pathlib

_APP = pathlib.Path(__file__).resolve().parent.parent / "app"


def test_overview_chart_renders_with_threshold_context(client_with_shared_demo):
    """The chart config carries the threshold, pid, totals; the zone, the
    stacked verdict series, the click-through, the hover cursor and the
    palette are all wired."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/overview")
    assert r.status_code == 200
    body = r.text
    assert 'id="distChart"' in body
    # the aria-label keeps the plain-text description (screen readers + the
    # no-JS story; the phrasing is also pinned by the routes suite) — and
    # says the ordinate is logarithmic, so the shape is never misread
    assert "filtered requests; threshold 5 blocks" in body
    assert "stacks the requests' analyst judgments" in body
    assert "logarithmic axis" in body
    # the config the script consumes (numbers-only JSON, autoescape-safe)
    assert "threshold: 5" in body and f"pid: {pid}," in body
    assert "vfreq:" in body
    # the threshold zone plugin, its label, and the verdict series
    assert "thresholdZone" in body
    assert "'blocked ≥ ' + cfg.threshold" in body
    assert "const VERDICT_SERIES" in body
    assert "'confirmed clean (FP)'" in body
    assert "'true positives'" in body
    assert "stack: 'verdicts'" in body
    assert "y: { type: 'logarithmic', stacked: true" in body
    assert "beginAtZero" not in body          # log axes have no zero
    assert "'requests (log scale)'" in body   # the axis says what it is
    # click-through: a segment navigates to that score AND that verdict.
    # Chart.js interaction items are {element, datasetIndex, index} — no
    # parsed value (seg.parsed.x threw on every click: the drill was dead
    # for ALL segments), and the bar geometry lives on item.element (the
    # first fix read geometry off the item itself — NaN, every segment
    # skipped, still dead). The score comes from our own data; the click
    # resolves the nearest segment of the column within a few px of aim.
    assert ("`/p/${cfg.pid}/explore?view=requests&score=${score}"
            "&label=${s.key}`") in body
    assert "chart.data.datasets[seg.datasetIndex].data[seg.index].x" in body
    assert "seg.parsed" not in body
    assert "function resolveSegment(chart, evt)" in body
    assert "const el = item.element" in body
    assert "bestD = 7" in body
    # zero-count series are never resolved, and a click off the bars
    # navigates nowhere
    assert "if (!(bot - top)) continue" in body
    assert "el.width / 2 + 1" in body
    # hover feedback on the clickable element — the SAME resolution as
    # the click, so the pointer cursor never promises a dead click
    assert "style.cursor =\n          resolveSegment(chart, evt) ? 'pointer' : 'default'" in body
    # the legend names the series
    assert "position: 'top', align: 'end'" in body
    # the blocked-side palette comes from the CSS custom properties
    assert "--chart-blocked" in body


def test_overview_chart_visual_integrity(client_with_shared_demo):
    """P1 — the chart must not occlude, vanish, or rely on color alone.
    Bars auto-fit the gap between adjacent scores (the old fixed 34px bar
    painted over its neighbors — the demo's 78/79 pair is 1 score unit
    apart); every segment is outlined (the .22-alpha no-alert fill alone
    is ~1.2:1, far under the 3:1 non-text floor); true positives carry a
    diagonal hatch (deuteranopia collapses red and green — the exact split
    this chart exists to show); the blocked zone is background, not a red
    tint over the verdict colors; the threshold label clears 4.5:1 via the
    badge ink red."""
    client, pid = client_with_shared_demo
    body = client.get(f"/p/{pid}/overview").text
    # bars auto-fit the data spacing, capped at 34px; adjacent scores
    # touch histogram-style instead of painting over each other
    assert "maxBarThickness: 34, categoryPercentage: 1, barPercentage: 1" in body
    # the old fixed-thickness option is gone (", barThickness" — the exact
    # old spelling; "maxBarThickness" must not match this)
    assert ", barThickness: 34" not in body
    # every segment outlined + hatched TP: never color alone
    assert "borderColor: seriesBorderColor(s), borderWidth: 1" in body
    assert "border: '--ink-green'" in body and "border: '--ink-red'" in body
    assert "hatch: true" in body and "function hatchTile(" in body
    assert "g.createPattern(c, 'repeat')" in body
    # the zone is background context; the line + label stay above the data
    assert "beforeDatasetsDraw(chart)" in body
    # the label is badge-ink red (4.5:1 small text), not the .85 line color
    assert "labelInk: cs.getPropertyValue('--ink-red')" in body
    assert "ctx.fillStyle = pal.labelInk" in body
    # the label rides the threshold line, flipping sides when the blocked
    # zone is too narrow to hold it
    assert "room > 96 ? 'left' : 'right'" in body


def test_overview_chart_interaction_layer(client_with_shared_demo):
    """P2 — the page's core loop feels live and stays honest: dragging the
    slider moves the zone and recomputes the blocked count client-side
    (the same sum the server does — the debounced swap lands identical
    values); the tooltip shows the whole score column's verdict breakdown
    (a true mirror of the table row); the legend is a key, not a filter
    (hiding a series would silently shorten every stack); no mount
    animation replays on each swap — which also satisfies reduced motion,
    JS animations being invisible to the CSS reduce rule."""
    client, pid = client_with_shared_demo
    body = client.get(f"/p/{pid}/overview").text
    # live threshold preview: the stat card carries the hook, the slider
    # listener recomputes the blocked count from the same distribution
    assert "data-stat-blocked" in body
    assert 'input[name="threshold"]' in body
    assert "for (const [s, c] of cfg.freq) if (s >= t) n += c;" in body
    # column-wide tooltip mirrors the table row; zero-count series stay out
    assert "interaction: { mode: 'index', intersect: false }" in body
    assert "filter: (item) => item.raw.y > 0" in body
    # clicks resolve the nearest segment of the hovered column — within a
    # few px of aim, never the exact geometry alone (sub-pixel slivers)
    assert "getElementsAtEventForMode(evt.native, 'index'" in body
    assert "getElementsAtEventForMode(evt.native, 'nearest'" not in body
    # the legend is a key, not a filter
    assert "onClick: () => {}" in body
    # no animation: no grow-in replay on swap, reduced motion trivially ok
    assert "animation: false" in body


def test_overview_chart_reruns_safely_and_reaches_keyboard():
    """P3 — htmx re-executes swapped scripts as fresh <script> elements in
    GLOBAL scope; script-level const lives in the global lexical
    environment, so an unwrapped re-run threw 'Identifier cfg has already
    been declared' and the freshly swapped canvas never drew — the chart
    went blank after the first live filter/threshold change. The IIFE gives
    every execution its own scope; the page-lifetime theme listener stays
    guarded. The canvas itself is focusable (a visible ring via the global
    focus-visible rule) and its label points keyboard users at the table,
    which carries the same numbers and links."""
    text = (_APP / "templates/overview.html").read_text(encoding="utf-8")
    flat = text.replace("\r\n", "\n")
    assert "(function () {\n'use strict';" in flat
    assert "window.fpwbDrawDistChart();\n})();\n</script>" in flat
    assert "window.fpwbChartThemeWired" in flat
    # the canvas is focusable + the label names the keyboard path
    assert 'role="img" tabindex="0"' in flat
    assert "the distribution table below carries the same numbers" in flat


def test_overview_chart_empty_state(client_with_shared_demo):
    """A filter with zero matches answers an inline message — no empty
    chart, no orphan script."""
    client, pid = client_with_shared_demo
    r = client.get(f"/p/{pid}/overview", params={"label": "label:partial"})
    assert r.status_code == 200
    assert "No requests match this filter" in r.text
    assert "distChart" not in r.text
    assert "fpwbDrawDistChart" not in r.text


def test_overview_chart_follows_live_theme_switches():
    """Source check (no JS runtime in this suite): one matchMedia listener
    redraws the chart with fresh palette on theme change, wired once for
    the page's lifetime (htmx swaps replace the draw function, not the
    listener); base.html no longer pins defaults at load time."""
    overview = (_APP / "templates/overview.html").read_text(encoding="utf-8")
    assert "matchMedia('(prefers-color-scheme: dark)').addEventListener" in overview
    assert "window.fpwbChartThemeWired" in overview
    assert "window.fpwbDistChart.destroy()" in overview
    base = (_APP / "templates/base.html").read_text(encoding="utf-8")
    assert "Chart.defaults" not in base


def test_chart_palette_defines_blocked_vars_both_themes():
    """--chart-blocked and --chart-blocked-band exist in the light :root and
    the dark prefers-color-scheme block — the zone never falls back."""
    css = (_APP / "static/style.css").read_text(encoding="utf-8")
    assert css.count("--chart-blocked:") == 2
    assert css.count("--chart-blocked-band:") == 2


def test_verdict_breakdown_numbers_and_order(pid):
    """The stacked series' data contract: numbers-only rows in the fixed
    order [score, fp, tp, partial, unrev, no-alerts]; on the pristine demo
    nothing is judged, so every request counts as unreviewed or no-alerts,
    and the rows sum to the same totals as the plain distribution."""
    from app import analysis, db
    derived = analysis.request_stats(pid)
    rows = list(db.requests_iter(pid))
    vfreq = analysis.distribution_by_verdict(rows, derived)
    dist = analysis.distribution(rows)
    assert vfreq, "the demo has scores"
    for row in vfreq:
        score, fp, tp, partial, unrev, noalerts = row
        assert fp == tp == partial == 0          # nothing judged yet
        assert unrev + noalerts == dist["freq"][score]
    assert sum(r[4] + r[5] for r in vfreq) == sum(dist["freq"].values())


def test_verdict_breakdown_after_labeling(client_with_demo):
    """Judging the attack probes moves their requests out of the unreviewed
    series: labeling both union select values TP (as the triage did) shows
    TP or partial requests at score 78 — the chart's clean-vs-attack split
    appears exactly where the threshold question lives."""
    from app import analysis, db
    client, pid = client_with_demo
    for value in ("union select from users", "union select * from users"):
        r = client.post(f"/p/{pid}/cluster/942190/label-value",
                        data={"value": value, "label": "true-positive",
                              "note": "attack probe", "apply_matches": "true"},
                        follow_redirects=False)
        assert r.status_code == 303
    derived = analysis.request_stats(pid)
    rows = list(db.requests_iter(pid))
    breakdown = analysis.distribution_by_verdict(rows, derived)
    # rows are [score, fp, tp, partial, unrev, no-alerts]: the judgment is
    # visible in the stacked series (TP, or partial where other alerts of
    # the same request stay open)
    assert any(r[2] > 0 or r[3] > 0 for r in breakdown)
    row78 = next(r for r in breakdown if r[0] == 78)
    assert row78[2] > 0 or row78[3] > 0        # TP or partial at score 78
    # the page carries the same breakdown (numbers-only JSON)
    body = client.get(f"/p/{pid}/overview").text
    assert "vfreq:" in body


def test_noise_suppression_simulates_exclusions(client_with_demo):
    """The switch after the verdicts are done: suppress=fp recomputes every
    request's score with its confirmed-FP alert points removed — the
    distribution the exclusions would leave. Judging the quickedit/metadata
    noise the way the full triage did (param + TX counter + body combo +
    cookie verdicts) drains those requests to score 0 — unblocked — while
    the attacks stay. The math is exact: suppressed mass = raw − FP points."""
    from app import analysis, db
    client, pid = client_with_demo

    def _fp(url, **data):
        data.setdefault("label", "false-positive")
        data.setdefault("note", "structural FP")
        data.setdefault("apply_matches", "true")
        r = client.post(f"/p/{pid}/cluster/{url}", data=data,
                       follow_redirects=False)
        assert r.status_code == 303

    # the triage's quickedit/metadata sequence: every alert type on those
    # requests gets its FP verdict, so their scores reconstruct to 0
    _fp("920273/label-value", value="fields[]", as_param="true")
    _fp("920273/label-value", value="entities[]", as_param="true")
    _fp("921180/label-value", value="TX:paramcounter_ARGS_NAMES:fields[]")
    _fp("920273/label-combo", uri="/drupal/index.php/quickedit/metadata",
        target="REQUEST_BODY")
    _fp("942450/label-value", value="0x034")

    fp = analysis.fp_points_per_request(pid)
    assert fp, "the verdicts own FP alert points"
    rows = list(db.requests_iter(pid))
    sup = analysis.simulate_exclusions(rows, fp)
    raw_mass = sum(r["score_in"] for r in rows if r["score_in"] is not None)
    sup_mass = sum(r["score_in"] for r in sup if r["score_in"] is not None)
    assert sup_mass == raw_mass - sum(fp.values())          # exact math
    # missing scores stay missing (the distribution() contract)
    assert all(a["score_in"] is None for a, b in zip(rows, sup)
               if a["score_in"] is None)

    raw_blocked = analysis.blocked_count(rows, 5)
    sup_blocked = analysis.blocked_count(sup, 5)
    # the fully-judged quickedit requests dropped to 0; the attack requests
    # (no FP labels) stay blocked
    assert 0 < sup_blocked < raw_blocked

    # the page answers both views; the switch rides the filter form
    raw_page = client.get(f"/p/{pid}/overview").text
    assert "suppress confirmed-FP noise" in raw_page
    assert "Suppressed view:" not in raw_page
    sup_page = client.get(f"/p/{pid}/overview", params={"suppress": "fp"}).text
    assert "Suppressed view:" in sup_page
    assert "would still be blocked at" in sup_page
    assert 'name="suppress" value="fp" checked' in sup_page
    # a garbage value means off — never a 500 from a free-form checkbox
    off = client.get(f"/p/{pid}/overview", params={"suppress": "xyz"})
    assert off.status_code == 200
    assert "Suppressed view:" not in off.text


def test_suppressed_table_has_no_stale_drill_links(client_with_demo):
    """In the suppressed view the table's drill links are gone (they filter
    the RAW score and would not match the simulated one) — replaced by an
    honest note; the raw view keeps them."""
    from app import analysis, db
    client, pid = client_with_demo
    r = client.post(f"/p/{pid}/cluster/942450/label-value",
                    data={"value": "0x034", "label": "false-positive",
                          "note": "session cookie hex collision",
                          "apply_matches": "true"},
                    follow_redirects=False)
    assert r.status_code == 303
    raw_page = client.get(f"/p/{pid}/overview").text
    assert "requests ≥" in raw_page
    sup_page = client.get(f"/p/{pid}/overview", params={"suppress": "fp"}).text
    assert "requests ≥" not in sup_page
    assert "Switch suppression off to jump into requests" in sup_page

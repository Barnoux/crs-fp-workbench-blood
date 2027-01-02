// The workbench's overview chart: the score distribution, stacked by the
// analyst's verdicts, with the blocking threshold drawn on it.
//
// This program is a static file and loads once with the page shell. The
// numbers differ on every render, so the page sets window.fpwbChartCfg
// each time it is drawn (a data line at the end of the overview page)
// and then calls fpwbRunOverviewChart; the program also runs once by
// itself when it has loaded. A live filter change re-renders the page
// in place (htmx), which runs that data line again: the run function
// gives every run its own scope, the page-lifetime theme listener is
// wired once, and window.fpwbDrawDistChart always points at the latest
// closure, so the chart is drawn again on the new canvas.
function fpwbRunOverviewChart() {
'use strict';
// the numbers come from the page (inserted as numbers only)
const cfg = window.fpwbChartCfg;
if (!cfg || !document.getElementById('distChart')) return;
// cumulative request counts per score — the tooltip mirrors the table's Sum %
let run = 0; const cum = {};
for (const [s, n] of cfg.freq) { run += n; cum[s] = run; }

// every color comes from the CSS custom properties, so the chart follows
// the browser theme at render time AND on live theme switches (redraw)
function palette() {
  const cs = getComputedStyle(document.documentElement);
  return {
    blocked: cs.getPropertyValue('--chart-blocked').trim() || 'rgba(220, 38, 38, 0.85)',
    band:    cs.getPropertyValue('--chart-blocked-band').trim() || 'rgba(220, 38, 38, 0.06)',
    // 12px canvas text needs 4.5:1 — the badge ink red clears it on the
    // card in both themes; the .85 line color does not
    labelInk: cs.getPropertyValue('--ink-red').trim() || '#b91c1c',
    card:    cs.getPropertyValue('--card').trim() || '#ffffff',
    muted:   cs.getPropertyValue('--muted').trim() || '#5f6e80',
    line:    cs.getPropertyValue('--line').trim() || '#dbe2ea',
  };
}

// The analyst's verdicts stack inside each score bar: where the confirmed
// clean traffic ends and the judged attacks begin is the threshold's whole
// question — the chart now answers it per score. Series colors reuse the
// app's badge hues (green FP, red TP, yellow partial); unreviewed and
// no-alert traffic stay grey. `key` is the Explore label-filter value, so
// a click drills into exactly those requests.
const VERDICT_SERIES = [
  { key: 'false-positive', label: 'confirmed clean (FP)', css: '--green',
    border: '--ink-green' },
  { key: 'true-positive',  label: 'true positives',       css: '--red',
    border: '--ink-red', hatch: true },
  { key: 'partial',        label: 'partial',              css: '--yellow',
    border: '--ink-yellow' },
  { key: 'unreviewed',     label: 'unreviewed',          css: '--chart-unrev',
    border: '--line-input' },
  { key: 'no-alerts',      label: 'no-alert requests',    css: '--chart-noalerts',
    border: '--line-input' },
];
function seriesColor(s) {
  const cs = getComputedStyle(document.documentElement);
  return cs.getPropertyValue(s.css).trim() || s.key;
}
// Every segment is outlined (never color alone): the outline carries the
// bar's shape and the split between stacked verdicts even where a fill is
// faint (no-alert requests at .22 alpha) or hues collapse for color-blind
// analysts. Outline inks are the badge inks — they clear 4.5:1 on the card.
function seriesBorderColor(s) {
  const cs = getComputedStyle(document.documentElement);
  return cs.getPropertyValue(s.border).trim() || seriesColor(s);
}
// True-positive segments additionally carry a diagonal hatch in the card
// color: deuteranopia collapses red and green (the exact split this chart
// exists to show), the hatch stays readable for every vision type.
function hatchTile(fill, stripe) {
  const dpr = window.devicePixelRatio || 1;
  const c = document.createElement('canvas');
  c.width = c.height = 8 * dpr;
  const g = c.getContext('2d');
  g.scale(dpr, dpr);
  g.fillStyle = fill; g.fillRect(0, 0, 8, 8);
  g.strokeStyle = stripe; g.lineWidth = 1.6;
  g.beginPath();
  g.moveTo(-2, 2); g.lineTo(2, -2);   // seamless 45° tile
  g.moveTo(0, 8); g.lineTo(8, 0);
  g.moveTo(6, 10); g.lineTo(10, 6);
  g.stroke();
  return g.createPattern(c, 'repeat');
}
function seriesFill(s, pal) {
  return s.hatch ? hatchTile(seriesColor(s), pal.card) : seriesColor(s);
}

// The threshold marker: a faint blocked zone, the line itself, and a text
// label — never color alone (the tooltip and the table repeat the fact).
// The zone is drawn BEHIND the bars (context, not a red tint over the
// verdict colors); the line and label draw on top so the decision marker
// stays visible over the data. The label sits beside the line, inside the
// blocked zone, flipping to the pass side only when the zone is too
// narrow to hold it.
const thresholdZone = {
  id: 'thresholdZone',
  beforeDatasetsDraw(chart) {
    const {ctx, chartArea, scales} = chart;
    const x = scales.x.getPixelForValue(cfg.threshold);
    if (!isFinite(x) || x < chartArea.left || x > chartArea.right) return;
    ctx.save();
    ctx.fillStyle = palette().band;
    ctx.fillRect(x, chartArea.top, chartArea.right - x,
                 chartArea.bottom - chartArea.top);
    ctx.restore();
  },
  afterDraw(chart) {
    const {ctx, chartArea, scales} = chart;
    const x = scales.x.getPixelForValue(cfg.threshold);
    if (!isFinite(x) || x < chartArea.left || x > chartArea.right) return;
    const pal = palette();
    ctx.save();
    ctx.strokeStyle = pal.blocked;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(x, chartArea.top); ctx.lineTo(x, chartArea.bottom);
    ctx.stroke();
    ctx.fillStyle = pal.labelInk;
    ctx.font = '600 12px ui-sans-serif, system-ui, sans-serif';
    const room = chartArea.right - x;
    ctx.textAlign = room > 96 ? 'left' : 'right';
    ctx.fillText('blocked ≥ ' + cfg.threshold, room > 96 ? x + 6 : x - 6,
                 chartArea.top + 14);
    ctx.restore();
  }
};

// One resolution for the click and the hover cursor: the nearest segment
// of the score column under the pointer, within a few pixels of aim.
// Two things to know about Chart.js here:
// - getElementsAtEventForMode returns interaction ITEMS — {element,
//   datasetIndex, index} — the bar's geometry (x, y, base, width) lives
//   on item.ELEMENT, and the item carries no parsed value at all.
//   Reading a .parsed score off the item threw on every click, so the
//   drill went nowhere; reading geometry off the item is NaN and skips
//   everything.
// - Exact geometry alone breaks on the thin attack tail — a segment that
//   spans a handful of requests on top of a tall stack is sub-pixel
//   geometry on the log axis (the border and hatch still PAINT it, and
//   the column-wide tooltip promises "click to inspect these requests"),
//   so the slack resolves the sliver the analyst can see. Off the bars
//   there is still no cursor and no navigation.
function resolveSegment(chart, evt) {
  const column = chart.getElementsAtEventForMode(evt.native, 'index',
                                                 { intersect: false }, false);
  let best = null, bestD = 7;             // px of aim slack around a segment
  for (const item of column) {
    const el = item.element;               // the bar's geometry
    const top = Math.min(el.base, el.y), bot = Math.max(el.base, el.y);
    if (!(bot - top)) continue;           // zero-count series: nothing drawn
    if (Math.abs(evt.x - el.x) > el.width / 2 + 1) continue;  // off the bar
    const d = Math.max(top - evt.y, 0, evt.y - bot);
    if (d < bestD) { bestD = d; best = item; }
  }
  return best;
}

window.fpwbDrawDistChart = function () {
  const el = document.getElementById('distChart');
  if (!el) return;
  if (window.fpwbDistChart) window.fpwbDistChart.destroy();
  const pal = palette();
  Chart.defaults.color = pal.muted;
  Chart.defaults.borderColor = pal.line;
  window.fpwbDistChart = new Chart(el, {
    type: 'bar',
    data: { datasets: VERDICT_SERIES.map((s, i) => ({
      label: s.label,
      data: cfg.vfreq.map(row => ({x: row[0], y: row[1 + i]})),
      backgroundColor: seriesFill(s, pal),
      borderColor: seriesBorderColor(s), borderWidth: 1, borderRadius: 2,
      // bars auto-fit the gap between adjacent scores (a fixed 34px bar
      // painted over its neighbors wherever scores sit closer than ~5
      // units apart — the 78/79 pair overlapped by ~26px), and cap at 34px
      // when scores are sparse; category/barPercentage 1 keeps adjacent
      // scores exactly touching, histogram-style
      maxBarThickness: 34, categoryPercentage: 1, barPercentage: 1,
      stack: 'verdicts',
    })) },
    options: {
      maintainAspectRatio: false,
      // no mount animation: the chart re-mounts on every htmx swap, so a
      // grow-in would replay on each threshold/filter change — and JS
      // animations bypass the CSS prefers-reduced-motion rule
      animation: false,
      // hovering a score column shows that score's whole verdict breakdown
      // (the tooltip mirrors the table row); clicks and the pointer cursor
      // share one resolution — the nearest segment of the column within a
      // few pixels of aim (see resolveSegment: a sub-pixel TP sliver is
      // visible but unclickable on its exact geometry), so the drill stays
      // score + verdict precise even with the column-wide tooltip
      interaction: { mode: 'index', intersect: false },
      onHover: (evt, els, chart) => {
        evt.native.target.style.cursor =
          resolveSegment(chart, evt) ? 'pointer' : 'default';
      },
      onClick: (evt, els, chart) => {
        const seg = resolveSegment(chart, evt);
        if (!seg) return;
        const s = VERDICT_SERIES[seg.datasetIndex];
        // the score comes from OUR data — the interaction item carries
        // element/datasetIndex/index only, no parsed value
        const score = chart.data.datasets[seg.datasetIndex].data[seg.index].x;
        window.location.href =
          `/p/${cfg.pid}/explore?view=requests&score=${score}&label=${s.key}`;
      },
      scales: {
        x: { type: 'linear', min: 0,
             title: { display: true, text: 'incoming anomaly score' },
             ticks: { maxTicksLimit: 24 }, grid: { color: pal.line } },
        y: { type: 'logarithmic', stacked: true,
             title: { display: true, text: 'requests (log scale)' },
             grid: { color: pal.line } }
      },
      plugins: {
        legend: {
          position: 'top', align: 'end',
          // the legend is a key, not a filter: hiding a series would
          // silently shorten every stack — bar height would no longer
          // equal the request count. The verdict filter above isolates
          // one verdict honestly (the page recomputes).
          onClick: () => {},
          labels: { boxWidth: 9, boxHeight: 9, padding: 10 }
        },
        tooltip: {
          // zero-count series stay out of the breakdown (every score row
          // still lists its nonzero verdicts)
          filter: (item) => item.raw.y > 0,
          callbacks: {
            title: (items) => 'score ' + items[0].parsed.x,
            label: (item) => {
              const n = item.raw.y;
              return `${item.dataset.label}: ` +
                     `${n.toLocaleString()} request${n === 1 ? '' : 's'}`;
            },
            afterBody: (items) => {
              const s = items[0].parsed.x;
              const n = cfg.freq.find(([fs, fn]) => fs === s);
              const tot = n ? n[1] : 0;
              const cumPct = cfg.total ? 100 * cum[s] / cfg.total : 0;
              return `${tot.toLocaleString()} request${tot === 1 ? '' : 's'} at ` +
                     `this score · cumulative ${cumPct.toFixed(1)}%\n` +
                     (s >= cfg.threshold
                      ? `blocked at threshold ${cfg.threshold}`
                      : `passes threshold ${cfg.threshold}`) +
                     '\nclick to inspect these requests';
            }
          }
        }
      }
    },
    plugins: [thresholdZone]
  });
};

// Live threshold preview: dragging the slider moves the blocked zone and
// the "blocked ≥ N" label immediately, and recomputes the blocked count —
// the client holds the full filtered distribution (cfg.freq), and summing
// the counts at score ≥ t is exactly the server's blocked-count math.
// The htmx swap (300ms debounce) then lands the authoritative page; the
// two agree, so nothing jumps. The listener rides the fresh slider after
// every swap (this script re-runs with it).
const fpwbSlider = document.querySelector('input[name="threshold"]');
if (fpwbSlider) fpwbSlider.addEventListener('input', function () {
  const t = parseInt(this.value, 10);
  if (!isFinite(t)) return;
  cfg.threshold = t;
  if (window.fpwbDistChart) window.fpwbDistChart.draw();
  const stat = document.querySelector('[data-stat-blocked]');
  if (stat) {
    let n = 0;
    for (const [s, c] of cfg.freq) if (s >= t) n += c;
    stat.querySelector('.num').textContent = n.toLocaleString();
    stat.querySelector('.lbl').textContent = 'Blocked at threshold ' + t;
  }
});

// live theme switching: one listener for the page's lifetime, always calling
// the latest draw function (htmx swaps replace it together with the canvas)
if (window.matchMedia && !window.fpwbChartThemeWired) {
  window.fpwbChartThemeWired = true;
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function () {
    if (window.fpwbDrawDistChart) window.fpwbDrawDistChart();
  });
}
window.fpwbDrawDistChart();
}

fpwbRunOverviewChart();

/* Keyboard-driven match-group labeling on the request inspector.
 *
 * Focus a score-breakdown row (Tab reaches it), then:
 *   F = false positive · T = true positive · C = clear · ↑/↓ = move between rows
 *
 * The keypress drives the row's OWN labeling form — the same server route,
 * the same narrow per-match-group scope as choosing the select and clicking
 * apply. No judgment is widened; only the mouse trips are removed.
 * Controls inside the row (links, the select, pivot spans) keep their own
 * keys — the shortcuts only fire when the row itself has focus.
 *
 * After the htmx in-place swap, focus returns to the same row (the base
 * template moves focus to the swapped container; this runs after it), so
 * the analyst can keep judging top to bottom.
 */
(function () {
  var pendingRow = null;

  function rows() {
    return Array.prototype.slice.call(document.querySelectorAll("tr[data-lg-row]"));
  }

  document.addEventListener("keydown", function (ev) {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    var row = ev.target.closest ? ev.target.closest("tr[data-lg-row]") : null;
    if (!row) return;
    // interactive children keep their own keys
    var tag = (ev.target.tagName || "").toUpperCase();
    if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA" ||
        tag === "BUTTON" || tag === "A") return;
    if (ev.target.getAttribute && ev.target.getAttribute("role") === "button") return;

    var k = ev.key.toLowerCase();
    if (k === "arrowdown" || k === "arrowup") {
      var list = rows();
      var i = list.indexOf(row);
      var next = k === "arrowdown" ? i + 1 : i - 1;
      if (next >= 0 && next < list.length) {
        ev.preventDefault();
        list[next].focus();
      }
      return;
    }
    var map = { f: "false-positive", t: "true-positive", c: "none" };
    if (!(k in map)) return;
    var form = row.querySelector("form");
    var sel = form && form.querySelector("select[name=label]");
    if (!sel) return;
    ev.preventDefault();
    sel.value = map[k];
    pendingRow = rows().indexOf(row);
    if (form.requestSubmit) form.requestSubmit(); else form.submit();
  });

  document.body.addEventListener("htmx:afterSwap", function (ev) {
    if (pendingRow === null) return;
    var t = ev.target;
    if (!t || t.id !== "request-content") { pendingRow = null; return; }
    var idx = pendingRow;
    pendingRow = null;
    // run after the base template's own afterSwap focus handling
    setTimeout(function () {
      var list = rows();
      if (list[idx]) list[idx].focus();
    }, 0);
  });

  // a rejected action swaps nothing — drop the pending row so a later
  // successful swap does not jump focus to a stale index
  document.body.addEventListener("htmx:responseError", function () {
    pendingRow = null;
  });
})();

/* Keyboard-driven labeling on the two judgment surfaces.
 *
 * Request inspector score-breakdown rows (tr[data-lg-row]): F/T/C apply the
 * row's own per-match-group form immediately — the same narrow scope as
 * select + apply (notes are optional for precise single-group labels).
 *
 * Cluster page payload / sub-split rows (tr[data-kb-row]): pattern verdicts
 * REQUIRE a justification note, so a keypress cannot complete the action —
 * F/T/C open the row's Label… form with the verdict preselected and the
 * cursor in the note field; the analyst types the justification and Enter
 * applies. Esc closes the form.
 *
 * On both surfaces the keys work with focus ANYWHERE in the row; only
 * text-entry fields keep their keys, and a focused select keeps all of its
 * native keys (arrows AND type-ahead letters — F/T/C wait until focus
 * leaves the select). ↑↓ move between rows of the same table.
 *
 * After an in-place swap triggered from the pending row, focus advances to
 * the next row that still needs judgment (wrapping around); if the current
 * row still needs work (e.g. after a clear), focus stays put. Swaps
 * triggered from elsewhere never move focus.
 */
(function () {
  var pending = null;   // { kind: 'lg'|'kb', row: Element, idx: number }

  function selectorOf(row) {
    return row.hasAttribute("data-lg-row") ? "tr[data-lg-row]" : "tr[data-kb-row]";
  }
  function rowsOf(row) {
    return Array.prototype.slice.call(document.querySelectorAll(selectorOf(row)));
  }
  function isTextEntry(el) {
    var tag = (el.tagName || "").toUpperCase();
    if (tag === "TEXTAREA" || el.isContentEditable) return true;
    if (tag === "INPUT") {
      var t = (el.getAttribute("type") || "text").toLowerCase();
      return ["hidden", "checkbox", "radio", "button", "submit", "range", "color"]
        .indexOf(t) < 0;
    }
    return false;
  }
  function needsWork(row, kind) {
    if (!row) return false;
    return kind === "lg"
      ? !row.getAttribute("data-lg-label")          // unjudged match group
      : row.getAttribute("data-kb-open") === "1";    // still has unreviewed alerts
  }

  document.addEventListener("keydown", function (ev) {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    var row = ev.target.closest
      ? ev.target.closest("tr[data-lg-row], tr[data-kb-row]") : null;
    if (!row || isTextEntry(ev.target)) return;
    var k = ev.key.toLowerCase();
    var tag = (ev.target.tagName || "").toUpperCase();

    if (k === "escape") {
      if (document.querySelector(".pivot-menu")) return;  // pivot.js owns Esc
      var openDet = row.querySelector("details.rowlabel[open]");
      if (openDet) {
        ev.preventDefault();
        openDet.open = false;
        row.focus();
      }
      return;
    }
    if (k === "arrowdown" || k === "arrowup") {
      if (tag === "SELECT") return;   // native option navigation
      var list = rowsOf(row);
      var i = list.indexOf(row);
      var next = k === "arrowdown" ? i + 1 : i - 1;
      if (next >= 0 && next < list.length) {
        ev.preventDefault();
        list[next].focus();
      }
      return;
    }
    if (tag === "SELECT") return;   // a focused select keeps ALL its native
                                    // keys: type-ahead letters must not apply
                                    // verdicts behind the analyst's back
    var map = { f: "false-positive", t: "true-positive", c: "none" };
    if (!(k in map)) return;
    var form = row.querySelector("form");
    var sel = form && form.querySelector("select[name=label]");
    if (!sel) return;
    ev.preventDefault();

    if (row.hasAttribute("data-lg-row")) {
      // request inspector: apply immediately
      sel.value = map[k];
      pending = { kind: "lg", row: row, idx: rowsOf(row).indexOf(row) };
      if (form.requestSubmit) form.requestSubmit(); else form.submit();
    } else {
      // cluster page: open the Label… form, preselect, cursor in the note
      var det = row.querySelector("details.rowlabel");
      if (det) det.open = true;
      sel.value = map[k];
      pending = { kind: "kb", row: row, idx: rowsOf(row).indexOf(row) };
      var note = form.querySelector("input[name=note], textarea[name=note]");
      if (note) note.focus(); else row.focus();
    }
  });

  document.body.addEventListener("htmx:afterSwap", function (ev) {
    if (!pending) return;
    var t = ev.target;
    var wantId = pending.kind === "lg" ? "request-content" : "cluster-content";
    if (!t || t.id !== wantId) return;      // OOB/other swaps leave pending
    var p = pending;
    pending = null;
    // only move focus when the swap was triggered from the pending row
    var elt = ev.detail && ev.detail.elt;
    var trigRow = elt && elt.closest
      ? elt.closest("tr[data-lg-row], tr[data-kb-row]") : null;
    if (trigRow !== p.row) return;
    setTimeout(function () {
      var probe = document.querySelector(
        p.kind === "lg" ? "tr[data-lg-row]" : "tr[data-kb-row]");
      if (!probe) return;
      var list = rowsOf(probe);
      if (!list.length) return;
      var cur = list[Math.min(p.idx, list.length - 1)];
      if (!needsWork(cur, p.kind)) {
        // the row no longer needs judgment — advance to the next that does
        var order = list.slice(p.idx + 1).concat(list.slice(0, p.idx));
        for (var i = 0; i < order.length; i++) {
          if (needsWork(order[i], p.kind)) { order[i].focus(); return; }
        }
      }
      if (cur) cur.focus();
    }, 0);
  });

  // a rejected action swaps nothing — drop the pending row
  document.body.addEventListener("htmx:responseError", function () {
    pending = null;
  });
})();

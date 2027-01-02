// Scroll-keeper: a full-page POST→redirect (the no-htmx fallback and the
// forms that navigate) restores the scroll position instead of jumping to
// the top. htmx-intercepted forms never reload, so they are skipped.
// Stored positions expire: a POST that navigates away (e.g. "delete
// project") must not leave a stale position that drags a
// later visit of that URL to the bottom.
(function () {
  var KEY = "fpwb-scroll:", TTL = 10000;
  function k() { return KEY + location.pathname + location.search; }
  window.addEventListener("submit", function (ev) {
    var f = ev.target;
    if (!f || !f.method || f.method.toLowerCase() !== "post") return;
    if (window.htmx && f.getAttribute("hx-post")) return; // in-place swap
    try { sessionStorage.setItem(k(), JSON.stringify({ y: window.scrollY, t: Date.now() })); } catch (e) {}
  });
  window.addEventListener("DOMContentLoaded", function () {
    // One-time handoff params (the undo toast) must not break the
    // scroll-keeper's URL key — strip them before any position is
    // stored or restored. The toast itself was rendered server-side.
    try {
      if (window.history && history.replaceState) {
        var u = new URL(location.href);
        var dirty = false;
        ["fpwb_undo", "fpwb_n", "fpwb_desc", "fpwb_zero"].forEach(function (k) {
          if (u.searchParams.has(k)) { u.searchParams.delete(k); dirty = true; }
        });
        if (dirty) history.replaceState(null, "", u.pathname + u.search + u.hash);
      }
    } catch (e) {}
    try {
      var raw = sessionStorage.getItem(k());
      if (raw !== null) {
        sessionStorage.removeItem(k());
        var v = JSON.parse(raw);
        // Restore only when this load is the result of the POST redirect
        // (redirectCount > 0) — never on a later plain link visit, which
        // would drag the page to a stale position. If the Navigation
        // Timing API is missing, fall back to a short freshness window.
        var nav = performance.getEntriesByType &&
                  performance.getEntriesByType("navigation")[0];
        var fromRedirect = !!(nav && nav.redirectCount > 0);
        if (v && (fromRedirect || (!nav && Date.now() - v.t < TTL))) {
          window.scrollTo(0, v.y);
        }
      }
    } catch (e) {}
    // Pin the viewport across htmx in-place swaps: whatever the swap (or
    // browser anchoring/focus) does to the scroll, the page stays put.
    var pinned = null;
    document.body.addEventListener("htmx:beforeSwap", function () { pinned = window.scrollY; });
    document.body.addEventListener("htmx:afterSwap", function (ev) {
      if (pinned !== null) { window.scrollTo(0, pinned); pinned = null; }
      // Keyboard continuity: after a content region is re-rendered the
      // triggering form is gone, so focus would fall back to <body>. Move
      // it to the swapped container (focus-visible only — mouse users
      // never see a ring) so Tab continues from the top of the new region.
      var t = ev.target;
      if (t && t.id && /-content$/.test(t.id) && t.focus) {
        t.setAttribute("tabindex", "-1");
        t.focus({ preventScroll: true });
      }
      // Overview's live filters swap <main> itself (no *-content id):
      // the focused slider/select is destroyed mid-use and focus would
      // fall back to <body> after every change — keyboard and screen
      // reader users had to Tab from the top each time. Refocus the
      // same control by name in the swapped-in markup.
      if (t && t.tagName === "MAIN") {
        var trig = ev.detail && ev.detail.elt;
        var nm = trig && trig.getAttribute && trig.getAttribute("name");
        var again = nm && document.querySelector('[name="' + nm + '"]');
        if (again && again.focus) again.focus({ preventScroll: true });
      }
    });
    // In-flight feedback: a thin top progress bar while any htmx request
    // runs, so applying a verdict answers immediately.
    var busy = 0;
    var bar = document.getElementById("fpwb-busy");
    document.body.addEventListener("htmx:beforeRequest", function () {
      busy += 1; bar.classList.add("on");
    });
    document.body.addEventListener("htmx:afterRequest", function () {
      busy = Math.max(0, busy - 1);
      if (busy === 0) bar.classList.remove("on");
    });
    // Failed actions must be visible: htmx does not swap non-2xx
    // responses, so a rejected action used to look like nothing happened.
    // Surface the server's error text in a role="alert" box right after
    // the acted form — the form itself is never swapped on error, so the
    // analyst's input survives. A retry clears the stale message; a
    // successful swap takes the box away with the old form.
    function errorAnchor(ev) {
      var elt = (ev.detail && ev.detail.elt) || ev.target;
      var form = elt && elt.closest ? elt.closest("form") : null;
      return form || elt;
    }
    function clearFormError(anchor) {
      if (anchor && anchor._fpwbError) {
        anchor._fpwbError.remove();
        anchor._fpwbError = null;
      }
    }
    document.body.addEventListener("htmx:responseError", function (ev) {
      var anchor = errorAnchor(ev);
      if (!anchor || !anchor.parentNode) return;
      clearFormError(anchor);
      var box = document.createElement("p");
      box.className = "riskbox";
      box.setAttribute("role", "alert");
      var xhr = ev.detail && ev.detail.xhr;
      var msg = xhr && xhr.responseText ? xhr.responseText : "";
      box.textContent = msg.trim() || "Action failed — nothing was changed.";
      anchor.parentNode.insertBefore(box, anchor.nextSibling);
      anchor._fpwbError = box;
    });
    document.body.addEventListener("htmx:beforeRequest", function (ev) {
      clearFormError(errorAnchor(ev));
    });
    // close any open dropdown menu on outside click / Escape
    document.addEventListener("click", function (ev) {
      document.querySelectorAll("details.dropdown[open]").forEach(function (d) {
        if (!d.contains(ev.target)) d.removeAttribute("open");
      });
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        document.querySelectorAll("details.dropdown[open]").forEach(function (d) {
          d.removeAttribute("open");
        });
      }
    });
  });
})();

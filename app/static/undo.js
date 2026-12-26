/* Undo toast for pattern verdicts — "Verdict recorded … [Undo]".
 *
 * Two delivery paths, one UI:
 * - htmx in-place labeling: the server sets an X-FPWB-Undo response header
 *   (vid;n;urlencoded-desc) on the swapped partial; read after the request.
 * - plain-POST fallback: the redirect carries one-time ?fpwb_undo=… params
 *   and base.html renders the toast server-side (this script only arms the
 *   auto-dismiss; the base template strips the params from the URL).
 *
 * The Undo button is a plain POST form to /p/{pid}/judgments/{vid}/undo —
 * the existing scroll-keeper restores the scroll position across the
 * redirect. Undo clears only the labels owned by that verdict and withdraws
 * the pattern; explicit judgments are never touched.
 *
 * Offered only for NEW pattern verdicts: a re-judgment replaces the previous
 * verdict record, so no prior state exists to restore.
 */
(function () {
  var TIMER = 10000;
  var toast = null, timer = null;

  function dismiss() {
    if (toast) { toast.remove(); toast = null; }
    clearTimeout(timer);
  }
  function arm() {
    clearTimeout(timer);
    timer = setTimeout(dismiss, TIMER);
  }
  function wire(el) {
    toast = el;
    var x = el.querySelector(".fpwb-toast-x");
    if (x) x.addEventListener("click", dismiss);
    el.addEventListener("mouseenter", function () { clearTimeout(timer); });
    el.addEventListener("mouseleave", arm);
    arm();
  }

  function show(vid, n, desc) {
    dismiss();
    var pid = document.body.dataset.pid || "";
    var el = document.createElement("div");
    el.className = "fpwb-toast";
    el.id = "fpwb-toast";
    el.setAttribute("role", "status");
    var span = document.createElement("span");
    span.textContent = "Verdict recorded — " + desc + " · " + n + " alert(s) labeled.";
    el.appendChild(span);
    var form = document.createElement("form");
    form.method = "post";
    form.className = "inline";
    form.action = "/p/" + pid + "/judgments/" + encodeURIComponent(vid) + "/undo";
    var btn = document.createElement("button");
    btn.type = "submit";
    btn.className = "btn-sm";
    btn.textContent = "Undo";
    form.appendChild(btn);
    el.appendChild(form);
    var x = document.createElement("button");
    x.type = "button";
    x.className = "fpwb-toast-x";
    x.setAttribute("aria-label", "Dismiss");
    x.textContent = "×";
    el.appendChild(x);
    document.body.appendChild(el);
    wire(el);
  }

  // htmx path: the header rides on the labeling response (previews and
  // non-pattern actions never set it)
  document.body.addEventListener("htmx:afterRequest", function (ev) {
    var xhr = ev.detail && ev.detail.xhr;
    var h = xhr && xhr.getResponseHeader && xhr.getResponseHeader("X-FPWB-Undo");
    if (!h) return;
    var parts = h.split(";");
    if (parts.length < 3) return;
    var desc = parts.slice(2).join(";");
    try { desc = decodeURIComponent(desc); } catch (e) {}
    show(parts[0], parts[1], desc);
  });

  // plain-POST path: the toast was rendered server-side
  document.addEventListener("DOMContentLoaded", function () {
    var el = document.getElementById("fpwb-toast");
    if (el) wire(el);
  });
})();

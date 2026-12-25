/* Pivot menu — the analyst's context menu on any value.
 *
 * Any element with data-pv-kind="ip|value|uri|combo|target" (and optionally
 * data-pv-value / data-pv-target, defaulting to the element's text) opens a
 * menu of analyst actions on click (or right-click): Explore the value,
 * Correlate everything sharing it, Copy it. Mirrors the pivot-menu approach
 * of the SO-CRATES analyst UI, wired with addEventListener/data-action
 * dispatch only (no inline handlers).
 *
 * Requires <body data-pid="…"> (set by base.html when a project is open).
 */
(function () {
  var menu = null;

  function close() {
    if (menu) { menu.remove(); menu = null; }
    document.removeEventListener("keydown", onKey, true);
  }
  function onKey(e) { if (e.key === "Escape") close(); }

  function pid() { return document.body.dataset.pid || ""; }

  /* Keyboard access: values are only spans — make them focusable buttons.
     Links (a[data-pv-kind]) are focusable already and keep their role. */
  function makeFocusable(root) {
    root.querySelectorAll("[data-pv-kind]").forEach(function (el) {
      if (el.tagName === "SPAN") {
        el.setAttribute("tabindex", "0");
        el.setAttribute("role", "button");
      }
      el.setAttribute("aria-haspopup", "menu");
    });
  }

  function buildItems(el) {
    var kind = el.getAttribute("data-pv-kind");
    var value = el.getAttribute("data-pv-value") || el.textContent.trim();
    var target = el.getAttribute("data-pv-target") || "";
    var p = "/p/" + pid();
    var v = encodeURIComponent(value);
    var t = encodeURIComponent(target);
    var items = [];
    // the element's own link (e.g. a drill-down) stays reachable as the
    // first menu item, so pivoting never removes the plain navigation
    var ownHref = el.getAttribute("data-pv-href");
    if (ownHref) {
      items.push({ label: el.getAttribute("data-pv-label") || "Open", href: ownHref });
    }
    if (kind === "ip") {
      items.push({ label: "Source-IP overview (all IPs)", href: p + "/explore?view=ips" });
      items.push({ label: "Correlate — every request from " + short(value), href: p + "/correlate?kind=ip&value=" + v });
    } else if (kind === "rule") {
      items.push({ label: "Cluster of rule " + value, href: p + "/cluster/" + v });
      items.push({ label: "Explore this rule (pivot)", href: p + "/explore?view=pivot&dim=rule_id&q=" + v });
    } else if (kind === "value") {
      items.push({ label: "Explore this value (pivot)", href: p + "/explore?view=pivot&dim=value&q=" + v });
      items.push({ label: "Correlate — every request carrying it", href: p + "/correlate?kind=value&value=" + v });
    } else if (kind === "uri") {
      items.push({ label: "Correlate — every request on this endpoint", href: p + "/correlate?kind=uri&value=" + v });
      items.push({ label: "Explore this endpoint (pivot)", href: p + "/explore?view=pivot&dim=uri&q=" + v });
    } else if (kind === "combo") {
      items.push({ label: "Correlate — this (endpoint, target) across ALL rules", href: p + "/correlate?kind=combo&value=" + v + "&target=" + t });
      items.push({ label: "Correlate — this endpoint only", href: p + "/correlate?kind=uri&value=" + v });
    } else if (kind === "target") {
      items.push({ label: "Explore this target (pivot)", href: p + "/explore?view=pivot&dim=target&q=" + v });
      items.push({ label: "Correlate — every request hitting it", href: p + "/correlate?kind=target&value=" + v });
    }
    items.push({ label: "Copy to clipboard", copy: value });
    return items;
  }

  function short(v) { return v.length > 40 ? v.slice(0, 37) + "…" : v; }

  function open(ev, el) {
    if (ev.type === "keydown") { ev.preventDefault(); }
    else { ev.preventDefault(); ev.stopPropagation(); }
    close();
    var items = buildItems(el);
    menu = document.createElement("div");
    menu.className = "pivot-menu";
    menu.setAttribute("role", "menu");
    items.forEach(function (it) {
      var b;
      if (it.copy !== undefined) {
        b = document.createElement("button");
        b.type = "button";
        b.textContent = it.label;
        b.addEventListener("click", function () {
          var v = it.copy;
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(v);
          } else {
            var ta = document.createElement("textarea");
            ta.value = v; document.body.appendChild(ta); ta.select();
            try { document.execCommand("copy"); } catch (e) {}
            ta.remove();
          }
          close();
        });
      } else {
        b = document.createElement("a");
        b.href = it.href;
        b.textContent = it.label;
        b.setAttribute("role", "menuitem");
        b.addEventListener("click", function () { close(); });
      }
      menu.appendChild(b);
    });
    document.body.appendChild(menu);
    // Pointer: place the menu at the cursor. Keyboard (no meaningful coords):
    // place it under the trigger element and move focus to its first item so
    // Tab continues inside the menu.
    var keyboard = ev.type === "keydown";
    var x = ev.clientX, y = ev.clientY;
    if (keyboard || (!x && !y)) {
      var tr = el.getBoundingClientRect();
      x = tr.left; y = tr.bottom + 4;
    }
    var r = menu.getBoundingClientRect();
    if (x + r.width > window.innerWidth - 8) x = window.innerWidth - r.width - 8;
    if (y + r.height > window.innerHeight - 8) y = window.innerHeight - r.height - 8;
    menu.style.left = Math.max(4, x) + "px";
    menu.style.top = Math.max(4, y) + "px";
    document.addEventListener("keydown", onKey, true);
    if (keyboard) {
      var first = menu.querySelector("a, button");
      if (first) first.focus();
      el.setAttribute("aria-expanded", "true");
      menu._trigger = el;
    }
  }
  var _close = close;
  close = function () {
    var trigger = menu && menu._trigger;
    _close();
    if (trigger) {
      trigger.removeAttribute("aria-expanded");
      if (trigger.focus) trigger.focus({ preventScroll: true });
    }
  };

  // Enter / Space opens the pivot menu from the keyboard
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    var el = ev.target.closest ? ev.target.closest("[data-pv-kind]") : null;
    if (el) open(ev, el);
  });
  // focusable values in swapped-in content (htmx in-place label swaps)
  document.addEventListener("DOMContentLoaded", function () { makeFocusable(document); });
  document.body.addEventListener("htmx:afterSwap", function () { makeFocusable(document); });

  document.addEventListener("click", function (ev) {
    var el = ev.target.closest ? ev.target.closest("[data-pv-kind]") : null;
    if (el) { open(ev, el); return; }
    if (menu && !(ev.target.closest && ev.target.closest(".pivot-menu"))) close();
  });
  document.addEventListener("contextmenu", function (ev) {
    var el = ev.target.closest ? ev.target.closest("[data-pv-kind]") : null;
    if (el) open(ev, el);
  });
})();

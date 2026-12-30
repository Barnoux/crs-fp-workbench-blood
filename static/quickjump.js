/* Quick jump (Ctrl+K / Cmd+K) — search rules, requests, and payload values
 * without leaving the keyboard.
 *
 * Progressive enhancement: the trigger button and overlay are rendered
 * hidden; this script reveals the button, so a no-JS browser never sees
 * dead controls. All result text goes in via textContent — log-controlled
 * values (URIs, payloads) never become markup.
 *
 * Requires <body data-pid="…"> (set by base.html when a project is open).
 */
(function () {
  var overlay = document.getElementById("fpwb-jump");
  var btn = document.getElementById("fpwb-jump-btn");
  if (!overlay || !btn) return;
  var input = document.getElementById("fpwb-jump-input");
  var results = document.getElementById("fpwb-jump-results");
  var pid = document.body.dataset.pid || "";
  var lastFocus = null;
  var timer = null;
  var seq = 0;

  btn.hidden = false;

  function path() { return "/p/" + pid; }

  function open() {
    lastFocus = document.activeElement;
    overlay.hidden = false;
    input.value = "";
    results.textContent = "";
    var s0 = document.getElementById("fpwb-jump-status");
    if (s0) s0.textContent = "";
    input.focus();
  }
  function close() {
    overlay.hidden = true;
    if (lastFocus && lastFocus.focus) lastFocus.focus();
  }

  function group(title) {
    var h = document.createElement("p");
    h.className = "jump-group";
    h.textContent = title;
    results.appendChild(h);
  }
  function item(href, text, hint) {
    var a = document.createElement("a");
    a.href = href;
    a.className = "jump-item";
    var main = document.createElement("span");
    main.className = "mono";
    main.textContent = text;
    a.appendChild(main);
    if (hint) {
      var s = document.createElement("span");
      s.className = "small";
      s.textContent = " " + hint;
      a.appendChild(s);
    }
    a.addEventListener("click", function () { close(); });
    results.appendChild(a);
  }

  function render(data) {
    results.textContent = "";
    var n = 0;
    if (data.rules && data.rules.length) {
      group("Rules");
      data.rules.forEach(function (r) {
        item(path() + "/cluster/" + encodeURIComponent(r.rule_id),
             String(r.rule_id), r.msg || "");
        n++;
      });
    }
    if (data.requests && data.requests.length) {
      group("Requests");
      data.requests.forEach(function (r) {
        item(path() + "/req/" + encodeURIComponent(r.unique_id),
             r.unique_id,
             (r.uri || "").slice(0, 80) +
             " · score " + (r.score_in === null || r.score_in === undefined ? "?" : r.score_in));
        n++;
      });
    }
    if (data.values && data.values.length) {
      group("Payload values");
      data.values.forEach(function (v) {
        item(path() + "/explore?view=pivot&dim=value&q=" + encodeURIComponent(v),
             v.length > 90 ? v.slice(0, 90) + "…" : v, "");
        n++;
      });
    }
    if (!n) {
      var p = document.createElement("p");
      p.className = "small";
      p.textContent = "No matches.";
      results.appendChild(p);
    }
    // Announce the result count to screen readers (the links are focusable
    // but their arrival is silent without this atomic status message).
    var st = document.getElementById("fpwb-jump-status");
    if (st) st.textContent = n ? n + (n === 1 ? " match" : " matches") : "No matches.";
  }

  function search() {
    var q = input.value.trim();
    if (q.length < 2) {
      results.textContent = "";
      var st = document.getElementById("fpwb-jump-status");
      if (st) st.textContent = "";
      return;
    }
    var mine = ++seq;
    fetch(path() + "/search?q=" + encodeURIComponent(q))
      .then(function (r) { return r.json(); })
      .then(function (data) { if (mine === seq) render(data); })
      .catch(function () { /* request failed: keep the previous results */ });
  }

  function items() {
    return Array.prototype.slice.call(results.querySelectorAll("a.jump-item"));
  }

  btn.addEventListener("click", open);
  input.addEventListener("input", function () {
    clearTimeout(timer);
    timer = setTimeout(search, 250);
  });
  overlay.addEventListener("click", function (ev) {
    if (ev.target === overlay) close();
  });

  document.addEventListener("keydown", function (ev) {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      if (overlay.hidden) open(); else close();
      return;
    }
    if (overlay.hidden) return;
    if (ev.key === "Escape") { ev.preventDefault(); close(); return; }
    if (ev.key === "Enter" && document.activeElement === input) {
      var first = items()[0];
      if (first) { ev.preventDefault(); first.click(); }
      return;
    }
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      var list = items();
      if (!list.length) return;
      ev.preventDefault();
      var i = list.indexOf(document.activeElement);
      var next = ev.key === "ArrowDown"
        ? (i < 0 ? 0 : Math.min(i + 1, list.length - 1))
        : (i <= 0 ? -1 : i - 1);
      if (next < 0) input.focus(); else list[next].focus();
      return;
    }
    if (ev.key === "Tab") {
      // keep focus inside the dialog while it is open
      var f = [input].concat(items());
      var idx = f.indexOf(document.activeElement);
      if (idx < 0) return;
      ev.preventDefault();
      var to = (idx + (ev.shiftKey ? -1 : 1) + f.length) % f.length;
      f[to].focus();
    }
  });
})();

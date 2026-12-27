/* Drag & drop project creation on the home page.
 *
 * The dropzone collects any number of log files (the server detects the
 * format per file and merges them). Submit goes through fetch so the answer
 * can be handled without a full reload: a 303 redirect lands on the new
 * project page, a 200 (multi-app Caddy picker) or an error (400/422) is
 * swapped into <main> in place. The <noscript> form next to the zone is the
 * no-JS fallback and posts the same fields the old way.
 */
(function () {
  var zone = document.getElementById("dropzone");
  if (!zone) return;
  var input = document.getElementById("dz-input");
  var chips = document.getElementById("dz-chips");
  var form = document.getElementById("dz-form");
  var btn = document.getElementById("dz-submit");
  var files = [];

  function human(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
    return (n / 1073741824).toFixed(1) + " GB";
  }

  function render() {
    chips.innerHTML = "";
    files.forEach(function (f, i) {
      var chip = document.createElement("span");
      chip.className = "dz-chip";
      var label = document.createElement("span");
      label.textContent = f.name + " (" + human(f.size) + ")";
      var x = document.createElement("button");
      x.type = "button";
      x.className = "dz-x";
      x.textContent = "×";
      x.setAttribute("aria-label", "Remove " + f.name);
      x.addEventListener("click", function (ev) {
        ev.stopPropagation();          // don't reopen the file dialog
        files.splice(i, 1);
        render();
      });
      chip.appendChild(label);
      chip.appendChild(x);
      chips.appendChild(chip);
    });
    btn.disabled = files.length === 0;
  }

  function addFiles(list) {
    Array.prototype.forEach.call(list, function (f) {
      var dup = files.some(function (g) { return g.name === f.name && g.size === f.size; });
      if (!dup) files.push(f);
    });
    render();
  }

  zone.addEventListener("click", function () { input.click(); });
  zone.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); input.click(); }
  });
  input.addEventListener("change", function () {
    addFiles(input.files);
    input.value = "";                  // same file can be picked again after removal
  });

  ["dragenter", "dragover"].forEach(function (ev) {
    zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.add("over"); });
  });
  ["dragleave", "drop"].forEach(function (ev) {
    zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.remove("over"); });
  });
  zone.addEventListener("drop", function (e) {
    if (e.dataTransfer && e.dataTransfer.files) addFiles(e.dataTransfer.files);
  });
  // a drop outside the zone must not make the browser open/navigate to the file
  ["dragover", "drop"].forEach(function (ev) {
    window.addEventListener(ev, function (e) { e.preventDefault(); });
  });

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    if (!files.length) return;
    var fd = new FormData();
    fd.append("name", form.elements.name.value);
    files.forEach(function (f) { fd.append("access_log", f, f.name); });
    btn.disabled = true;
    btn.textContent = "Ingesting…";
    fetch(form.action, { method: "POST", body: fd })
      .then(function (r) {
        if (r.redirected) { window.location.href = r.url; return; }
        return r.text().then(function (html) {
          var doc = new DOMParser().parseFromString(html, "text/html");
          var src = doc.querySelector("main") || doc.body;
          var main = document.querySelector("main");
          main.innerHTML = src.innerHTML;
          if (doc.title) document.title = doc.title;
          // Keyboard continuity: the swapped-in content (e.g. the Caddy
          // app picker) receives focus so Tab continues inside it — the
          // same contract as the htmx focus keeper in base.html.
          main.setAttribute("tabindex", "-1");
          main.focus({ preventScroll: true });
          btn.disabled = files.length === 0;
          btn.textContent = "Ingest & verify";
        });
      })
      .catch(function () {
        var main = document.querySelector("main");
        main.insertAdjacentHTML("afterbegin",
          '<p class="riskbox" role="alert">Upload failed (network error) — nothing was created. ' +
          'Try again.</p>');
        btn.disabled = files.length === 0;
        btn.textContent = "Ingest & verify";
      });
  });

  render();
})();

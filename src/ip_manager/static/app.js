// Progressive enhancement only: every page works without this file.
(function () {
  "use strict";
  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };
  var csrf = ($('meta[name="csrf-token"]') || {}).content;
  var ICON = { alert: "M12 4l9 16H3zM12 10v4M12 17h.01", info: "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18zM12 11v5M12 8h.01" };

  function icon(name) {
    return '<svg class="icon icon-sm" viewBox="0 0 24 24" aria-hidden="true"><path d="' + ICON[name] + '"/></svg>';
  }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; });
  }

  // Appearance
  var themeSel = $("[data-theme-select]");
  if (themeSel) {
    themeSel.value = localStorage.getItem("ipm-theme") || "";
    themeSel.addEventListener("change", function () {
      if (themeSel.value) localStorage.setItem("ipm-theme", themeSel.value);
      else localStorage.removeItem("ipm-theme");
      if (themeSel.value) document.documentElement.dataset.theme = themeSel.value;
      else delete document.documentElement.dataset.theme;
    });
  }

  // "/" focuses the search field
  document.addEventListener("keydown", function (e) {
    var t = e.target.tagName;
    if (e.key === "/" && t !== "INPUT" && t !== "TEXTAREA" && t !== "SELECT" && $("[data-slash]")) {
      e.preventDefault();
      $("[data-slash]").focus();
    }
    if (e.key === "Escape" && $(".drawer .btn-icon[aria-label=Close]") && !$(".modal")) {
      location.href = $(".drawer .btn-icon[aria-label=Close]").href;
    }
  });

  $$("[data-autosubmit]").forEach(function (el) {
    el.addEventListener("change", function () { el.form.submit(); });
  });

  // Toasts
  $$(".toast").forEach(function (t) {
    var close = function () { t.classList.add("is-gone"); setTimeout(function () { t.remove(); }, 250); };
    $("[data-dismiss]", t).addEventListener("click", close);
    if (!t.classList.contains("is-error")) setTimeout(close, 6000);
  });

  // Confirm dialog for destructive buttons
  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-confirm]");
    if (!btn || btn.dataset.confirmed) return;
    e.preventDefault();
    var scrim = document.createElement("div");
    scrim.className = "scrim";
    var box = document.createElement("div");
    box.className = "modal";
    box.setAttribute("role", "alertdialog");
    box.setAttribute("aria-modal", "true");
    box.innerHTML = '<h2></h2><div class="modal-actions"><button class="btn" type="button">Cancel</button>' +
      '<button class="btn btn-danger" type="button"></button></div>';
    $("h2", box).textContent = btn.dataset.confirm;
    $(".btn-danger", box).textContent = btn.textContent.trim() || "Delete";
    var done = function () { scrim.remove(); box.remove(); btn.focus(); };
    scrim.addEventListener("click", done);
    $(".btn", box).addEventListener("click", done);
    box.addEventListener("keydown", function (k) { if (k.key === "Escape") done(); });
    $(".btn-danger", box).addEventListener("click", function () {
      btn.dataset.confirmed = "1";
      done();
      btn.click();
    });
    document.body.append(scrim, box);
    $(".btn-danger", box).focus();
  });

  // Bulk selection in the hosts table
  var all = $("[data-select-all]");
  if (all) {
    var boxes = $$('input[name="ids"]');
    var bar = $(".bulkbar");
    var update = function () {
      var n = boxes.filter(function (b) { return b.checked; }).length;
      boxes.forEach(function (b) { b.closest("tr").setAttribute("aria-selected", b.checked ? "true" : "false"); });
      all.checked = n > 0 && n === boxes.length;
      all.indeterminate = n > 0 && n < boxes.length;
      if (bar) { bar.hidden = n === 0; $("[data-count]", bar).textContent = n; }
    };
    all.addEventListener("change", function () { boxes.forEach(function (b) { b.checked = all.checked; }); update(); });
    boxes.forEach(function (b) { b.addEventListener("change", update); });
  }

  // Forms that take a while (apply to the router): show progress, keep the clicked button's value
  $$("form[data-busy]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      var b = e.submitter;
      if (b && b.name) {
        var h = document.createElement("input");
        h.type = "hidden"; h.name = b.name; h.value = b.value;
        form.append(h);
      }
      if (b) b.innerHTML = '<i class="spinner"></i>' + (b.value === "apply" ? "Applying" : "Working");
      $$("button", form).forEach(function (x) { x.disabled = true; });
    });
  });

  // "Use …" links under a field fill in the suggested value (the host form handles its own)
  document.addEventListener("click", function (e) {
    var a = e.target.closest("[data-fix]");
    if (!a || a.closest("[data-host-form]")) return;
    e.preventDefault();
    var f = a.closest("form");
    if (f && f.elements[a.dataset.fix]) f.elements[a.dataset.fix].value = a.dataset.value;
  });

  // Traffic charts: a crosshair and one readout for the point under the pointer.
  // data-points holds [time, download, upload, download y %, upload y %] per point.
  $$(".chart[data-points]").forEach(function (fig) {
    var pts = JSON.parse(fig.dataset.points), plot = $(".chart-plot", fig), last = pts.length - 1;
    if (last < 1) return;
    var cross = document.createElement("div"), down = document.createElement("i"), up = document.createElement("i");
    cross.className = "chart-cross";
    down.className = "chart-dot";
    up.className = "chart-dot is-up";
    cross.innerHTML = '<div class="chart-tip"><time></time><div><i class="key key-down"></i><b></b> down</div>' +
      '<div><i class="key key-up"></i><b></b> up</div></div>';
    var parts = [cross, down, up], b = $$("b", cross);
    plot.addEventListener("pointermove", function (e) {
      var r = plot.getBoundingClientRect();
      var i = Math.max(0, Math.min(last, Math.round((e.clientX - r.left) / r.width * last)));
      var p = pts[i], left = (i / last * 100) + "%";
      cross.style.left = down.style.left = up.style.left = left;
      down.style.top = p[3] + "%";
      up.style.top = p[4] + "%";
      $("time", cross).textContent = p[0];
      b[0].textContent = p[1];
      b[1].textContent = p[2];
      $(".chart-tip", cross).classList.toggle("is-left", i > last / 2);
      parts.forEach(function (el) { if (!el.parentNode) plot.appendChild(el); });
    });
    plot.addEventListener("pointerleave", function () { parts.forEach(function (el) { el.remove(); }); });
  });

  // Subnet form: only the IPv6 fields the chosen mode uses
  var v6mode = $("[data-v6-mode]");
  if (v6mode) {
    var showV6 = function () {
      $$("[data-v6]").forEach(function (el) { el.hidden = el.dataset.v6.split(" ").indexOf(v6mode.value) < 0; });
    };
    v6mode.addEventListener("change", showV6);
    showV6();
  }

  // Router settings: only the fields of the chosen transport
  var transport = $("[data-transport]");
  if (transport) {
    var showTransport = function () {
      $$("[data-for-transport]").forEach(function (el) { el.hidden = el.dataset.forTransport !== transport.value; });
    };
    transport.addEventListener("change", showTransport);
    showTransport();
  }

  // Host form: next free IP and inline validation
  var form = $("[data-host-form]");
  if (!form) return;
  var touched = {};
  var submit = $("[data-submit-label]", form);
  var subnet = form.elements.subnet_id, ip = form.elements.ip;
  var timer = null;

  function nextFree(after) {
    if (!subnet.value) return;
    var url = form.dataset.next.replace("/0/", "/" + encodeURIComponent(subnet.value) + "/");
    var q = [];
    if (after) q.push("after=" + encodeURIComponent(after));
    if (form.elements.id) q.push("exclude=" + encodeURIComponent(form.elements.id.value));
    fetch(url + (q.length ? "?" + q.join("&") : ""), { credentials: "same-origin" })
      .then(function (r) { return r.json(); })
      .then(function (d) { if (d.ip) { ip.value = d.ip; touched.ip = true; check(); } });
  }

  function render(problems) {
    $$(".field-problems", form).forEach(function (el) { el.innerHTML = ""; });
    $$("[aria-invalid]", form).forEach(function (el) { el.removeAttribute("aria-invalid"); });
    var shown = 0;
    problems.forEach(function (p) {
      if (!touched[p.field]) return;
      var slot = $('.field-problems[data-for="' + p.field + '"]', form);
      if (!slot) return;
      var fix = p.fix_value ? ' <a href="#" data-fix="' + esc(p.field) + '" data-value="' + esc(p.fix_value) + '">' + esc(p.fix_label) + "</a>" : "";
      slot.insertAdjacentHTML("beforeend", '<span class="' + (p.warning ? "warn-text" : "error-text") + '">' +
        icon(p.warning ? "info" : "alert") + "<span>" + esc(p.message) + fix + "</span></span>");
      if (!p.warning) {
        shown++;
        var input = form.elements[p.field];
        if (input && input.setAttribute) input.setAttribute("aria-invalid", "true");
      }
    });
    var errors = problems.filter(function (p) { return !p.warning; }).length;
    submit.textContent = shown ? "Fix " + shown + " problem" + (shown > 1 ? "s" : "") : submit.dataset.submitLabel;
    submit.setAttribute("aria-disabled", errors ? "true" : "false");
  }

  function check() {
    clearTimeout(timer);
    timer = setTimeout(function () {
      var body = new FormData(form);
      fetch(form.dataset.check, { method: "POST", body: body, credentials: "same-origin", headers: { "X-CSRF-Token": csrf } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) { if (d) render(d.problems); });
    }, 250);
  }

  function macHint() {
    var opt = $("[data-mac-opt]", form);
    opt.textContent = form.elements.type.value === "reservation" ? "required for a reservation" : "optional for static";
    $$("[data-for-type]", form).forEach(function (el) { el.hidden = el.dataset.forType !== form.elements.type.value; });
  }

  form.addEventListener("input", function (e) { if (e.target.name) { touched[e.target.name] = true; check(); } });
  form.addEventListener("change", function (e) {
    if (e.target.name) touched[e.target.name] = true;
    if (e.target === subnet) nextFree();
    if (e.target.name === "type") { macHint(); touched.mac = touched.mac || !!form.elements.mac.value; }
    check();
  });
  $("[data-next-free]", form).addEventListener("click", function () { nextFree(ip.value); });
  form.addEventListener("click", function (e) {
    var a = e.target.closest("[data-fix]");
    if (!a) return;
    e.preventDefault();
    form.elements[a.dataset.fix].value = a.dataset.value;
    touched[a.dataset.fix] = true;
    check();
  });
  form.addEventListener("submit", function (e) {
    if (submit.getAttribute("aria-disabled") === "true") {
      e.preventDefault();
      $$("[name]", form).forEach(function (el) { touched[el.name] = true; });
      check();
    }
  });
  macHint();
  // Server-side errors are already shown; mark those fields so live checks keep them visible.
  $$(".field-problems", form).forEach(function (el) { if (el.children.length) touched[el.dataset.for] = true; });
})();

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

  // Router settings: only the fields of the chosen router type and, for OpenWrt, transport
  var adapter = $("[data-adapter]"), transport = $("[data-transport]");
  if (adapter && transport) {
    var showRouter = function () {
      $$("[data-for-adapter]").forEach(function (el) { el.hidden = el.dataset.forAdapter.split(" ").indexOf(adapter.value) < 0; });
      $$("[data-for-transport]").forEach(function (el) {
        el.hidden = adapter.value !== "openwrt" || el.dataset.forTransport !== transport.value;
      });
    };
    adapter.addEventListener("change", showRouter);
    transport.addEventListener("change", showRouter);
    showRouter();
  }

  // DNS server settings: only the fields of the chosen type
  var dnsType = $("[data-dns-adapter]");
  if (dnsType) {
    var showDns = function () {
      $$("[data-for-dns]").forEach(function (el) { el.hidden = el.dataset.forDns !== dnsType.value; });
    };
    dnsType.addEventListener("change", showDns);
    showDns();
  }

  // Labels: the selected hosts' labels, Print, and a PNG of a page at 300 dpi drawn from its SVG
  $$("[data-labels]").forEach(function (b) {
    b.addEventListener("click", function () {
      var ids = $$('input[name="ids"]:checked').map(function (x) { return x.value; });
      location.href = b.dataset.labels + "?ids=" + ids.join(",");
    });
  });
  $$("[data-print]").forEach(function (b) {
    b.hidden = false;
    b.addEventListener("click", function () { window.print(); });
  });
  $$("[data-png]").forEach(function (b) {
    b.hidden = false;
    b.addEventListener("click", function () {
      var svg = $("svg", b.closest("figure")).cloneNode(true), vb = svg.viewBox.baseVal;
      var w = Math.round(vb.width / 25.4 * 300), h = Math.round(vb.height / 25.4 * 300), img = new Image();
      $$(".label-cell", svg).forEach(function (c) { c.remove(); });
      svg.setAttribute("width", w);
      svg.setAttribute("height", h);
      img.onload = function () {
        var c = document.createElement("canvas");
        c.width = w;
        c.height = h;
        c.getContext("2d").drawImage(img, 0, 0, w, h);
        c.toBlob(function (blob) {
          var a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = b.dataset.png + ".png";
          document.body.append(a);
          a.click();
          a.remove();
          setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
        }, "image/png");
      };
      img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(new XMLSerializer().serializeToString(svg));
    });
  });

  // Network map: drag to move; wheel, pinch, the buttons or + − 0 to zoom. Without this it just scrolls.
  // The viewBox always has the box's aspect ratio, so one map unit is s pixels and (ox, oy) is the top left.
  $$("[data-topo]").forEach(function (box) {
    var svg = $(".topo-svg", box), vb = svg.viewBox.baseVal;
    var full = { x: vb.x, y: vb.y, w: vb.width, h: vb.height }, s = 1, ox = full.x, oy = full.y;
    var pts = {}, moved = false, whole = false; // whole: showing all of the map, until it is moved or zoomed
    box.classList.add("is-live");
    svg.setAttribute("width", "100%");
    svg.setAttribute("height", "100%");
    $("[data-topo-tools]", box).hidden = false;
    var rect = function () { return box.getBoundingClientRect(); };
    var fitScale = function () { var r = rect(); return Math.min(1, r.width / full.w, r.height / full.h); };
    var draw = function () {
      var r = rect();
      whole = false;
      svg.setAttribute("viewBox", [ox, oy, r.width / s, r.height / s].join(" "));
    };
    var fit = function () {
      var r = rect();
      s = fitScale();
      ox = full.x - (r.width / s - full.w) / 2;
      oy = full.y - (r.height / s - full.h) / 2;
      draw();
      whole = true;
    };
    var zoom = function (f, px, py) { // px, py: the point that stays put, in pixels from the box's top left
      var r = rect();
      if (px === undefined) { px = r.width / 2; py = r.height / 2; }
      var ns = Math.max(Math.min(fitScale(), 0.25), Math.min(3, s * f));
      ox += px / s - px / ns;
      oy += py / s - py / ns;
      s = ns;
      draw();
    };
    fit();

    box.addEventListener("wheel", function (e) {
      e.preventDefault();
      var r = rect(), d = e.deltaY * (e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? r.height : 1);
      zoom(Math.exp(-d * 0.0015), e.clientX - r.left, e.clientY - r.top);
    }, { passive: false });
    box.addEventListener("pointerdown", function (e) {
      if (e.button !== 0 || e.target.closest("[data-topo-tools]")) return;
      pts[e.pointerId] = { x: e.clientX, y: e.clientY };
      moved = false;
    });
    box.addEventListener("pointermove", function (e) {
      var p = pts[e.pointerId], ids = Object.keys(pts);
      if (!p) return;
      if (ids.length === 2) { // pinch: zoom by how much the two fingers moved apart, around their middle
        var o = pts[ids[0] === String(e.pointerId) ? ids[1] : ids[0]], r = rect();
        var before = Math.hypot(p.x - o.x, p.y - o.y), after = Math.hypot(e.clientX - o.x, e.clientY - o.y);
        if (before > 0) zoom(after / before, (e.clientX + o.x) / 2 - r.left, (e.clientY + o.y) / 2 - r.top);
        moved = true;
      } else {
        var dx = e.clientX - p.x, dy = e.clientY - p.y;
        if (!moved && Math.abs(dx) + Math.abs(dy) < 5) return; // still a click
        if (!moved) { moved = true; box.setPointerCapture(e.pointerId); box.classList.add("is-dragging"); }
        ox -= dx / s;
        oy -= dy / s;
        draw();
      }
      p.x = e.clientX;
      p.y = e.clientY;
    });
    var up = function (e) { delete pts[e.pointerId]; box.classList.remove("is-dragging"); };
    box.addEventListener("pointerup", up);
    box.addEventListener("pointercancel", up);
    box.addEventListener("click", function (e) { if (moved) { e.preventDefault(); e.stopPropagation(); } }, true);
    $$("[data-zoom]", box).forEach(function (b) {
      b.addEventListener("click", function () {
        if (b.dataset.zoom === "fit") fit(); else zoom(b.dataset.zoom === "in" ? 1.25 : 0.8);
      });
    });
    box.addEventListener("keydown", function (e) {
      var k = e.key, step = 60 / s;
      if (k === "+" || k === "=") zoom(1.25);
      else if (k === "-" || k === "_") zoom(0.8);
      else if (k === "0") fit();
      else if (k.indexOf("Arrow") === 0) {
        ox += k === "ArrowLeft" ? -step : k === "ArrowRight" ? step : 0;
        oy += k === "ArrowUp" ? -step : k === "ArrowDown" ? step : 0;
        draw();
      } else return;
      e.preventDefault();
    });
    // Tabbing to a node outside the view brings it to the middle, instead of scrolling the box.
    box.addEventListener("focusin", function (e) {
      var a = e.target.closest("a");
      if (!a) return;
      var r = rect(), n = a.getBoundingClientRect();
      if (n.left < r.left || n.right > r.right || n.top < r.top || n.bottom > r.bottom) {
        ox += (n.left + n.width / 2 - r.left - r.width / 2) / s;
        oy += (n.top + n.height / 2 - r.top - r.height / 2) / s;
        draw();
      }
    });
    box.addEventListener("scroll", function () { box.scrollTop = 0; box.scrollLeft = 0; });
    window.addEventListener("resize", function () { if (whole) fit(); else draw(); });
    var router = function () { return $(".topo-router", svg).transform.baseVal.getItem(0).matrix; };

    // Every traffic reading: load the page again and take over what changed. The same elements: only their
    // attributes and text, so the arrows keep moving and the focus stays. Others: the whole drawing.
    var refresh = function () {
      if (document.hidden) return;
      fetch(location.href).then(function (r) {
        if (r.redirected) location.reload(); // signed out
        return r.ok ? r.text() : "";
      }).then(function (html) {
        if (!html) return;
        var page = new DOMParser().parseFromString(html, "text/html"), next = $(".topo-svg", page);
        if (!next) { location.reload(); return; } // the last subnet is gone
        var b = next.viewBox.baseVal, x = router().e, y = router().f, olds = $$("*", svg), news = $$("*", next);
        full = { x: b.x, y: b.y, w: b.width, h: b.height };
        var same = olds.length === news.length && olds.every(function (o, i) {
          return o.tagName === news[i].tagName && o.dataset.live === news[i].dataset.live;
        });
        if (same) {
          olds.forEach(function (o, i) {
            Array.prototype.forEach.call(news[i].attributes, function (a) {
              if (o.getAttribute(a.name) !== a.value) o.setAttribute(a.name, a.value);
            });
            if (!o.children.length && o.textContent !== news[i].textContent) o.textContent = news[i].textContent;
          });
        } else svg.innerHTML = next.innerHTML;
        // The new layout may put every node elsewhere: still show all of it, or keep the router where it was.
        if (whole) fit();
        else { ox += router().e - x; oy += router().f - y; draw(); }
        var texts = $$("[data-topo-text]", page);
        $$("[data-topo-text]").forEach(function (t, i) {
          if (t.innerHTML !== texts[i].innerHTML && !t.contains(document.activeElement)) t.innerHTML = texts[i].innerHTML;
        });
      }).catch(function () {}); // the server is away: try again next time
    };
    if (box.dataset.refresh) {
      setInterval(refresh, box.dataset.refresh * 1000);
      document.addEventListener("visibilitychange", refresh);
    }
  });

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

// The filters of the Detection page. They hide what does not fit, in this browser alone. The choice stands in the address, so that it can be shared.
(function () {
  var form = document.querySelector("form.filters"), found = form.querySelector(".found"), clear = form.querySelector("button");
  var names = ["q", "feature", "technique", "log"], list = function (at, what) { return Array.prototype.slice.call(at.querySelectorAll(what)); };
  function said(at) {    // what a rule or a row says, without the labels that every rule has
    return (at.tagName === "TR" ? [at] : list(at, ".kind, h4, h4 + p, dd, pre")).map(function (part) { return part.textContent; }).join(" ").toLowerCase();
  }
  var short = list(document, ".rule-table tbody tr"), blocks = list(document, "details.covered").map(function (block) {
    return { at: block, id: block.id, features: block.dataset.features.split(" "), name: block.querySelector("h3").textContent.toLowerCase(), total: block.querySelector("summary span"),
      units: list(block, "[data-log]").map(function (at) { return { at: at, log: at.dataset.log, text: said(at) }; }) };
  });
  function many(n, word) { return n + " " + word + (n === 1 ? "" : "s"); }
  function sum(rules, rows) { return [rules && many(rules, "rule"), rows && many(rows, "artifact")].filter(Boolean).join(", "); }
  var choices = {};
  names.slice(1).forEach(function (name) {
    choices[name] = list(form.elements[name], "option");
  });

  // A list offers only what the other lists leave open. The feature stands above the technique, so a chosen technique does not narrow it.
  function offer(name, open) {
    var box = form.elements[name], value = box.value;
    box.replaceChildren.apply(box, choices[name].filter(function (option) { return !option.value || option.value === value || open[option.value]; }));
    box.value = value;
  }

  function show(event) {
    var want = {}, words, rules = 0, rows = 0, open = { feature: {}, technique: {}, log: {} };
    names.forEach(function (name) { want[name] = form.elements[name].value; });
    if (event && event.target.name === "feature" && want.technique) {    // another feature: a technique that it does not have is let go
      var held = blocks.filter(function (block) { return block.id === want.technique; })[0];
      if (want.feature && held.features.indexOf(want.feature) < 0) { form.elements.technique.value = want.technique = ""; }
    }
    words = want.q.toLowerCase().split(/\s+/).filter(Boolean);
    var active = names.some(function (name) { return want[name].trim(); }), hits = {};
    blocks.forEach(function (block) {
      var feature = !want.feature || block.features.indexOf(want.feature) >= 0, technique = !want.technique || block.id === want.technique, any = false, log = false, own = [0, 0];
      block.units.forEach(function (unit) {
        var logs = !want.log || unit.log === want.log;
        var fits = feature && technique && logs && words.every(function (word) { return unit.text.indexOf(word) >= 0 || block.name.indexOf(word) >= 0; });
        unit.at.hidden = !fits;
        any = any || fits;
        log = log || logs;
        if (feature && technique) { open.log[unit.log] = true; }
        if (fits) { own[unit.at.tagName === "TR" ? 1 : 0] += 1; }
        if (fits && unit.at.dataset.rule) { hits[unit.at.dataset.rule] = true; }
      });
      if (feature && log) { open.technique[block.id] = true; }
      if (log) { block.features.forEach(function (key) { open.feature[key] = true; }); }
      rows += own[1];
      block.total.textContent = sum(own[0], own[1]);
      block.at.hidden = !any;
      if (event) { block.at.open = active && any; }
      list(block.at, "table").forEach(function (table) {
        var place = null, seen = false;
        list(table, "tbody tr").forEach(function (row) {
          if (row.className === "place") { place = row; row.hidden = true; } else if (!row.hidden) { seen = true; if (place) { place.hidden = false; } }
        });
        table.hidden = !seen;
      });
    });
    short.forEach(function (row) {
      var id = row.querySelector("a").getAttribute("href").slice(1);
      row.hidden = !hits[id];
      rules += row.hidden ? 0 : 1;
    });
    var section = document.querySelector(".all-rules");
    if (section) { section.hidden = !rules; }
    document.querySelector(".all-covered").hidden = !rules && !rows;
    offer("feature", open.feature); offer("technique", open.technique); offer("log", open.log);
    found.textContent = sum(rules, rows) || "Nothing matches these filters.";
    clear.hidden = !active;
    if (event && !event.keep) {
      var query = names.filter(function (name) { return want[name].trim(); }).map(function (name) { return name + "=" + encodeURIComponent(want[name]); }).join("&");
      history.replaceState(null, "", location.pathname + (query ? "?" + query : ""));
      last = location.search;
    }
  }

  // A link to a technique or a rule opens the part that holds it. A rule of two techniques may stand hidden under one of them.
  function reach() {
    var at = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (at && at.closest("[hidden]")) {
      var same = at.dataset.rule && list(document, "li[data-rule]").filter(function (rule) { return rule.dataset.rule === at.dataset.rule && !rule.closest("[hidden]"); })[0];
      if (same) { at = same; } else { names.forEach(function (name) { form.elements[name].value = ""; }); show({ target: form, keep: true }); }
    }
    var block = at && at.closest("details.covered");
    if (block) { block.open = true; at.scrollIntoView(); }
  }

  // The form as the address says.
  function read() {
    var asked = new URLSearchParams(location.search), given = false;
    names.forEach(function (name) {
      var value = asked.get(name) || "", fits = name === "q" || choices[name].some(function (option) { return option.value === value; });
      if (name !== "q") { form.elements[name].replaceChildren.apply(form.elements[name], choices[name]); }
      form.elements[name].value = fits ? value : "";
      given = given || Boolean(value && fits);
    });
    return given;
  }

  var given = read(), last = location.search;
  form.hidden = false;
  show(given ? { target: form, keep: true } : null);
  window.addEventListener("popstate", function () { if (location.search !== last) { last = location.search; read(); show({ target: form, keep: true }); } });
  form.addEventListener("input", show);
  form.addEventListener("submit", function (event) { event.preventDefault(); });
  form.addEventListener("reset", function () { setTimeout(function () { show({ target: form }); form.elements.q.focus(); }); });
  window.addEventListener("hashchange", reach);
  reach();
})();

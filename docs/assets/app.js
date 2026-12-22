"use strict";
(function () {
  const form = document.querySelector(".finder");
  const box = document.getElementById("q");
  const count = document.getElementById("count");
  const clear = document.getElementById("clear");
  const empty = document.getElementById("empty");
  const chips = Array.from(form.querySelectorAll("button[data-kind]"));
  const entries = Array.from(document.querySelectorAll(".entry"));
  form.hidden = false;

  // Defanged addresses are stored with plain dots, so both ways of typing them match.
  const words = () => box.value.toLowerCase().replaceAll("[.]", ".").split(/\s+/).filter(Boolean);
  const picked = (kind) => chips.filter((c) => c.dataset.kind === kind && c.getAttribute("aria-pressed") === "true").map((c) => c.dataset.value);

  function apply() {
    const query = words();
    const stage = picked("stage");
    const feature = picked("feature");
    let shown = 0;
    for (const entry of entries) {
      const has = (kind, wanted) => !wanted.length || wanted.some((v) => entry.dataset[kind].split(" ").includes(v));
      const ok = has("stage", stage) && has("feature", feature) && query.every((w) => entry.dataset.text.includes(w));
      entry.hidden = !ok;
      if (ok) shown += 1;
    }
    const active = query.length || stage.length || feature.length;
    count.textContent = active ? shown + " of " + entries.length + " techniques" : entries.length + " techniques";
    clear.hidden = !active;
    empty.hidden = shown > 0;
    const state = new URLSearchParams();
    if (box.value.trim()) state.set("q", box.value.trim());
    if (stage.length) state.set("stage", stage.join(","));
    if (feature.length) state.set("feature", feature.join(","));
    const hash = state.toString();
    history.replaceState(null, "", hash ? "#" + hash : location.pathname + location.search);
  }

  function restore() {
    if (location.hash === "#main") return;
    const state = new URLSearchParams(location.hash.slice(1));
    box.value = state.get("q") || "";
    for (const chip of chips) {
      const on = (state.get(chip.dataset.kind) || "").split(",").includes(chip.dataset.value);
      chip.setAttribute("aria-pressed", String(on));
    }
    apply();
  }

  form.addEventListener("submit", (event) => event.preventDefault());
  box.addEventListener("input", apply);
  for (const chip of chips) {
    chip.addEventListener("click", () => {
      chip.setAttribute("aria-pressed", String(chip.getAttribute("aria-pressed") !== "true"));
      apply();
    });
  }
  clear.addEventListener("click", () => {
    box.value = "";
    chips.forEach((c) => c.setAttribute("aria-pressed", "false"));
    apply();
    box.focus();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "/" && !event.metaKey && !event.ctrlKey && !event.altKey && document.activeElement !== box) {
      event.preventDefault();
      box.focus();
    }
  });
  window.addEventListener("hashchange", restore);
  restore();
})();

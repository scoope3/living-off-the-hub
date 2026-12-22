"use strict";
(function () {
  const form = document.querySelector(".finder");
  const box = document.getElementById("q");
  const type = document.getElementById("type");
  const from = document.getElementById("case");
  const count = document.getElementById("count");
  const more = document.getElementById("more");
  const rows = Array.from(document.querySelectorAll("#rows tr"));
  const STEP = 100;
  let limit = STEP;
  form.hidden = false;
  function apply() {
    const query = box.value.toLowerCase().replaceAll("[.]", ".").replaceAll("hxxp", "http").split(/\s+/).filter(Boolean);
    let hits = 0;
    for (const row of rows) {
      const ok = (!type.value || row.dataset.type === type.value) && (!from.value || row.dataset.case === from.value) &&
        query.every((w) => row.dataset.text.includes(w));
      if (ok) hits += 1;
      row.hidden = !ok || hits > limit;
    }
    count.textContent = hits + (hits === 1 ? " indicator" : " indicators");
    more.hidden = hits <= limit;
  }
  const again = () => { limit = STEP; apply(); };
  form.addEventListener("submit", (event) => event.preventDefault());
  box.addEventListener("input", again);
  type.addEventListener("change", again);
  from.addEventListener("change", again);
  more.addEventListener("click", () => { limit += STEP; apply(); });
  for (const button of document.querySelectorAll("button[data-copy]")) {
    button.hidden = false;
    button.addEventListener("click", async () => {
      await navigator.clipboard.writeText(button.dataset.copy);
      button.textContent = "Copied";
      setTimeout(() => { button.textContent = "Copy address"; }, 1500);
    });
  }
  apply();
})();

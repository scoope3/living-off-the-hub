// The button for light and dark mode. The choice stays in this browser and is sent nowhere.
(function () {
  var root = document.documentElement, theme = "dark";
  try { theme = localStorage.getItem("theme") === "light" ? "light" : "dark"; } catch (error) { /* storage is off */ }
  root.dataset.theme = theme;
  document.addEventListener("DOMContentLoaded", function () {
    var button = document.querySelector("button.theme");
    function label() { button.textContent = theme === "dark" ? "Light mode" : "Dark mode"; }
    label();
    button.hidden = false;
    button.addEventListener("click", function () {
      theme = theme === "dark" ? "light" : "dark";
      root.dataset.theme = theme;
      label();
      try { localStorage.setItem("theme", theme); } catch (error) { /* storage is off */ }
    });
  });
})();

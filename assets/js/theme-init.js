// Apply the persisted theme before first paint (avoids a flash of the
// wrong theme); on a first visit, follow the OS color-scheme preference.
(function () {
  try {
    var t = localStorage.getItem("iplists-theme");
    if (t !== "light" && t !== "dark") {
      t = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    }
    document.documentElement.setAttribute("data-theme", t);
    var tc = document.getElementById("meta-theme-color");
    if (tc) tc.setAttribute("content", t === "light" ? "#f6f8fa" : "#0d1117");
  } catch (e) { /* storage unavailable: keep the default dark theme */ }
})();

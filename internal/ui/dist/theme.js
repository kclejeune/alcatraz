(function () {
  try {
    var pref = localStorage.getItem("alcatraz-theme") || "system";
    var dark =
      pref === "dark" ||
      (pref === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", dark);
  } catch {
    // Ignore storage access errors (e.g. restricted browsing modes).
  }
})();

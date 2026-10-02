// Applies a saved light/dark choice before first paint. Without one, the CSS
// follows the system setting.
(function () {
  try {
    var saved = localStorage.getItem('aegis-theme');
    if (saved === 'light' || saved === 'dark') document.documentElement.setAttribute('data-theme', saved);
  } catch (e) { /* storage blocked: follow the system setting */ }
})();

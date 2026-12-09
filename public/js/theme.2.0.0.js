// Applies the saved theme before first paint to avoid a flash. Only the theme name is stored.
(function () {
  try {
    var t = localStorage.getItem('2fa-toolkit-theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) { /* storage unavailable: follow the system theme */ }
})();

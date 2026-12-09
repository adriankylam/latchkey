// Kept as a tiny external file because the Content Security Policy forbids
// inline scripts. (The theme is applied by shared/mini.*.js.)

// If the app module fails to load (for example a stale cached file after an
// update), say so instead of leaving a page whose buttons silently do nothing.
window.addEventListener('load', () => {
  setTimeout(() => {
    if (document.documentElement.dataset.ready !== 'true') {
      const banner = document.getElementById('load-error');
      if (banner) banner.hidden = false;
    }
  }, 3000);
});

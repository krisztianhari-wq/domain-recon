// AI Recon: első látogatáskor sötét téma (a futurisztikus megjelenés alapja); a felhasználó választása
// (localStorage "theme") mindig elsőbbséget élvez. A theme.js után fut, renderelés előtt.
(function () {
  var t = null;
  try { t = localStorage.getItem("theme"); } catch (e) { /* privát mód */ }
  if (!t) document.documentElement.dataset.theme = "dark";
})();

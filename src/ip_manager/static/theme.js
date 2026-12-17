// Applies the theme chosen under Settings > Appearance before the page paints.
(function () {
  var t = localStorage.getItem("ipm-theme");
  if (t) document.documentElement.dataset.theme = t;
})();

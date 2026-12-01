// GitHub Pages can't send X-Frame-Options or frame-ancestors: refuse to render inside a frame.
if (window.top !== window.self) {
  document.documentElement.style.display = "none";
  try { window.top.location = window.self.location.href; } catch (e) { /* cross-origin: stay hidden */ }
}

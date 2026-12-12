/* ==========================================================================
   WEBX TEST AI — deferred 3D loader
   The login screen must stay light. Three.js, GSAP and the scene module are
   fetched only after the hero viewport becomes visible. Injected scripts are
   same-origin URLs, so the strict `script-src 'self'` CSP still applies.
   ========================================================================== */
(function () {
  'use strict';

  var current = document.currentScript;
  var version = (current && current.getAttribute('data-version')) || '2.2.0-logo';
  var started = false;

  function asset(name) {
    return name + '?v=' + version;
  }

  function loadScript(src, done) {
    var script = document.createElement('script');
    script.src = src;
    script.async = false;
    script.onload = done;
    script.onerror = done;
    document.head.appendChild(script);
  }

  function stageVisible(stage) {
    if (document.body.classList.contains('booting')) return false;
    var view = stage.closest('[data-view]');
    if (view && view.hidden) return false;
    return stage.getClientRects().length > 0;
  }

  function loadScene() {
    if (started) return;
    var stage = document.getElementById('webx-3d-stage');
    if (!stage || !stageVisible(stage)) return;
    started = true;

    loadScript(asset('vendor/gsap/gsap.min.js'), function () {
      loadScript(asset('vendor/gsap/ScrollTrigger.min.js'), function () {
        var module = document.createElement('script');
        module.type = 'module';
        module.src = asset('webx-3d.js');
        document.head.appendChild(module);
      });
    });
  }

  function watch() {
    var stage = document.getElementById('webx-3d-stage');
    if (!stage) return;

    if ('IntersectionObserver' in window) {
      var observer = new IntersectionObserver(function (entries) {
        var visible = entries.some(function (entry) { return entry.isIntersecting; });
        if (!visible) return;
        observer.disconnect();
        loadScene();
      }, { rootMargin: '240px' });
      observer.observe(stage);
    }

    var views = document.getElementById('views');
    if (views && 'MutationObserver' in window) {
      var observer = new MutationObserver(loadScene);
      observer.observe(views, {
        subtree: true,
        attributes: true,
        attributeFilter: ['hidden']
      });
      // The boot overlay stays up while auth resolves; the stage must not start
      // downloading until the app has actually revealed the dashboard.
      observer.observe(document.body, { attributes: true, attributeFilter: ['class'] });
    }

    window.addEventListener('hashchange', loadScene);
    window.addEventListener('load', loadScene);
    loadScene();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', watch);
  else watch();
})();

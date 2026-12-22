// Platform tabs + OS auto-detect + copy buttons + tiny reveal on scroll. No dependencies.
(function () {
  'use strict';

  var tablist = document.querySelector('[role="tablist"]');
  var tabs = tablist ? Array.prototype.slice.call(tablist.querySelectorAll('[role="tab"]')) : [];

  function detectPlatform() {
    var ua = navigator.userAgent || '';
    var plat = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
    if (/iPhone|iPad|iPod/i.test(ua) || (/Mac/i.test(plat) && navigator.maxTouchPoints > 1)) {
      return 'ios';
    }
    if (/Android/i.test(ua)) {
      return 'android';
    }
    if (/Win/i.test(plat) || /Windows/i.test(ua)) {
      return 'windows';
    }
    if (/Mac/i.test(plat) || /Macintosh|Mac OS X/i.test(ua)) {
      return 'macos';
    }
    return 'linux';
  }

  function selectTab(platform, moveFocus) {
    if (!tabs.length) return;
    var target = null;
    for (var i = 0; i < tabs.length; i++) {
      if (tabs[i].getAttribute('data-platform') === platform) {
        target = tabs[i];
        break;
      }
    }
    if (!target) target = tabs[0];

    tabs.forEach(function (tab) {
      var active = tab === target;
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.setAttribute('tabindex', active ? '0' : '-1');
      var panelId = tab.getAttribute('aria-controls');
      var panel = panelId ? document.getElementById(panelId) : null;
      if (panel) {
        panel.hidden = !active;
      }
    });

    if (moveFocus) {
      target.focus();
    }
  }

  if (tabs.length) {
    tabs.forEach(function (tab, index) {
      tab.addEventListener('click', function () {
        selectTab(tab.getAttribute('data-platform'), false);
      });

      tab.addEventListener('keydown', function (e) {
        var nextIndex = null;
        if (e.key === 'ArrowRight') {
          nextIndex = (index + 1) % tabs.length;
        } else if (e.key === 'ArrowLeft') {
          nextIndex = (index - 1 + tabs.length) % tabs.length;
        } else if (e.key === 'Home') {
          nextIndex = 0;
        } else if (e.key === 'End') {
          nextIndex = tabs.length - 1;
        }
        if (nextIndex !== null) {
          e.preventDefault();
          selectTab(tabs[nextIndex].getAttribute('data-platform'), true);
        }
      });
    });

    selectTab(detectPlatform(), false);
  }

  document.querySelectorAll('[data-copy]').forEach(function (btn) {
    var defaultLabel = btn.textContent;
    var timer = null;
    btn.addEventListener('click', function () {
      var text = btn.getAttribute('data-copy');
      var done = function () {
        btn.textContent = '已复制';
        if (timer) clearTimeout(timer);
        timer = setTimeout(function () { btn.textContent = defaultLabel; }, 1600);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done, function () { fallback(text, done); });
      } else {
        fallback(text, done);
      }
    });
  });

  function fallback(text, done) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); done(); } catch (e) { /* clipboard unavailable */ }
    document.body.removeChild(ta);
  }

  var targets = document.querySelectorAll('.hero-copy, .hero-visual, .term, .split-card, .install-section');
  if (!('IntersectionObserver' in window)) return;

  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting) return;
      entry.target.style.opacity = '1';
      entry.target.style.transform = 'none';
      io.unobserve(entry.target);
    });
  }, { rootMargin: '0px 0px -8% 0px' });

  targets.forEach(function (el) {
    el.style.opacity = '0';
    el.style.transform = 'translateY(14px)';
    el.style.transition = 'opacity .45s cubic-bezier(.22,1,.36,1), transform .45s cubic-bezier(.22,1,.36,1)';
    io.observe(el);
  });
})();

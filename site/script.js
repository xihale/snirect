// Mobile nav drawer + platform tabs + OS auto-detect + copy buttons + tiny reveal on scroll. No dependencies.
(function () {
  'use strict';

  var menuToggle = document.querySelector('.menu-toggle');
  var drawerId = menuToggle ? menuToggle.getAttribute('aria-controls') : null;
  var mobileDrawer = drawerId ? document.getElementById(drawerId) : null;

  function setDrawerOpen(open, restoreFocus) {
    if (!menuToggle || !mobileDrawer) return;
    menuToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    mobileDrawer.hidden = !open;
    if (!open && restoreFocus) {
      menuToggle.focus();
    }
  }

  if (menuToggle && mobileDrawer) {
    menuToggle.addEventListener('click', function () {
      var expanded = menuToggle.getAttribute('aria-expanded') === 'true';
      setDrawerOpen(!expanded, false);
    });

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && menuToggle.getAttribute('aria-expanded') === 'true') {
        e.preventDefault();
        setDrawerOpen(false, true);
      }
    });

    document.addEventListener('click', function (e) {
      if (menuToggle.getAttribute('aria-expanded') !== 'true') return;
      if (menuToggle.contains(e.target) || mobileDrawer.contains(e.target)) return;
      setDrawerOpen(false, false);
    });

    mobileDrawer.querySelectorAll('a').forEach(function (link) {
      link.addEventListener('click', function () {
        setDrawerOpen(false, false);
      });
    });

    if (window.matchMedia) {
      var desktopQuery = window.matchMedia('(min-width: 621px)');
      var closeOnDesktop = function (e) {
        if (e.matches && menuToggle.getAttribute('aria-expanded') === 'true') {
          setDrawerOpen(false, false);
        }
      };
      if (desktopQuery.addEventListener) {
        desktopQuery.addEventListener('change', closeOnDesktop);
      } else if (desktopQuery.addListener) {
        desktopQuery.addListener(closeOnDesktop);
      }
    }
  }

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

  var isEnglish = /^en\b/i.test(document.documentElement.lang || '');

  document.querySelectorAll('[data-copy]').forEach(function (btn) {
    var defaultLabel = btn.textContent;
    var copiedLabel = btn.getAttribute('data-copied') || (isEnglish ? 'Copied' : '已复制');
    var timer = null;
    btn.addEventListener('click', function () {
      var text = btn.getAttribute('data-copy');
      var done = function () {
        btn.textContent = copiedLabel;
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

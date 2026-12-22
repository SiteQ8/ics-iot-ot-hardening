// Opens the notice on a first visit, runs the tour of the page and keeps both, with the About section, in the
// language the page is in. The words themselves are in the page.
(function () {
  'use strict';
  var doc = document;
  var root = doc.documentElement;
  var me = doc.currentScript;
  var key = (me && me.getAttribute('data-key')) || 'guide-notice';
  var still = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  var all = function (sel, from) { return Array.prototype.slice.call((from || doc).querySelectorAll(sel)); };

  function seen() { try { return localStorage.getItem(key) === '1'; } catch (e) { return false; } }
  function remember() { try { localStorage.setItem(key, '1'); } catch (e) { /* storage is off, so it greets again */ } }

  /* ---------- language ---------- */
  var picked = '';
  function pageLang() { return picked || ((root.lang || '').slice(0, 2) === 'ar' ? 'ar' : 'en'); }
  var first = 'en';      // the language of about/ itself, the other one is a folder in it
  function dress() {
    var ar = pageLang() === 'ar';
    all('a.sq-l[href*="about/"]').forEach(function (a) {
      var home = a.getAttribute('href').replace(/about\/(ar\/|en\/)?$/, 'about/');
      var here = root.lang.slice(0, 2) === 'ar' ? 'ar' : 'en';
      a.setAttribute('href', home + (here === first ? '' : here + '/'));
    });
    all('.sq').forEach(function (n) {
      n.dir = ar ? 'rtl' : 'ltr';
      if (picked) n.setAttribute('data-lang', picked);
    });
  }
  doc.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('[data-sq-lang]');
    if (!b) return;
    picked = pageLang() === 'ar' ? 'en' : 'ar';
    dress();
  });

  /* ---------- the notice ---------- */
  function notice() {
    var box = doc.getElementById('sq-notice');
    if (!box || !box.showModal || seen()) return;
    ['cancel', 'close'].forEach(function (e) { box.addEventListener(e, remember); });
    box.querySelector('[data-enter]').addEventListener('click', function () { box.close(); });
    // a click on the dimmed page around the box closes it too
    box.addEventListener('click', function (e) { if (e.target === box) box.close(); });
    box.showModal();
  }

  /* ---------- the tour ---------- */
  function tour() {
    var box = doc.getElementById('sq-tour');
    if (!box || !box.showModal) return;
    var ring = box.querySelector('.sq-ring');
    var card = box.querySelector('.sq-card');
    var count = box.querySelector('.sq-n');
    var back = box.querySelector('[data-back]');
    var next = box.querySelector('[data-next]');
    var end = box.querySelector('[data-end]');
    var steps = [];
    var at = 0;
    var frame = 0;
    var roof = 0;

    function place(sel) { return all(sel).filter(function (n) { return n.getClientRects().length && !n.closest('.sq-tour, .sq-notice'); })[0]; }

    // the lower edge of a header that stays on the screen while the page scrolls
    function header() {
      var n = doc.elementFromPoint(innerWidth / 2, 3);
      while (n && n !== doc.body && n !== root) {
        if (/fixed|sticky/.test(getComputedStyle(n).position)) { var b = n.getBoundingClientRect(); return b.height < 200 ? Math.max(0, b.bottom) : 0; }
        n = n.parentElement;
      }
      return 0;
    }
    function scroller(n) {
      for (n = n.parentElement; n && n !== doc.body && n !== root; n = n.parentElement) {
        if (/auto|scroll/.test(getComputedStyle(n).overflowY) && n.scrollHeight > n.clientHeight + 4) return n;
      }
      return null;
    }

    // the frame follows its part of the page through the scroll and stops where the card begins
    function follow() {
      var r = steps[at].part.getBoundingClientRect();
      var c = card.getBoundingClientRect();
      var up = card.classList.contains('up');
      var top = up ? Math.max(r.top - 8, c.bottom + 12) : Math.max(4, r.top - 8);
      var bottom = up ? Math.min(innerHeight - 4, r.bottom + 8) : Math.min(r.bottom + 8, c.top - 12);
      var left = Math.max(4, r.left - 8);
      var right = Math.min(root.clientWidth - 4, r.right + 8);
      ring.style.setProperty('left', left + 'px');
      ring.style.setProperty('top', top + 'px');
      ring.style.setProperty('width', Math.max(0, right - left) + 'px');
      ring.style.setProperty('height', Math.max(0, bottom - top) + 'px');
      frame = requestAnimationFrame(follow);
    }

    function show(i) {
      at = i;
      steps.forEach(function (s, j) { s.words.hidden = j !== i; });
      var last = i === steps.length - 1;
      count.textContent = (i + 1) + ' / ' + steps.length;
      back.hidden = i === 0;
      end.hidden = last;
      next.classList.toggle('done', last);
      var part = steps[i].part;
      card.classList.remove('up');
      if (scroller(part)) part.scrollIntoView({ block: 'center', behavior: 'auto' });
      // the part goes to the middle of the room the card leaves; near an end of the page the scroll stops short, and
      // the card moves to the top when it would cover the part
      var r = part.getBoundingClientRect();
      var tall = card.offsetHeight + 32;
      var room = innerHeight - tall;
      var want = r.top + scrollY - Math.max(roof + 24, (room - r.height) / 2);
      var to = Math.min(Math.max(0, want), Math.max(0, root.scrollHeight - innerHeight));
      var top = r.top + scrollY - to;
      card.classList.toggle('up', top + Math.min(r.height, 160) > room && top > tall);
      scrollTo({ top: to, behavior: still || Math.abs(to - scrollY) > innerHeight * 3 ? 'auto' : 'smooth' });      // a long way is jumped, not scrolled
      next.focus({ preventScroll: true });
    }

    function start() {
      steps = all('.sq-step', box).map(function (words) { return { words: words, part: place(words.getAttribute('data-at')) }; }).filter(function (s) { return s.part; });
      if (!steps.length || box.open) return;
      remember();
      roof = header();
      box.showModal();
      show(0);
      follow();
    }

    next.addEventListener('click', function () { if (at === steps.length - 1) box.close(); else show(at + 1); });
    back.addEventListener('click', function () { show(at - 1); });
    end.addEventListener('click', function () { box.close(); });
    box.addEventListener('close', function () { cancelAnimationFrame(frame); });
    box.addEventListener('keydown', function (e) {
      var rtl = box.dir === 'rtl';
      if (e.key === (rtl ? 'ArrowLeft' : 'ArrowRight') && at < steps.length - 1) show(at + 1);
      else if (e.key === (rtl ? 'ArrowRight' : 'ArrowLeft') && at > 0) show(at - 1);
    });
    // any link or button marked data-tour starts it
    doc.addEventListener('click', function (e) {
      if (!e.target.closest || !e.target.closest('[data-tour]')) return;
      e.preventDefault();
      var n = doc.getElementById('sq-notice');
      if (n && n.open) n.close();
      start();
    });
  }

  function ready() {
    dress();
    if (window.MutationObserver) new MutationObserver(dress).observe(root, { attributes: true, attributeFilter: ['lang'] });
    tour();
    notice();
  }
  if (doc.readyState === 'loading') doc.addEventListener('DOMContentLoaded', ready); else ready();
})();

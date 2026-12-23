// Plays the film while it is on the screen, and gives the visitor a button to stop it. Opens the disclaimer once, on a first visit.
(function () {
  'use strict';
  var ar = document.documentElement.lang === 'ar';
  var calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  var note = document.getElementById('note');
  if (note && note.showModal) {
    var key = 'note ' + location.pathname.split('/').slice(0, 2).join('/');
    var seen = false;
    try { seen = localStorage.getItem(key) === '1'; } catch (e) { /* storage is off, so it greets again */ }
    note.addEventListener('close', function () { try { localStorage.setItem(key, '1'); } catch (e) { /* the same */ } });
    note.addEventListener('click', function (e) { if (e.target === note || e.target.closest('button')) note.close(); });
    if (!seen) note.showModal();
  }

  Array.prototype.forEach.call(document.querySelectorAll('.film video'), function (v) {
    var b = v.parentNode.querySelector('button');
    var held = calm;                       // true when the visitor stopped it, or asked the system for less motion
    v.muted = true;
    // on a phone the film is a narrower copy that follows the pointer, so that its words can be read
    var small = v.getAttribute('data-phone');
    if (small && window.matchMedia && matchMedia('(max-width: 640px)').matches) { v.poster = small + '.jpg'; v.src = small + '.mp4'; v.removeAttribute('width'); v.removeAttribute('height'); }
    function say() {
      var on = !v.paused;
      b.classList.toggle('on', on);
      b.setAttribute('aria-label', on ? (ar ? 'أوقف العرض' : 'Pause the film') : (ar ? 'شغل العرض' : 'Play the film'));
    }
    function play() { var p = v.play(); if (p && p.catch) p.catch(function () { say(); }); }
    b.hidden = false;
    b.addEventListener('click', function () { if (v.paused) { held = false; play(); } else { held = true; v.pause(); } });
    v.addEventListener('play', say);
    v.addEventListener('pause', say);
    if ('IntersectionObserver' in window) new IntersectionObserver(function (e) { if (e[0].isIntersecting) { if (!held) play(); } else v.pause(); }, { threshold: 0.35 }).observe(v);
    else if (!held) play();
    say();
  });
})();

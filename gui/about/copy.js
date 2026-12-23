// The buttons that copy a command.
(function () {
  'use strict';
  if (!navigator.clipboard) return;
  Array.prototype.forEach.call(document.querySelectorAll('.cmd.has'), function (box) {
    var b = box.querySelector('button'), word = b.textContent, t;
    b.hidden = false;
    b.addEventListener('click', function () {
      var pre = box.querySelector('pre').cloneNode(true);
      Array.prototype.forEach.call(pre.querySelectorAll('.d'), function (x) { x.remove(); });
      navigator.clipboard.writeText(pre.textContent.trim()).then(function () { b.textContent = box.getAttribute('data-done'); clearTimeout(t); t = setTimeout(function () { b.textContent = word; }, 1600); }, function () {});
    });
  });
})();

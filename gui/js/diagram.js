/* Plant map: the Purdue zones as bands, devices as nodes, and the allowed
   conduits as lanes with traffic moving along them. One attempt from the
   enterprise zone straight to the controllers is shown being dropped at the
   DMZ, which is the point of the whole plan. */
(function (root) {
  'use strict';

  var ZONES = ['enterprise', 'business', 'dmz', 'operations', 'supervisory', 'control', 'process'];
  var LEVELS = ['L5', 'L4', 'DMZ', 'L3', 'L2', 'L1', 'L0'];

  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; });
  }

  function render(assets, plan, options) {
    var o = options || {}, compact = !!o.compact;
    var still = !!o.still || (root.matchMedia && root.matchMedia('(prefers-reduced-motion: reduce)').matches);
    var W = compact ? 400 : 1000, bandH = compact ? 46 : 62, top = 26;
    var H = top + bandH * 7 + 8;
    var tagX = compact ? 6 : 12, tagW = compact ? 42 : 54, tagH = compact ? 28 : 36;
    var nodeX = compact ? 60 : 236, nodeStep = compact ? 21 : 70, nodeW = compact ? 15 : 62, nodeH = compact ? 15 : 26;
    var laneX = compact ? 252 : 800, laneStep = compact ? 15 : 20;
    var mid = function (i) { return top + bandH * i + bandH / 2; };
    var out = ['<svg class="plantmap" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Plant map: devices by Purdue level and the conduits allowed between zones">'];

    out.push('<text class="dg-cap" x="' + (compact ? nodeX : nodeX) + '" y="14">Devices</text>');
    out.push('<text class="dg-cap" x="' + (laneX - 6) + '" y="14">Allowed conduits</text>');

    LEVELS.forEach(function (level, i) {
      var y = top + bandH * i;
      out.push('<rect class="dg-band' + (level === 'DMZ' ? ' dmz' : '') + '" x="0" y="' + y + '" width="' + W + '" height="' + bandH + '"/>');
      out.push('<rect class="dg-tag" x="' + tagX + '" y="' + (mid(i) - tagH / 2) + '" width="' + tagW + '" height="' + tagH + '" rx="3"/>');
      out.push('<text class="dg-tagtext" x="' + (tagX + tagW / 2) + '" y="' + (mid(i) + (compact ? 4.5 : 5.5)) + '" text-anchor="middle">' + level + '</text>');
      if (!compact) {
        var zone = plan.zones[i];
        out.push('<text class="dg-name" x="' + (tagX + tagW + 12) + '" y="' + (mid(i) - 2) + '">' + esc(zone.name) + '</text>');
        out.push('<text class="dg-sub" x="' + (tagX + tagW + 12) + '" y="' + (mid(i) + 14) + '">' + esc(zone.cidr) + '</text>');
      }
      var here = assets.filter(function (a) { return a.level === level; });
      var max = compact ? 8 : 8;
      here.slice(0, max).forEach(function (a, n) {
        var x = nodeX + n * nodeStep, yy = mid(i) - nodeH / 2;
        var cls = 'dg-node' + (a.finding ? ' flag' : '') + (a.status === 'offline' ? ' off' : '');
        out.push('<g class="' + cls + '"><title>' + esc((a.id ? a.id + ', ' : '') + a.name + (a.finding ? '. Finding: ' + a.finding : '')) + '</title>' +
          '<rect x="' + x + '" y="' + yy + '" width="' + nodeW + '" height="' + nodeH + '" rx="2"/>' +
          (compact ? '' : '<text x="' + (x + nodeW / 2) + '" y="' + (mid(i) + 3.5) + '" text-anchor="middle">' + esc(a.id || a.address) + '</text>') + '</g>');
      });
      if (here.length > max) out.push('<text class="dg-sub" x="' + (nodeX + max * nodeStep + 2) + '" y="' + (mid(i) + 4) + '">+' + (here.length - max) + '</text>');
    });

    // One lane per pair of zones that the plan connects.
    var pairs = [], seen = {};
    plan.conduits.forEach(function (c) {
      var key = c.from + '>' + c.to;
      if (seen[key] || ZONES.indexOf(c.from) < 0 || ZONES.indexOf(c.to) < 0) return;
      seen[key] = 1; pairs.push(c);
    });
    pairs.slice(0, 8).forEach(function (c, n) {
      var x = laneX + n * laneStep, a = mid(ZONES.indexOf(c.from)), b = mid(ZONES.indexOf(c.to));
      var dir = b > a ? 1 : -1, ports = plan.conduits.filter(function (k) { return k.from === c.from && k.to === c.to; })
        .map(function (k) { return k.proto + '/' + k.ports.join(','); }).join(', ');
      out.push('<g class="dg-lane"><title>' + esc(c.from + ' to ' + c.to + ': ' + ports) + '</title>' +
        '<line x1="' + x + '" y1="' + a + '" x2="' + x + '" y2="' + b + '"/>' +
        '<circle class="dg-end" cx="' + x + '" cy="' + a + '" r="3"/>' +
        '<path class="dg-arrow" d="M' + (x - 4) + ' ' + (b - dir * 7) + 'L' + x + ' ' + b + 'L' + (x + 4) + ' ' + (b - dir * 7) + '"/>' +
        (still ? '' : '<circle class="dg-dot" r="' + (compact ? 2.6 : 3.2) + '"><animateMotion dur="' + (2.2 + (n % 3) * 0.7) + 's" begin="-' + (n * 0.45) + 's" repeatCount="indefinite" path="M' + x + ' ' + a + 'L' + x + ' ' + b + '"/></circle>') +
        '</g>');
    });

    // The attempt the plan exists to stop.
    var bx = laneX + 8 * laneStep + (compact ? 0 : 6), from = mid(0), stop = top + bandH * 2 + 6;
    out.push('<g class="dg-blocked"><title>Enterprise to basic control: dropped and logged at the DMZ</title>' +
      '<line x1="' + bx + '" y1="' + from + '" x2="' + bx + '" y2="' + stop + '"/>' +
      '<path class="dg-cross" d="M' + (bx - 5) + ' ' + (stop + 1) + 'l10 10m0 -10l-10 10"/>' +
      (still ? '' : '<circle class="dg-dot" r="' + (compact ? 2.6 : 3.2) + '"><animateMotion dur="2.6s" repeatCount="indefinite" path="M' + bx + ' ' + from + 'L' + bx + ' ' + stop + '"/><animate attributeName="opacity" values="1;1;0" keyTimes="0;0.85;1" dur="2.6s" repeatCount="indefinite"/></circle>') +
      (compact ? '' : '<text class="dg-blocktext" x="' + (bx - 10) + '" y="' + (mid(1) + 4) + '" text-anchor="end">dropped at the DMZ</text>') +
      '</g>');

    // Margin notes, the way an engineer would mark up a drawing. Only on the wide map of the sign-in page.
    if (o.notes && !compact) {
      out.push('<g class="dg-note"><text x="556" y="72">this one never gets through</text>' +
        '<path d="M790 62 C 850 26, 915 26, 957 50"/><path d="M945 50l12 1l-5 -11"/></g>');
      out.push('<g class="dg-note"><text x="512" y="' + (mid(3) + 9) + '">orange border = something to fix</text>' +
        '<path d="M506 ' + (mid(3) + 4) + ' C 490 ' + (mid(3) + 12) + ', 474 ' + (mid(3) + 10) + ', 456 ' + (mid(3) + 2) + '"/><path d="M466 ' + (mid(3) + 11) + 'l-10 -9l13 -3"/></g>');
    }

    out.push('</svg>');
    return out.join('');
  }

  root.ICSDiagram = { render: render };
})(typeof self !== 'undefined' ? self : this);

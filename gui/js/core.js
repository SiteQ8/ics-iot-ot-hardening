/* Scoring and firewall rule generation.
   This file mirrors src/ics_hardening/assess.py and firewall.py. The test
   suite runs both and compares the output, so change them together. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.ICS = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var VALUES = { met: 1, partial: 0.5, unmet: 0 };

  function round1(v) { return Math.floor(v * 10 + 0.5) / 10; }
  function ratio(earned, possible) { return possible ? round1(100 * earned / possible) : null; }

  function score(catalog, answers) {
    var groups = [], gaps = [], totalEarned = 0, totalPossible = 0;
    var counts = { met: 0, partial: 0, unmet: 0, na: 0, not_assessed: 0 };
    catalog.groups.forEach(function (group) {
      var earned = 0, possible = 0, rows = [];
      group.controls.forEach(function (c) {
        var status = answers[c.id];
        rows.push({ id: c.id, title: c.title, weight: c.weight, status: status || 'not_assessed' });
        if (!status) { counts.not_assessed++; return; }
        counts[status]++;
        if (status === 'na') return;
        possible += c.weight;
        earned += c.weight * VALUES[status];
        if (status !== 'met') gaps.push({ id: c.id, group: group.id, title: c.title, weight: c.weight, status: status, check: c.check });
      });
      totalEarned += earned; totalPossible += possible;
      groups.push({ id: group.id, name: group.name, origin: group.origin, score: ratio(earned, possible), controls: rows });
    });
    gaps.sort(function (a, b) {
      return (b.weight - a.weight) || ((a.status !== 'unmet') - (b.status !== 'unmet')) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    });
    return { score: ratio(totalEarned, totalPossible), counts: counts, groups: groups, gaps: gaps };
  }

  function crosswalk(catalog, result, standard) {
    var std = catalog.crosswalk.standards[standard], byGroup = {}, families = {}, order = [];
    result.groups.forEach(function (g) { byGroup[g.id] = g; });
    Object.keys(std.map).forEach(function (gid) {
      var g = byGroup[gid];
      if (!g || g.score === null) return;
      std.map[gid].forEach(function (name) {
        if (!families[name]) { families[name] = []; order.push(name); }
        families[name].push([gid, g.score]);
      });
    });
    return {
      standard: standard, name: std.name, label: std.label,
      rows: order.map(function (name) {
        var parts = families[name];
        return { family: name, from: parts.map(function (p) { return p[0]; }),
                 score: round1(parts.reduce(function (s, p) { return s + p[1]; }, 0) / parts.length) };
      })
    };
  }

  var PURDUE = [
    ['enterprise', 'L5', 'Enterprise', 10], ['business', 'L4', 'Site business', 20],
    ['dmz', 'DMZ', 'Industrial DMZ', 30], ['operations', 'L3', 'Site operations', 40],
    ['supervisory', 'L2', 'Area supervisory', 50], ['control', 'L1', 'Basic control', 60],
    ['process', 'L0', 'Process', 70]
  ];
  var DEFAULT_CONDUITS = [
    ['enterprise', 'dmz', 'tcp', [443], 'HTTPS to DMZ services'],
    ['business', 'dmz', 'tcp', [443], 'Historian replica and reporting'],
    ['business', 'dmz', 'tcp', [3389], 'Remote desktop to the jump host'],
    ['dmz', 'operations', 'tcp', [4840], 'OPC UA from the DMZ gateway'],
    ['dmz', 'operations', 'tcp', [3389], 'Jump host to engineering workstations'],
    ['operations', 'dmz', 'tcp', [443], 'Patch and antivirus relay'],
    ['operations', 'supervisory', 'tcp', [4840], 'OPC UA to area HMIs'],
    ['operations', 'control', 'tcp', [102, 502, 44818], 'Engineering access to controllers'],
    ['supervisory', 'control', 'tcp', [102, 502, 44818, 20000], 'HMI polling of controllers'],
    ['control', 'process', 'tcp', [502], 'Controller to field gateways']
  ];
  var LOG_PREFIX = 'ics-fw-deny ';

  function dotted(n) { return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'); }

  function defaultPlan(cidr) {
    var m = /^\s*(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})\s*$/.exec(cidr || '');
    var octets = m ? m.slice(1, 5).map(Number) : [];
    if (!m || octets.some(function (o) { return o > 255; }) || +m[5] > 32) {
      throw new Error("'" + cidr + "' is not a network in CIDR notation.");
    }
    var prefix = +m[5];
    if (prefix > 16) throw new Error('The default plan needs an IPv4 network of /16 or larger. Supply a zones file for other layouts.');
    var address = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
    var mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
    var start = (address & mask) >>> 0;
    return {
      base: dotted(start) + '/' + prefix,
      zones: PURDUE.map(function (z) { return { key: z[0], level: z[1], name: z[2], cidr: dotted((start + (z[3] << 8)) >>> 0) + '/24' }; }),
      conduits: DEFAULT_CONDUITS.map(function (c) { return { from: c[0], to: c[1], proto: c[2], ports: c[3].slice(), note: c[4] }; })
    };
  }

  function zone(plan, key) { return plan.zones.filter(function (z) { return z.key === key; })[0]; }
  function pad(s, n) { s = String(s); while (s.length < n) s += ' '; return s; }
  function header(plan, c) {
    return [c + ' ICS zone firewall rules',
      c + ' Default action: drop and log. Allowed conduits are listed below.',
      c + ' Review before use. Test on a maintenance window, never on a live process first.'
    ].concat(plan.zones.map(function (z) { return c + '   ' + pad(z.level || '-', 4) + ' ' + pad(z.name, 18) + ' ' + z.cidr; }));
  }
  function netmask(cidr) {
    var prefix = +cidr.split('/')[1];
    return dotted(prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0);
  }

  function renderIptables(plan) {
    var out = ['#!/bin/sh'].concat(header(plan, '#'), ['set -e', '', 'iptables -P FORWARD DROP', 'iptables -F FORWARD',
      'iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', '']);
    plan.conduits.forEach(function (c) {
      var s = zone(plan, c.from), d = zone(plan, c.to), ports = c.ports.join(',');
      var match = c.ports.length === 1 ? '--dport ' + ports : '-m multiport --dports ' + ports;
      out.push('# ' + s.name + ' to ' + d.name + ': ' + c.note);
      out.push('iptables -A FORWARD -s ' + s.cidr + ' -d ' + d.cidr + ' -p ' + c.proto + ' ' + match + ' -m conntrack --ctstate NEW -j ACCEPT');
    });
    out.push('', 'iptables -A FORWARD -j LOG --log-prefix "' + LOG_PREFIX + '" --log-level 4', 'iptables -A FORWARD -j DROP');
    return out.join('\n') + '\n';
  }
  function renderNftables(plan) {
    var out = header(plan, '#').concat(['', 'table inet ics_zones {', '  chain forward {',
      '    type filter hook forward priority 0; policy drop;', '    ct state established,related accept', '']);
    plan.conduits.forEach(function (c) {
      var s = zone(plan, c.from), d = zone(plan, c.to);
      out.push('    ip saddr ' + s.cidr + ' ip daddr ' + d.cidr + ' ' + c.proto + ' dport { ' + c.ports.join(', ') + ' } ' +
        'ct state new accept comment "' + s.key + ' to ' + d.key + ': ' + c.note.replace(/"/g, "'") + '"');
    });
    out.push('', '    log prefix "' + LOG_PREFIX + '" counter drop', '  }', '}');
    return out.join('\n') + '\n';
  }
  function renderAsa(plan) {
    var out = header(plan, '!').concat(['']);
    plan.zones.forEach(function (z) {
      out.push('object network ZONE_' + z.key.toUpperCase(), ' subnet ' + z.cidr.split('/')[0] + ' ' + netmask(z.cidr));
    });
    out.push('');
    plan.conduits.forEach(function (c) {
      out.push('access-list ICS_ZONES remark ' + c.from + ' to ' + c.to + ': ' + c.note);
      c.ports.forEach(function (port) {
        out.push('access-list ICS_ZONES extended permit ' + c.proto + ' object ZONE_' + c.from.toUpperCase() + ' object ZONE_' + c.to.toUpperCase() + ' eq ' + port);
      });
    });
    out.push('access-list ICS_ZONES extended deny ip any any log');
    return out.join('\n') + '\n';
  }
  function render(plan, format) {
    if (format === 'iptables') return renderIptables(plan);
    if (format === 'nftables') return renderNftables(plan);
    if (format === 'asa') return renderAsa(plan);
    return JSON.stringify({ kind: 'ics-hardening/zone-plan', base: plan.base, zones: plan.zones, conduits: plan.conduits, review: [] }, null, 2) + '\n';
  }

  return { score: score, crosswalk: crosswalk, defaultPlan: defaultPlan, render: render, PURDUE: PURDUE };
});

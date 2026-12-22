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

  /* Whether an address is in a range such as 10.100.60.0/24, or null when the text is not a range. */
  function inRange(address, range) {
    var net = /^\s*(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?\s*$/.exec(range || '');
    var prefix = net && net[2] !== undefined ? +net[2] : 32;
    if (!net || prefix > 32 || net[1].split('.').some(function (o) { return o > 255; })) return null;
    function block(ip) { return Math.floor(ip.split('.').reduce(function (n, o) { return n * 256 + +o; }, 0) / Math.pow(2, 32 - prefix)); }
    return block(address) === block(net[1]);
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
  /* names maps "tcp/502" to a protocol name, see portIndex. */
  function render(plan, format, names) {
    if (format === 'iptables') return renderIptables(plan);
    if (format === 'nftables') return renderNftables(plan);
    if (format === 'asa') return renderAsa(plan);
    return JSON.stringify({ kind: 'ics-hardening/zone-plan', base: plan.base, zones: plan.zones, conduits: plan.conduits, review: review(plan, names || {}) }, null, 2) + '\n';
  }

  function portIndex(protocols) {
    var index = {};
    protocols.forEach(function (proto) {
      proto.ports.forEach(function (p) {
        var key = p.transport + '/' + p.port;
        index[key] = key in index ? index[key] + ' / ' + proto.name : proto.name;
      });
    });
    return index;
  }

  var ORDER = PURDUE.map(function (z) { return z[0]; });

  /* The questions a reviewer would ask of the plan. Subnet overlap is checked
     by the command line tool only, since the zones here always come from the
     default split. */
  function review(plan, names) {
    var findings = [], it = ['enterprise', 'business'], ot = ORDER.slice(3);
    plan.conduits.forEach(function (c) {
      var s = c.from, d = c.to, rs = ORDER.indexOf(s), rd = ORDER.indexOf(d);
      if (rs >= 0 && rd >= 0) {
        if ((it.indexOf(s) >= 0 && ot.indexOf(d) >= 0) || (ot.indexOf(s) >= 0 && it.indexOf(d) >= 0)) {
          findings.push({ severity: 'high', text: 'Conduit ' + s + ' to ' + d + ' bypasses the industrial DMZ.' });
        } else if (Math.abs(rs - rd) > 1 && s !== 'dmz' && d !== 'dmz' && !(s === 'operations' && d === 'control')) {
          findings.push({ severity: 'medium', text: 'Conduit ' + s + ' to ' + d + ' skips a Purdue level.' });
        }
      }
      if (s === 'dmz' || d === 'dmz') {
        c.ports.forEach(function (port) {
          var name = names[c.proto + '/' + port];
          if (name && port !== 4840 && port !== 8883) {
            findings.push({ severity: 'medium', text: name + ' (port ' + port + ') crosses the DMZ between ' + s + ' and ' + d + '. Prefer a broker or OPC UA at this boundary.' });
          }
        });
      }
    });
    return findings;
  }

  /* A conduit as the person typed it, checked the way firewall.load_plan checks it. */
  function conduit(plan, from, to, proto, portsText, note) {
    var keys = plan.zones.map(function (z) { return z.key; });
    if (keys.indexOf(from) < 0 || keys.indexOf(to) < 0) throw new Error('Choose a zone on both sides.');
    if (from === to) throw new Error('A conduit joins two different zones.');
    if (proto !== 'tcp' && proto !== 'udp') throw new Error('Protocol is tcp or udp.');
    var parts = String(portsText).split(/[\s,]+/).filter(Boolean);
    var ports = parts.map(Number);
    if (!ports.length || ports.some(function (p, i) { return !/^\d+$/.test(parts[i]) || p < 1 || p > 65535; })) {
      throw new Error('Give one or more port numbers from 1 to 65535, separated by commas.');
    }
    return { from: from, to: to, proto: proto, ports: ports, note: String(note || '').split(/\s+/).filter(Boolean).join(' ') };
  }

  /* A zones file for `ics-harden network --zones`. */
  function toYaml(plan) {
    var q = JSON.stringify;
    var out = ['# Zone plan exported from the dashboard. Use it with: ics-harden network --zones zones.yml', 'base: ' + plan.base, 'zones:'];
    plan.zones.forEach(function (z) {
      out.push('  - {key: ' + z.key + ', level: ' + q(z.level) + ', name: ' + q(z.name) + ', cidr: ' + z.cidr + '}');
    });
    out.push('conduits:');
    plan.conduits.forEach(function (c) {
      out.push('  - {from: ' + c.from + ', to: ' + c.to + ', proto: ' + c.proto + ', ports: [' + c.ports.join(', ') + '], note: ' + q(c.note) + '}');
    });
    return out.join('\n') + '\n';
  }

  var STATUS_LABEL = { met: 'Met', partial: 'Partial', unmet: 'Not met', na: 'Not applicable', not_assessed: 'Not assessed' };
  var TOOLING = {
    'SR 5.1': 'ics-harden network --cidr <base> to draft the zone plan',
    'SR 5.2': 'ics-harden network --format nftables to generate default-deny rules',
    'SR 6.2': 'ics-monitor --pcap <capture> to review control traffic',
    'SR 7.6': 'scripts/system-hardening/ for Windows and Linux baselines',
    'SR 7.7': 'scripts/system-hardening/ to disable unused services',
    'SR 7.8': 'ics-harden assets --cidr <range> to build the inventory',
    'SR 2.8': 'scripts/siem/ for forwarding events to a SIEM'
  };
  var PROFILE_WEIGHT = { minimal: 3, moderate: 2, strict: 1 };

  /* The work list that `ics-harden harden --assessment` writes. */
  function hardeningPlan(profile, result, site) {
    var floor = PROFILE_WEIGHT[profile];
    var items = result.gaps.filter(function (g) { return g.weight >= floor; });
    var lines = ['# Hardening plan (' + profile + ' profile)', '',
      'Open gaps from the assessment of ' + (site || 'the site') + ', weight ' + floor + ' and above.',
      'Nothing in this plan is applied automatically. Each item needs an owner and a maintenance window.', ''];
    items.forEach(function (g) {
      lines.push('- [ ] **' + g.id + ' ' + g.title + '** (weight ' + g.weight + ', ' + STATUS_LABEL[g.status].toLowerCase() + ')  ');
      lines.push('  ' + g.check);
      if (TOOLING[g.id]) lines.push('  Tooling: `' + TOOLING[g.id] + '`');
    });
    if (!items.length) lines.push('No items at this profile.');
    return lines.join('\n') + '\n';
  }

  return { score: score, crosswalk: crosswalk, defaultPlan: defaultPlan, inRange: inRange, render: render, review: review, portIndex: portIndex,
           conduit: conduit, toYaml: toYaml, hardeningPlan: hardeningPlan, PURDUE: PURDUE };
});

(function () {
  'use strict';

  var VERSION = '3.1.0';
  var ACCOUNTS = { admin: 'ICS@Secure2025', analyst: 'OT@View2025' };
  var STORE = 'ics-hardening-v3';
  var STATUS = [['met', 'Met'], ['partial', 'Partial'], ['unmet', 'Not met'], ['na', 'N/A']];
  var STATUS_LABEL = { met: 'Met', partial: 'Partial', unmet: 'Not met', na: 'Not applicable' };
  var LEVELS = [
    ['L5', 'Enterprise', 'ERP, email and business systems'],
    ['L4', 'Site business', 'Planning, reporting and the business historian'],
    ['DMZ', 'Industrial DMZ', 'Jump hosts, patch relay and data replicas'],
    ['L3', 'Site operations', 'SCADA servers and engineering workstations'],
    ['L2', 'Area supervisory', 'Operator stations and area switches'],
    ['L1', 'Basic control', 'PLCs, RTUs, DCS controllers and safety systems'],
    ['L0', 'Process', 'Drives, sensors and actuators']
  ];
  var NAV = [
    ['Posture', [['overview', 'Overview'], ['assessment', 'Assessment'], ['compliance', 'Compliance']]],
    ['Network', [['network', 'Network'], ['protocols', 'Protocols'], ['incidents', 'Incidents']]],
    ['Devices', [['assets', 'Assets'], ['discovery', 'Discovery'], ['scanner', 'Scanner'], ['snmp', 'SNMP']]],
    ['Setup', [['settings', 'Settings']]]
  ];
  var TITLES = {
    overview: 'Overview', assessment: 'Assessment', compliance: 'Compliance', network: 'Network zones and firewall rules',
    protocols: 'Protocol reference', incidents: 'Incidents', assets: 'Asset inventory', discovery: 'Discovery',
    scanner: 'Scanner', snmp: 'SNMP check', settings: 'Settings'
  };
  var DEFAULT_SETTINGS = {
    theme: 'auto', baseCidr: '10.100.0.0/16', timeout: 2, workers: 4, classify: true, active: true,
    snmpVersion: 'v3', snmpAuth: 'SHA-256', snmpPriv: 'AES-256', flagOldSnmp: true, flagCommunity: true,
    cpu: 85, memory: 90, errors: 1, conduits: null, standards: ['iec62443', 'nist800-82', 'nerc-cip', 'mitre-ics', 'cis-v8']
  };

  var data = { catalog: null, protocols: null, sample: null, names: {} };
  var state = {
    role: null, site: '', answers: {}, assets: [], incidents: [], findings: [],
    own: { assessment: false, assets: false, incidents: false }, traffic: null,
    settings: JSON.parse(JSON.stringify(DEFAULT_SETTINGS)),
    ui: { standard: 'iec62443', format: 'iptables', incidentFilter: 'all', assetFilter: 'all', open: {} }
  };

  var $ = function (id) { return document.getElementById(id); };
  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function pct(v) { return v === null || v === undefined ? 'n/a' : Math.round(v) + '%'; }
  function count(n, one, many) { return n + ' ' + (n === 1 ? one : many || one + 's'); }
  // The number of a standard stays on one line.
  function prose(text) { return esc(text).replace(/IEC 62443-3-3/g, '<span class="nb">$&</span>'); }
  function sev(level, label) {
    return '<span class="sev" data-sev="' + level + '"><svg aria-hidden="true"><use href="#sev-' + level + '"/></svg>' +
      esc(label || level.charAt(0).toUpperCase() + level.slice(1)) + '</span>';
  }
  function readOnly() { return state.role !== 'admin'; }
  function compact() { return window.innerWidth < 820; }
  function toast(message) {
    var el = $('toast');
    el.textContent = message; el.hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(function () { el.hidden = true; }, 3200);
  }
  function download(name, text, type) {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: type || 'text/plain' }));
    a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  }
  function copy(text, done) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { toast(done || 'Copied'); }, function () { toast('Copy failed. Select the text and copy it by hand.'); });
    } else { toast('Copy is not available here. Select the text and copy it by hand.'); }
  }

  /* Persistence. Only what the person entered is stored; sample data is never written. */
  function save() {
    var keep = { settings: state.settings, own: state.own, ui: { standard: state.ui.standard, format: state.ui.format } };
    if (state.own.assessment) { keep.site = state.site; keep.answers = state.answers; }
    if (state.own.assets) keep.assets = state.assets;
    if (state.own.incidents) { keep.incidents = state.incidents; keep.traffic = state.traffic; }
    try { localStorage.setItem(STORE, JSON.stringify(keep)); } catch (e) { /* private mode: carry on without saving */ }
  }
  function restore() {
    var kept = null;
    try { kept = JSON.parse(localStorage.getItem(STORE) || 'null'); } catch (e) { kept = null; }
    useSample('assessment'); useSample('assets'); useSample('incidents');
    state.findings = data.sample.findings;
    if (!kept) return;
    Object.keys(DEFAULT_SETTINGS).forEach(function (k) { if (kept.settings && k in kept.settings) state.settings[k] = kept.settings[k]; });
    if (kept.ui) { state.ui.standard = kept.ui.standard || state.ui.standard; state.ui.format = kept.ui.format || state.ui.format; }
    if (kept.own && kept.own.assessment && kept.answers) { state.own.assessment = true; state.site = kept.site || ''; state.answers = kept.answers; }
    if (kept.own && kept.own.assets && kept.assets) { state.own.assets = true; state.assets = kept.assets; }
    if (kept.own && kept.own.incidents && kept.incidents) { state.own.incidents = true; state.incidents = kept.incidents; state.traffic = kept.traffic || null; }
  }
  function useSample(part) {
    state.own[part] = false;
    if (part === 'assessment') { state.site = data.sample.assessment.site; state.answers = JSON.parse(JSON.stringify(data.sample.assessment.answers)); }
    if (part === 'assets') state.assets = data.sample.assets;
    if (part === 'incidents') { state.incidents = data.sample.incidents; state.traffic = null; }
  }

  function result() { return ICS.score(data.catalog, state.answers); }
  function openFindings() {
    var counts = { critical: 0, high: 0, medium: 0, low: 0 };
    state.incidents.forEach(function (i) { counts[i.severity] = (counts[i.severity] || 0) + 1; });
    return counts;
  }
  function plan() {
    var p;
    try { p = ICS.defaultPlan(state.settings.baseCidr); } catch (e) { p = ICS.defaultPlan(DEFAULT_SETTINGS.baseCidr); }
    // Conduits edited on the Network page replace the default set.
    if (state.settings.conduits) p.conduits = JSON.parse(JSON.stringify(state.settings.conduits));
    return p;
  }
  function levelOf(address) {
    var zones = plan().zones, parts = String(address).split('.');
    for (var i = 0; i < zones.length; i++) {
      if (zones[i].cidr.split('.').slice(0, 3).join('.') === parts.slice(0, 3).join('.')) return zones[i].level;
    }
    return '';
  }

  /* ---------- Views ---------- */
  var views = {};

  views.overview = function () {
    var r = result(), counts = openFindings();
    var flagged = state.assets.filter(function (a) { return a.finding; }).length;
    function alarm(level, label) {
      var n = counts[level];
      return '<div class="alarm' + (n ? ' on' : '') + '" data-sev="' + level + '"><span class="n">' + n + '</span><span class="k">' + sev(level, label) + '</span></div>';
    }
    var html = '<div class="stackv">' +
      '<div class="alarms" role="group" aria-label="Open incidents by priority">' +
      alarm('critical', 'Critical incidents') + alarm('high', 'High incidents') + alarm('medium', 'Medium incidents') +
      '<div class="alarm live"><span class="n">' + pct(r.score) + '</span><span class="k">Assessment score</span></div>' +
      '<div class="alarm live"><span class="n">' + state.assets.length + '</span><span class="k">Assets, ' + flagged + ' with findings</span></div>' +
      '</div><section class="panel"><div class="panel-head"><h3>Plant map</h3><a class="small" href="#assets">Open the inventory</a></div>' +
      '<div class="mapwrap">' + ICSDiagram.render(state.assets, plan(), { compact: compact() }) + '</div>' +
      '<ul class="legend"><li><i class="lg node"></i>Device</li><li><i class="lg node flag"></i>Device with an open finding</li>' +
      '<li><i class="lg dot"></i>Allowed conduit</li><li><i class="lg dot bad"></i>Dropped at the DMZ</li></ul>';
    if (compact()) {
      html += '<div class="purdue">';
      LEVELS.forEach(function (lv) {
        var here = state.assets.filter(function (a) { return a.level === lv[0]; });
        var bad = here.filter(function (a) { return a.finding; }).length;
        html += '<div class="level' + (lv[0] === 'DMZ' ? ' dmz' : '') + '"><div class="tag">' + lv[0] + '</div><div><div class="name">' + lv[1] +
          '</div><div class="what">' + lv[2] + '</div><div class="chips">' +
          here.slice(0, 8).map(function (a) { return '<span class="chip' + (a.finding ? ' flag' : '') + '" title="' + esc(a.name + (a.finding ? ': ' + a.finding : '')) + '">' + esc(a.id || a.address) + '</span>'; }).join('') +
          (here.length > 8 ? '<span class="chip">' + (here.length - 8) + ' more</span>' : '') +
          '</div></div><div class="tally"><b>' + here.length + '<span class="unit"> ' + (here.length === 1 ? 'device' : 'devices') + '</span></b><span>' + (bad ? bad + ' with findings' : 'no findings') + '</span></div></div>';
      });
      html += '</div>';
    }
    html += '</section><div class="cols even">' +
      '<section class="panel"><div class="panel-head"><h3>IEC 62443-3-3 assessment</h3><a class="small" href="#assessment">Review answers</a></div>' +
      '<div class="score">' + pct(r.score) + '</div><p class="small quiet">' + r.counts.met + ' met, ' + r.counts.partial + ' partial, ' + r.counts.unmet +
      ' not met, ' + r.counts.na + ' not applicable, ' + r.counts.not_assessed + ' not assessed</p>';
    r.groups.forEach(function (g) {
      html += '<div class="meter' + (g.score !== null && g.score < 50 ? ' low' : '') + '"><span class="lbl">' + g.id + '</span><div class="track"><div class="fill" style="width:' +
        (g.score || 0) + '%"></div></div><span class="v">' + pct(g.score) + '</span><span class="meter-name">' + esc(g.name) + '</span></div>';
    });
    html += '</section><section class="panel"><div class="panel-head"><h3>Largest gaps</h3><a class="small" href="#assessment">All ' + r.gaps.length + ' gaps</a></div>' +
      (r.gaps.length ? r.gaps.slice(0, 6).map(function (g) {
        return '<div class="gap"><span class="gid">' + g.id + '</span><div><div class="gt">' + esc(g.title) + '</div><div class="gc">' + esc(g.check) + '</div></div>' +
          sev(g.status === 'unmet' ? 'critical' : 'high', g.status === 'unmet' ? 'Not met' : 'Partial') + '</div>';
      }).join('') : '<div class="empty">No gaps among the assessed controls.</div>') +
      '</section></div><section class="panel"><div class="panel-head"><h3>Open findings</h3><span class="small quiet">Sample register</span></div><div class="scroll">' +
      '<table class="data cards"><thead><tr><th>Reference</th><th>Finding</th><th>Priority</th><th>Status</th></tr></thead><tbody>' +
      state.findings.map(function (f) {
        return '<tr><td data-label="Reference">' + esc(f.id) + '</td><td class="lead">' + esc(f.text) + '</td><td data-label="Priority">' + sev(f.severity) +
          '</td><td data-label="Status">' + esc(f.status) + '</td></tr>';
      }).join('') + '</tbody></table></div></section></div>';
    return html;
  };

  views.assessment = function () {
    var r = result(), ro = readOnly();
    var html = '<p class="lede">Mark each requirement for the system under consideration. Unanswered items are left out of the score.' +
      (ro ? ' You are signed in as analyst, so the answers are read-only.' : '') + '</p>' +
      '<div class="scorebar"><div class="now"><b id="live-score">' + pct(r.score) + '</b><span class="small" id="live-counts"></span></div><div class="actions">' +
      '<button class="btn" data-act="export-answers">Export for the command line</button><button class="btn line" data-act="work-list">Download work list</button>' +
      (ro ? '' : '<button class="btn line" data-act="clear-answers">Clear answers</button><button class="btn line" data-act="sample-answers">Restore sample</button>') +
      '</div></div><label class="field" style="max-width:480px;margin:16px 0"><span>Site name</span><input type="text" id="site" value="' + esc(state.site) + '"' + (ro ? ' disabled' : '') + '></label>';
    data.catalog.groups.forEach(function (group, gi) {
      var g = r.groups[gi], isOpen = state.ui.open[group.id] !== undefined ? state.ui.open[group.id] : gi === 0;
      html += '<details class="group" data-group="' + group.id + '"' + (isOpen ? ' open' : '') + '><summary><span>' + group.id + '</span><span>' + esc(group.name) +
        ' <span class="quiet small nb" style="font-weight:400">' + count(group.controls.length, 'item') + '</span></span><span class="gscore" data-gscore="' + group.id + '">' + pct(g.score) + '</span></summary>';
      group.controls.forEach(function (c) {
        html += '<div class="control"><span class="cid">' + c.id + '</span><div><div class="ct">' + esc(c.title) + '</div><div class="cc">' + esc(c.check) +
          '</div></div><div class="seg" role="radiogroup" aria-label="' + esc(c.id + ' ' + c.title) + '">' +
          STATUS.map(function (s) {
            return '<label><input type="radio" name="' + c.id + '" value="' + s[0] + '"' + (state.answers[c.id] === s[0] ? ' checked' : '') + (ro ? ' disabled' : '') + '><span>' + s[1] + '</span></label>';
          }).join('') + '</div></div>';
      });
      html += '</details>';
    });
    html += '<p class="note" style="margin-top:24px">' + prose(data.catalog.notice) + '</p>';
    return html;
  };

  views.compliance = function () {
    var r = result(), stds = data.catalog.crosswalk.standards;
    var shown = Object.keys(stds).filter(function (k) { return state.settings.standards.indexOf(k) >= 0 && Object.keys(stds[k].map).length; });
    if (!shown.length) return '<div class="empty">No publication is chosen. <a href="#settings">Choose one in the settings</a> to fill this view.</div>';
    if (shown.indexOf(state.ui.standard) < 0) state.ui.standard = shown[0];
    var view = ICS.crosswalk(data.catalog, r, state.ui.standard);
    var html = '<p class="lede">The same assessment, regrouped under the families of other publications. These are family-level cross-references that show where to look. They are not a statement of compliance.</p>' +
      '<div class="filters" role="group" aria-label="Publication" style="margin-bottom:24px">' +
      shown.map(function (k) { return '<button class="btn line" data-std="' + k + '" aria-pressed="' + (k === state.ui.standard) + '">' + esc(stds[k].name) + '</button>'; }).join('') + '</div>';
    if (!view.rows.length) return html + '<div class="empty">Nothing has been assessed yet. <a href="#assessment">Answer the assessment</a> to fill this view.</div>';
    html += '<section class="panel"><div class="panel-head"><h3>' + esc(view.name) + '</h3><span class="small quiet">' + esc(state.site) + '</span></div><div class="scroll"><table class="data cards"><thead><tr><th>' +
      esc(view.label) + '</th><th>Derived from</th><th class="num">Score</th><th style="width:34%"></th></tr></thead><tbody>' +
      view.rows.map(function (row) {
        return '<tr><td class="lead">' + esc(row.family) + '</td><td data-label="Derived from">' + row.from.join(', ') + '</td><td class="num" data-label="Score"><b>' + pct(row.score) +
          '</b></td><td><div class="meter' + (row.score < 50 ? ' low' : '') + '" style="grid-template-columns:1fr;padding:6px 0"><div class="track"><div class="fill" style="width:' + row.score + '%"></div></div></div></td></tr>';
      }).join('') + '</tbody></table></div></section>';
    return html;
  };

  views.network = function () {
    var error = '';
    try { ICS.defaultPlan(state.settings.baseCidr); } catch (e) { error = e.message; }
    var p = plan(), ro = readOnly(), edited = !!state.settings.conduits;
    var findings = ICS.review(p, data.names);
    var rules = ICS.render(p, state.ui.format, data.names);
    var ext = { iptables: 'sh', nftables: 'nft', asa: 'txt', json: 'json' }[state.ui.format];
    var named = {};
    p.zones.forEach(function (z) { named[z.key] = z.name; });
    var zoneOptions = p.zones.map(function (z) { return '<option value="' + z.key + '">' + z.level + ' ' + esc(z.name) + '</option>'; }).join('');
    return '<p class="lede">Seven zones on the Purdue reference model with an industrial DMZ. Everything is dropped and logged unless a conduit allows it. Add or remove conduits to match your plant, and the plan is reviewed as you go.</p>' +
      '<div class="stackv"><section class="panel"><div class="form wide"><label class="field"><span>Base network</span><input class="mono" type="text" id="cidr" value="' + esc(state.settings.baseCidr) +
      '" spellcheck="false" aria-describedby="cidr-error"></label><label class="field"><span>Rule format</span><select id="format">' +
      [['iptables', 'iptables script'], ['nftables', 'nftables ruleset'], ['asa', 'Cisco ASA access list'], ['json', 'JSON plan']].map(function (f) {
        return '<option value="' + f[0] + '"' + (f[0] === state.ui.format ? ' selected' : '') + '>' + f[1] + '</option>';
      }).join('') + '</select></label><div class="actions"><button class="btn" data-act="download-rules" data-ext="' + ext + '">Download rules</button><button class="btn line" data-act="copy-rules">Copy</button>' +
      '<button class="btn line" data-act="download-zones">Zones file for the CLI</button></div></div>' +
      '<p class="small" id="cidr-error" role="alert" style="color:var(--a1-text);margin-top:8px">' + esc(error) + '</p></section>' +
      '<section class="panel"><div class="panel-head"><h3>Plan review</h3><span class="small quiet">' + (edited ? 'Edited plan' : 'Default plan') + '</span></div>' +
      (findings.length ? findings.map(function (f) {
        return '<div class="incident" style="grid-template-columns:96px minmax(0,1fr)">' + sev(f.severity) + '<div class="title" style="font-weight:500">' + esc(f.text) + '</div></div>';
      }).join('') : '<p class="quiet">No conduit bypasses the DMZ, skips a level or carries a fieldbus protocol across the DMZ.</p>') + '</section>' +
      '<div class="cols"><section class="panel"><div class="panel-head"><h3>Allowed conduits</h3>' +
      (edited && !ro ? '<button class="linkbtn small" data-act="reset-conduits">Restore the default conduits</button>' : '') + '</div><div class="scroll"><table class="data cards"><thead><tr><th>From</th><th>To</th><th>Service</th><th>Purpose</th>' + (ro ? '' : '<th></th>') + '</tr></thead><tbody>' +
      p.conduits.map(function (c, i) {
        return '<tr><td data-label="From">' + esc(named[c.from] || c.from) + '</td><td data-label="To">' + esc(named[c.to] || c.to) + '</td><td class="mono" data-label="Service">' + c.proto + '/' + c.ports.join(', ') + '</td><td data-label="Purpose">' + esc(c.note) + '</td>' +
          (ro ? '' : '<td class="act"><button class="linkbtn small" data-act="remove-conduit" data-index="' + i + '" aria-label="Remove the conduit from ' + esc(named[c.from] || c.from) + ' to ' + esc(named[c.to] || c.to) + '">Remove</button></td>') + '</tr>';
      }).join('') + '</tbody></table></div>' +
      (ro ? '' : '<form class="form" id="conduit-form" style="margin-top:24px"><label class="field"><span>From</span><select id="c-from">' + zoneOptions + '</select></label>' +
        '<label class="field"><span>To</span><select id="c-to">' + zoneOptions + '</select></label>' +
        '<label class="field"><span>Protocol</span><select id="c-proto"><option>tcp</option><option>udp</option></select></label>' +
        '<label class="field"><span>Ports</span><input class="mono" type="text" id="c-ports" placeholder="502, 44818" spellcheck="false"></label>' +
        '<label class="field"><span>Purpose</span><input type="text" id="c-note"></label>' +
        '<div class="actions"><button class="btn line" type="submit">Add conduit</button></div></form><p class="small" id="conduit-error" role="alert" style="color:var(--a1-text);margin-top:8px"></p>') +
      '</section><section class="panel"><h3>Zones</h3><table class="data"><thead><tr><th>Level</th><th>Zone</th><th>Subnet</th></tr></thead><tbody>' +
      p.zones.map(function (z) { return '<tr><td><b>' + z.level + '</b></td><td>' + z.name + '</td><td class="mono">' + z.cidr + '</td></tr>'; }).join('') +
      '</tbody></table></section></div>' +
      '<section class="panel"><div class="panel-head"><h3>Firewall rules</h3><span class="small quiet">Review before use and test in a maintenance window</span></div><pre class="out" id="rules" tabindex="0">' + esc(rules) + '</pre></section></div>';
  };

  views.protocols = function () {
    var words = { none: 'None', optional: 'Optional, often off', 'built-in': 'Built in' };
    return '<p class="lede">' + esc(data.protocols.notice) + '</p><section class="panel">' + data.protocols.protocols.map(function (p) {
      return '<article class="proto"><div><h3>' + esc(p.name) + '</h3>' + sev(p.risk, p.risk.charAt(0).toUpperCase() + p.risk.slice(1) + ' exposure') +
        '<dl class="facts"><dt>Ports</dt><dd class="mono">' + p.ports.map(function (x) { return x.port + '/' + x.transport; }).join(', ') + '</dd><dt>Authentication</dt><dd>' + words[p.auth] +
        '</dd><dt>Encryption</dt><dd>' + words[p.encryption] + '</dd></dl></div><div><p>' + esc(p.summary) + '</p><ul>' +
        p.hardening.map(function (h) { return '<li>' + esc(h) + '</li>'; }).join('') + '</ul><p class="small" style="margin-top:8px"><b>Watch for:</b> ' + esc(p.watch) + '</p></div></article>';
    }).join('') + '</section>';
  };

  views.incidents = function () {
    var f = state.ui.incidentFilter;
    var list = state.incidents.filter(function (i) { return f === 'all' || i.severity === f; });
    var t = state.traffic;
    return '<p class="lede">' + (state.own.incidents ? 'Findings from your own traffic.' : 'A sample timeline. Review a capture here, or load the JSON written by <code>ics-monitor --output</code>.') + '</p>' +
      '<section class="panel" style="margin-bottom:24px"><div class="panel-head"><h3>Review a capture</h3><span class="small quiet">Read in this browser, never uploaded</span></div>' +
      '<p class="small">Choose a pcap or pcapng file taken from a span port. Writes, stops, restarts and downloads are listed, with plain-text administration protocols and any flow your zone plan does not allow.</p>' +
      '<div class="actions"><button class="btn" data-act="pick-capture">Choose a capture file</button><input type="file" id="capture" accept=".pcap,.pcapng,.cap" hidden><span class="small quiet" id="capture-status"></span></div>' +
      (t ? '<div class="tiles" style="margin-top:16px"><div class="tile"><b>' + t.packets + '</b><span>packets</span></div><div class="tile"><b>' + t.duration + ' s</b><span>duration</span></div><div class="tile"><b>' + t.flows + '</b><span>flows</span></div>' +
        t.protocols.slice(0, 4).map(function (x) { return '<div class="tile"><b>' + x.packets + '</b><span>' + esc(x.protocol) + '</span></div>'; }).join('') + '</div>' : '') +
      '</section>' +
      '<div class="actions" style="justify-content:space-between;margin-bottom:24px"><div class="filters" role="group" aria-label="Priority">' +
      ['all', 'critical', 'high', 'medium', 'low'].map(function (k) {
        return '<button class="btn line" data-ifilter="' + k + '" aria-pressed="' + (k === f) + '">' + (k === 'all' ? 'All' : k.charAt(0).toUpperCase() + k.slice(1)) + '</button>';
      }).join('') + '</div>' + (state.own.incidents ? '<button class="btn line" data-act="sample-incidents">Back to sample data</button>' : '') + '</div>' +
      '<section class="panel">' + (list.length ? list.map(function (i) {
        return '<div class="incident"><span class="when">' + esc(i.time) + '</span>' + sev(i.severity) + '<div><div class="title">' + esc(i.title) + '</div><div class="detail">' + esc(i.detail) + '</div></div></div>';
      }).join('') : '<div class="empty">No incidents at this priority.</div>') + '</section>';
  };

  function assetTable(list) {
    return '<div class="scroll"><table class="data cards"><thead><tr><th>Device</th><th>Type</th><th>Level</th><th>Address</th><th>Protocol</th><th>Firmware</th><th>Finding</th></tr></thead><tbody>' +
      list.map(function (a) {
        return '<tr><td class="lead">' + esc(a.name) + '<div class="small quiet" style="font-weight:400">' + esc([a.id, a.vendor].filter(Boolean).join(', ')) + '</div></td><td data-label="Type">' + esc(a.type) +
          '</td><td data-label="Level">' + esc(a.level) + '</td><td class="mono" data-label="Address">' + esc(a.address) + '</td><td data-label="Protocol"><span>' + esc(a.protocol) + (a.port ? ' <span class="mono quiet">' + a.port + '</span>' : '') + '</span>' +
          '</td><td data-label="Firmware">' + esc(a.firmware) + '</td><td data-label="Finding"><span>' + (a.finding ? sev('high', a.finding) : '<span class="quiet">None</span>') + (a.status === 'offline' ? ' <span class="chip">offline</span>' : '') + '</span></td></tr>';
      }).join('') + '</tbody></table></div>';
  }

  views.assets = function () {
    var f = state.ui.assetFilter;
    var levels = LEVELS.map(function (l) { return l[0]; }).filter(function (l) { return state.assets.some(function (a) { return a.level === l; }); });
    var list = state.assets.filter(function (a) { return f === 'all' || (f === 'findings' ? a.finding : a.level === f); });
    return '<p class="lede">' + (state.own.assets ? 'Devices from the inventory you loaded.' : 'A sample inventory. Load the JSON written by <code>ics-harden assets --output</code> to see your own devices.') + '</p>' +
      '<div class="actions" style="justify-content:space-between;margin-bottom:24px"><div class="filters" role="group" aria-label="Filter">' +
      [['all', 'All ' + state.assets.length], ['findings', 'With findings']].concat(levels.map(function (l) { return [l, l]; })).map(function (k) {
        return '<button class="btn line" data-afilter="' + k[0] + '" aria-pressed="' + (k[0] === f) + '">' + k[1] + '</button>';
      }).join('') + '</div><div class="actions"><button class="btn line" data-act="export-assets">Export CSV</button>' +
      (state.own.assets ? '<button class="btn line" data-act="sample-assets">Back to sample data</button>' : '') + '</div></div><section class="panel">' +
      (list.length ? assetTable(list) : '<div class="empty">No devices match this filter.</div>') + '</section>';
  };

  function cliPanel(intro, command) {
    return '<section class="panel"><h3>Run it on your network</h3><p class="small">' + intro + '</p><div class="cmd"><code id="cli">' + esc(command) +
      '</code><button class="btn line" data-act="copy-cli">Copy</button></div><p class="small quiet" style="margin-top:12px">A web page cannot reach your control network, so scanning is done by the command line tool. It asks you to confirm authorisation, refuses public ranges by default, and sends only connection attempts and identity queries.</p></section>';
  }

  views.discovery = function () {
    var ids = data.protocols.protocols.filter(function (p) { return p.ports.some(function (x) { return x.transport === 'tcp'; }); });
    return '<p class="lede">Identify control system devices by the industrial protocols they answer on.</p><div class="stackv">' +
      '<section class="panel"><div class="form"><label class="field"><span>Range</span><input class="mono" type="text" id="d-range" value="' + esc(plan().zones[5].cidr) + '" spellcheck="false"></label>' +
      '<label class="field"><span>Protocol</span><select id="d-proto"><option value="">All protocols</option>' + ids.map(function (p) { return '<option value="' + p.id + '">' + esc(p.name) + '</option>'; }).join('') + '</select></label>' +
      '<label class="check"><input type="checkbox" id="d-ident"' + (state.settings.active ? ' checked' : '') + '> Ask for device identity</label>' +
      '<div class="actions"><button class="btn" data-act="run-discovery">Run on the sample plant</button></div></div></section>' +
      '<div id="d-cli"></div><div id="d-out"></div></div>';
  };

  views.scanner = function () {
    return '<p class="lede">Find hosts that expose industrial protocol ports, the first step before any deeper review.</p><div class="stackv">' +
      '<section class="panel"><div class="form"><label class="field"><span>Target</span><input class="mono" type="text" id="s-target" value="' + esc(plan().zones[4].cidr) + '" spellcheck="false"></label>' +
      '<label class="field"><span>Scan type</span><select id="s-type"><option value="quick">Quick: six common ports</option><option value="full">Full: every port in the protocol reference</option></select></label>' +
      '<div class="actions"><button class="btn" data-act="run-scan">Run on the sample plant</button></div></div></section><div id="s-cli"></div><div id="s-out"></div></div>';
  };

  views.snmp = function () {
    var hosts = Object.keys(data.sample.snmp);
    return '<p class="lede">Check how a device is configured for SNMP. The checks on version and community string apply to whatever you enter. Device readings come from the sample plant.</p><div class="stackv">' +
      '<section class="panel"><div class="form"><label class="field"><span>Device</span><select id="n-host">' + hosts.map(function (h) { return '<option value="' + h + '">' + esc(data.sample.snmp[h].name + ', ' + h) + '</option>'; }).join('') + '</select></label>' +
      '<label class="field"><span>Version in use</span><select id="n-ver"><option value="v2c">SNMPv2c</option><option value="v3"' + (state.settings.snmpVersion === 'v3' ? ' selected' : '') + '>SNMPv3</option><option value="v1">SNMPv1</option></select></label>' +
      '<label class="field"><span>Community string</span><input class="mono" type="text" id="n-comm" value="public" spellcheck="false"></label>' +
      '<div class="actions"><button class="btn" data-act="run-snmp">Check device</button></div></div></section><div id="n-out"></div></div>';
  };

  views.settings = function () {
    var s = state.settings, ro = readOnly(), dis = ro ? ' disabled' : '';
    function num(key, label, min, max) { return '<label class="field"><span>' + label + '</span><input type="number" data-set="' + key + '" value="' + s[key] + '" min="' + min + '" max="' + max + '"' + dis + '></label>'; }
    function chk(key, label) { return '<label class="check"><input type="checkbox" data-set="' + key + '"' + (s[key] ? ' checked' : '') + dis + '> ' + label + '</label>'; }
    function sel(key, label, options) {
      return '<label class="field"><span>' + label + '</span><select data-set="' + key + '"' + dis + '>' + options.map(function (o) { return '<option' + (s[key] === o ? ' selected' : '') + '>' + o + '</option>'; }).join('') + '</select></label>';
    }
    var stds = data.catalog.crosswalk.standards;
    return '<p class="lede">Settings are kept in this browser only.' + (ro ? ' You are signed in as analyst, so they are read-only.' : '') + '</p><div class="cols even">' +
      '<section class="panel"><h3>Scan defaults</h3><div class="stackv" style="gap:12px"><label class="field"><span>Base network of the plant</span><input class="mono" type="text" data-set="baseCidr" value="' + esc(s.baseCidr) + '"' + dis + '></label>' +
      num('timeout', 'Connection timeout, seconds', 1, 30) + num('workers', 'Hosts scanned in parallel', 1, 16) +
      chk('classify', 'Take the Purdue level of a loaded device from the zone plan') + chk('active', 'Ask for device identity in Discovery') + '</div></section>' +
      '<section class="panel"><h3>SNMP policy</h3><div class="stackv" style="gap:12px">' + sel('snmpVersion', 'Expected version', ['v3', 'v2c']) + sel('snmpAuth', 'SNMPv3 authentication', ['SHA-256', 'SHA-1', 'MD5']) +
      sel('snmpPriv', 'SNMPv3 privacy', ['AES-256', 'AES-128', 'DES']) + chk('flagOldSnmp', 'Flag SNMPv1 and v2c as a finding') + chk('flagCommunity', 'Flag default community strings') + '</div></section>' +
      '<section class="panel"><h3>Alert thresholds</h3><div class="stackv" style="gap:12px">' + num('cpu', 'CPU load, percent', 1, 100) + num('memory', 'Memory use, percent', 1, 100) + num('errors', 'Interface errors, count', 0, 1000) + '</div></section>' +
      '<section class="panel"><h3>Publications shown under Compliance</h3><div>' + Object.keys(stds).filter(function (k) { return Object.keys(stds[k].map).length; }).map(function (k) {
        return '<label class="check"><input type="checkbox" data-std-set="' + k + '"' + (s.standards.indexOf(k) >= 0 ? ' checked' : '') + dis + '> ' + esc(stds[k].name) + '</label>';
      }).join('') + '</div><div class="actions" style="margin-top:16px"><button class="btn line" data-act="export-settings">Export settings</button>' +
      (ro ? '' : '<button class="btn line" data-act="reset-all">Reset settings and stored data</button>') + '</div></section></div>';
  };

  /* ---------- Sample runs for the three device views ---------- */
  // What the settings change in the command, left out where it is what the command does anyway.
  function pace() {
    var s = state.settings;
    return (s.timeout === DEFAULT_SETTINGS.timeout ? '' : ' --timeout ' + s.timeout) + (s.workers === DEFAULT_SETTINGS.workers ? '' : ' --workers ' + s.workers);
  }
  // The sample devices that a run on this range would hear from, or nothing when the text is not a range.
  function answering(range, ports) {
    if (ICS.inRange('0.0.0.0', range) === null) return null;
    return data.sample.assets.filter(function (a) { return a.status !== 'offline' && ICS.inRange(a.address, range) && ports.indexOf(a.port) >= 0; });
  }
  function tcpPorts(protocols) {
    return protocols.reduce(function (all, p) { return all.concat(p.ports.filter(function (x) { return x.transport === 'tcp'; }).map(function (x) { return x.port; })); }, []);
  }
  function nothing(list) {
    return '<section class="panel"><div class="empty">' + (list ? 'No device of the sample plant answers on that range.' : 'That is not an address or a network, such as 10.100.60.0/24.') + '</div></section>';
  }
  function scanCommand() {
    var t = $('s-target').value.trim(), type = $('s-type').value;
    $('s-cli').innerHTML = cliPanel('The same scan against your own range:', 'ics-scan --target ' + t + ' --type ' + type + pace() + ' --output scan.json');
  }
  function discoveryCommand() {
    var cmd = 'ics-harden assets --cidr ' + $('d-range').value.trim();
    if ($('d-proto').value) cmd += ' --protocols ' + $('d-proto').value;
    if (!$('d-ident').checked) cmd += ' --no-identify';
    cmd += pace();
    $('d-cli').innerHTML = cliPanel('The same discovery against your own range, then load <code>inventory.json</code> here:', cmd + ' --output inventory.json');
  }
  function runDiscovery() {
    var id = $('d-proto').value, proto = data.protocols.protocols.filter(function (p) { return p.id === id; })[0];
    var list = answering($('d-range').value, tcpPorts(proto ? [proto] : data.protocols.protocols));
    if (!list || !list.length) { $('d-out').innerHTML = nothing(list); return; }
    $('d-out').innerHTML = '<section class="panel"><div class="panel-head"><h3>' + count(list.length, 'device') + ' of the sample plant</h3><span class="small quiet">Hardcoded sample data</span></div>' + assetTable(list) + '</section>';
  }
  function runScan() {
    var quick = [102, 502, 2404, 4840, 20000, 44818];
    var list = answering($('s-target').value, $('s-type').value === 'full' ? tcpPorts(data.protocols.protocols) : quick);
    if (!list || !list.length) { $('s-out').innerHTML = nothing(list); return; }
    $('s-out').innerHTML = '<section class="panel"><div class="panel-head"><h3>' + count(list.length, 'host') + ' with an industrial port open</h3><span class="small quiet">Hardcoded sample data</span></div><div class="scroll"><table class="data cards"><thead><tr><th>Address</th><th>Port</th><th>Protocol</th><th>Device</th><th>Level</th></tr></thead><tbody>' +
      list.map(function (a) { return '<tr><td class="mono lead">' + a.address + '</td><td class="mono" data-label="Port">' + a.port + '/tcp</td><td data-label="Protocol">' + esc(a.protocol) + '</td><td data-label="Device">' + esc(a.vendor) + '</td><td data-label="Level">' + a.level + '</td></tr>'; }).join('') +
      '</tbody></table></div></section>';
  }
  function runSnmp() {
    var d = data.sample.snmp[$('n-host').value], ver = $('n-ver').value, comm = $('n-comm').value.trim(), s = state.settings;
    var checks = [];
    if (ver === 'v3') checks.push(['ok', 'SNMPv3 in use', 'Authentication ' + s.snmpAuth + ', privacy ' + s.snmpPriv + ' under the current policy.']);
    else checks.push([s.flagOldSnmp ? 'high' : 'low', 'SNMP' + ver + ' sends the community string and all data in plain text', 'Move the device to SNMPv3 with authentication and privacy, or restrict SNMP to a management VLAN.']);
    if (ver !== 'v3') {
      var isDefault = /^(public|private|admin|snmp|community)$/i.test(comm);
      checks.push(isDefault ? [s.flagCommunity ? 'critical' : 'low', 'Default community string "' + comm + '"', 'Anyone on the segment can read the device, and write to it if the string has write access. Change it and remove write access.']
        : ['ok', 'Community string is not a known default', 'Keep it out of documents and scripts, and rotate it when staff change.']);
    }
    if (ver === 'v3' && /MD5|SHA-1/.test(s.snmpAuth)) checks.push(['medium', s.snmpAuth + ' authentication is weak', 'Use SHA-256 or stronger where the device supports it.']);
    if (ver === 'v3' && s.snmpPriv === 'DES') checks.push(['medium', 'DES privacy is weak', 'Use AES where the device supports it.']);
    function tile(value, unit, label, limit) { return '<div class="tile' + (limit && value >= limit ? ' warn' : '') + '"><b>' + value + unit + '</b><span>' + label + '</span></div>'; }
    $('n-out').innerHTML = '<div class="stackv"><section class="panel"><h3>SNMP configuration checks</h3>' + checks.map(function (c) {
      return '<div class="incident" style="grid-template-columns:96px minmax(0,1fr)">' + (c[0] === 'ok' ? '<span class="quiet">Pass</span>' : sev(c[0])) + '<div><div class="title">' + esc(c[1]) + '</div><div class="detail">' + esc(c[2]) + '</div></div></div>';
    }).join('') + '</section><div class="cols even"><section class="panel"><div class="panel-head"><h3>' + esc(d.name) + '</h3><span class="small quiet">Hardcoded sample data</span></div><div class="tiles" style="margin-bottom:16px">' +
      tile(d.cpu, '%', 'CPU load', s.cpu) + tile(d.memory, '%', 'Memory', s.memory) + tile(d.temperature, ' °C', 'Temperature') +
      '</div><dl class="kv"><dt>sysDescr</dt><dd>' + esc(d.descr) + '</dd><dt>sysContact</dt><dd>' + esc(d.contact) + '</dd><dt>sysLocation</dt><dd>' + esc(d.location) + '</dd><dt>sysUpTime</dt><dd>' + esc(d.uptime) + '</dd></dl></section>' +
      '<section class="panel"><h3>Interfaces</h3><table class="data"><thead><tr><th>Interface</th><th>State</th><th>Speed</th><th class="num">Errors</th></tr></thead><tbody>' + d.interfaces.map(function (i) {
        return '<tr><td>' + esc(i[0]) + '</td><td>' + i[1] + '</td><td>' + esc(i[2]) + '</td><td class="num">' + (i[3] > s.errors ? sev('medium', String(i[3])) : i[3]) + '</td></tr>';
      }).join('') + '</tbody></table></section></div></div>';
  }

  /* ---------- Loading reports ---------- */
  function loadReport(text) {
    var doc;
    try { doc = JSON.parse(text); } catch (e) { toast('That file is not JSON. Load a file written with --output.'); return; }
    var kind = doc && doc.kind;
    if (kind === 'ics-hardening/assessment' || (doc && doc.answers && !kind)) {
      var known = {}, answers = {};
      data.catalog.groups.forEach(function (g) { g.controls.forEach(function (c) { known[c.id] = 1; }); });
      Object.keys(doc.answers || {}).forEach(function (k) { if (known[k] && /^(met|partial|unmet|na)$/.test(doc.answers[k])) answers[k] = doc.answers[k]; });
      state.answers = answers; state.site = String(doc.site || ''); state.own.assessment = true;
      save(); location.hash = '#assessment'; render(); toast('Assessment loaded: ' + count(Object.keys(answers).length, 'answer'));
    } else if (kind === 'ics-hardening/inventory') {
      var rows = [];
      (doc.hosts || []).forEach(function (h) {
        (h.services || []).forEach(function (s) {
          rows.push({ id: '', name: [s.vendor, s.product].filter(Boolean).join(' ') || s.protocol, type: '', vendor: s.vendor || '', level: state.settings.classify ? levelOf(h.address) : '', protocol: s.protocol,
            port: s.port, address: h.address, status: 'online', firmware: s.revision || '', finding: null });
        });
      });
      state.assets = rows; state.own.assets = true; state.ui.assetFilter = 'all';
      save(); location.hash = '#assets'; render(); toast('Inventory loaded: ' + count(rows.length, 'service'));
    } else if (kind === 'ics-hardening/traffic-review') {
      showTraffic(doc); toast('Traffic review loaded: ' + count(state.incidents.length, 'finding'));
    } else {
      toast('Unrecognised file. Load an assessment, inventory or traffic review written with --output.');
    }
  }

  function reviewCapture(file) {
    if (!file) return;
    if (file.size > 150e6) { toast('That capture is larger than 150 MB. Split it first, or use ics-monitor on the command line.'); return; }
    $('capture-status').textContent = 'Reading ' + file.name;
    var reader = new FileReader();
    reader.onerror = function () { toast('The file could not be read.'); };
    reader.onload = function () {
      var review;
      try { review = ICSTraffic.analyse(ICSTraffic.read(reader.result), data.names, plan()); }
      catch (err) { $('capture-status').textContent = ''; toast(err.capture ? err.message : 'That file could not be read as a capture.'); return; }
      showTraffic(review);
      toast(count(review.findings.length, 'finding') + ' in ' + count(review.packets, 'packet'));
    };
    reader.readAsArrayBuffer(file);
  }
  function showTraffic(review) {
    state.incidents = (review.findings || []).map(function (f) {
      return { time: 'From capture', severity: /^(critical|high|medium|low)$/.test(f.severity) ? f.severity : 'low', title: String(f.text || ''), detail: (f.count || 0) + (f.count === 1 ? ' packet, ' : ' packets, ') + String(f.type || '').replace('-', ' ') };
    });
    state.traffic = { packets: Number(review.packets) || 0, duration: Number(review.duration_seconds) || 0, flows: (review.flows || []).length,
      protocols: (review.protocols || []).slice(0, 6).map(function (x) { return { protocol: String(x.protocol), packets: Number(x.packets) || 0 }; }) };
    state.own.incidents = true; state.ui.incidentFilter = 'all';
    save();
    if (current() === 'incidents') render(); else location.hash = '#incidents';
  }

  /* ---------- Shell ---------- */
  function current() {
    var id = location.hash.replace('#', '');
    return views[id] ? id : 'overview';
  }
  function renderNav() {
    var id = current(), counts = openFindings(), urgent = counts.critical + counts.high;
    $('nav').innerHTML = NAV.map(function (group) {
      return '<div><p class="group-name">' + group[0] + '</p>' + group[1].map(function (item) {
        return '<a class="nav" href="#' + item[0] + '"' + (item[0] === id ? ' aria-current="page"' : '') + '>' + item[1] +
          (item[0] === 'incidents' && urgent ? '<span class="count" aria-label="' + urgent + ' critical or high">' + urgent + '</span>' : '') + '</a>';
      }).join('') + '</div>';
    }).join('');
  }
  function render() {
    var id = current();
    $('title').textContent = TITLES[id];
    document.title = TITLES[id] + ' | ICS/IoT/OT Hardening Framework';
    var own = state.own.assessment || state.own.assets || state.own.incidents;
    var all = state.own.assessment && state.own.assets && state.own.incidents;
    $('source').textContent = all ? 'Your data' : own ? 'Your data and sample data' : 'Sample data';
    $('source').className = 'source' + (all ? ' own' : '');
    $('source').title = own ? 'Parts you have not loaded still show the sample plant.' : data.sample.notice;
    renderNav();
    $('view').innerHTML = views[id]();
    if (id === 'assessment') updateScore();
    if (id === 'scanner') scanCommand();
    if (id === 'discovery') discoveryCommand();
    if (id === 'snmp') runSnmp();
    $('shell').classList.remove('menu-open');
    $('menu').setAttribute('aria-expanded', 'false');
  }
  function updateScore() {
    var r = result();
    $('live-score').textContent = pct(r.score);
    $('live-counts').textContent = r.counts.met + ' met, ' + r.counts.partial + ' partial, ' + r.counts.unmet + ' not met, ' + r.counts.na + ' not applicable, ' + r.counts.not_assessed + ' not assessed';
    r.groups.forEach(function (g) {
      var el = document.querySelector('[data-gscore="' + g.id + '"]');
      if (el) el.textContent = pct(g.score);
    });
  }
  function applyTheme() {
    var t = state.settings.theme;
    if (t === 'auto') t = window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    document.documentElement.dataset.theme = t;
    $('theme').value = state.settings.theme;
  }
  function enter(role) {
    state.role = role;
    try { sessionStorage.setItem(STORE + '-role', role); } catch (e) { /* ignore */ }
    $('signin').hidden = true; $('shell').hidden = false;
    $('who').textContent = role === 'admin' ? 'Signed in as admin' : 'Analyst, read-only';
    render();
  }
  function leave() {
    state.role = null;
    try { sessionStorage.removeItem(STORE + '-role'); } catch (e) { /* ignore */ }
    $('shell').hidden = true; $('signin').hidden = false;
    $('login-user').value = ''; $('login-pass').value = ''; $('login-error').textContent = '';
    document.title = 'ICS/IoT/OT Hardening Framework';
  }

  var actions = {
    'export-answers': function () {
      var r = result();
      download('assessment.json', JSON.stringify({ kind: 'ics-hardening/assessment', version: VERSION, site: state.site, score: r.score, answers: state.answers }, null, 2) + '\n', 'application/json');
      toast('Saved assessment.json. Score it with: ics-harden assess --answers assessment.json');
    },
    'clear-answers': function () { state.answers = {}; state.site = ''; state.own.assessment = true; save(); render(); },
    'sample-answers': function () { useSample('assessment'); save(); render(); },
    'sample-assets': function () { useSample('assets'); state.ui.assetFilter = 'all'; save(); render(); },
    'sample-incidents': function () { useSample('incidents'); save(); render(); },
    'work-list': function () {
      var r = result();
      if (!r.gaps.length) { toast('No gaps among the assessed controls, so there is nothing to list.'); return; }
      download('hardening-plan.md', ICS.hardeningPlan('moderate', r, state.site), 'text/markdown');
    },
    'download-zones': function () { download('zones.yml', ICS.toYaml(plan()), 'text/yaml'); },
    'remove-conduit': function (el) {
      var list = plan().conduits;
      list.splice(Number(el.dataset.index), 1);
      state.settings.conduits = list; save(); render();
    },
    'reset-conduits': function () { state.settings.conduits = null; save(); render(); },
    'pick-capture': function () { $('capture').click(); },
    'download-rules': function (el) { download('ics-zones.' + el.dataset.ext, $('rules').textContent); },
    'copy-rules': function () { copy($('rules').textContent, 'Rules copied'); },
    'copy-cli': function () { copy($('cli').textContent, 'Command copied'); },
    'run-discovery': runDiscovery,
    'run-scan': runScan,
    'run-snmp': runSnmp,
    'export-assets': function () {
      var cols = ['id', 'name', 'type', 'vendor', 'level', 'address', 'port', 'protocol', 'firmware', 'status', 'finding'];
      var csv = [cols.join(',')].concat(state.assets.map(function (a) {
        return cols.map(function (c) { var v = a[c] == null ? '' : String(a[c]); return /^[=+\-@]/.test(v) ? '"\'' + v.replace(/"/g, '""') + '"' : '"' + v.replace(/"/g, '""') + '"'; }).join(',');
      })).join('\n') + '\n';
      download('assets.csv', csv, 'text/csv');
    },
    'export-settings': function () { download('ics-hardening-settings.json', JSON.stringify(state.settings, null, 2) + '\n', 'application/json'); },
    'reset-all': function () {
      try { localStorage.removeItem(STORE); } catch (e) { /* ignore */ }
      state.settings = JSON.parse(JSON.stringify(DEFAULT_SETTINGS));
      restore(); applyTheme(); render(); toast('Settings and stored data reset');
    }
  };

  function wire() {
    $('signin-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var u = $('login-user').value.trim(), p = $('login-pass').value;
      if (ACCOUNTS[u] && ACCOUNTS[u] === p) enter(u);
      else $('login-error').textContent = u || p ? 'That user name and password do not match a demo account. Use one of the buttons below.' : 'Enter a user name and password, or use one of the buttons below.';
    });
    document.querySelectorAll('[data-demo]').forEach(function (b) { b.addEventListener('click', function () { enter(b.dataset.demo); }); });
    $('signout').addEventListener('click', leave);
    // The tour walks through the overview, so it opens the sample plant first.
    document.addEventListener('click', function (e) {
      var button = e.target.closest && e.target.closest('[data-tour]');
      if (!button) return;
      $('shell').classList.remove('menu-open');
      if (state.role && current() === 'overview') return;
      e.preventDefault(); e.stopImmediatePropagation();
      history.replaceState(null, '', '#overview');
      if (state.role) render(); else enter('admin');
      window.scrollTo(0, 0);
      setTimeout(function () { button.click(); }, 0);
    }, true);
    $('menu').addEventListener('click', function () {
      var open = $('shell').classList.toggle('menu-open');
      $('menu').setAttribute('aria-expanded', String(open));
    });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { $('shell').classList.remove('menu-open'); $('menu').setAttribute('aria-expanded', 'false'); } });
    $('shell').addEventListener('click', function (e) { if ($('shell').classList.contains('menu-open') && !$('rail').contains(e.target) && e.target !== $('menu')) $('shell').classList.remove('menu-open'); });
    $('theme').addEventListener('change', function () { state.settings.theme = $('theme').value; applyTheme(); save(); });
    if (window.matchMedia) matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme);
    $('load').addEventListener('click', function () { $('file').click(); });
    $('file').addEventListener('change', function () {
      var f = $('file').files[0];
      if (!f) return;
      if (f.size > 5e6) { toast('That file is larger than 5 MB, which is more than a report should be.'); return; }
      var reader = new FileReader();
      reader.onload = function () { loadReport(String(reader.result)); $('file').value = ''; };
      reader.readAsText(f);
    });
    window.addEventListener('hashchange', function () { if (state.role) { render(); window.scrollTo(0, 0); $('title').focus({ preventScroll: true }); } });

    var view = $('view');
    view.addEventListener('click', function (e) {
      var el = e.target.closest('[data-act],[data-std],[data-ifilter],[data-afilter]');
      if (!el) return;
      if (el.dataset.act) actions[el.dataset.act](el);
      else if (el.dataset.std) { state.ui.standard = el.dataset.std; save(); render(); }
      else if (el.dataset.ifilter) { state.ui.incidentFilter = el.dataset.ifilter; render(); }
      else if (el.dataset.afilter) { state.ui.assetFilter = el.dataset.afilter; render(); }
    });
    view.addEventListener('submit', function (e) {
      if (e.target.id !== 'conduit-form') return;
      e.preventDefault();
      if (readOnly()) return;
      var p = plan();
      try {
        p.conduits.push(ICS.conduit(p, $('c-from').value, $('c-to').value, $('c-proto').value, $('c-ports').value, $('c-note').value));
      } catch (err) { $('conduit-error').textContent = err.message; return; }
      state.settings.conduits = p.conduits; save(); render();
    });
    view.addEventListener('toggle', function (e) { if (e.target.dataset && e.target.dataset.group) state.ui.open[e.target.dataset.group] = e.target.open; }, true);
    view.addEventListener('change', function (e) {
      var t = e.target;
      if (t.id === 'capture') { reviewCapture(t.files[0]); return; }
      if (t.type === 'radio' && !readOnly()) { state.answers[t.name] = t.value; state.own.assessment = true; save(); updateScore(); renderNav(); $('source').textContent = 'Your data and sample data'; }
      else if (t.id === 'format') { state.ui.format = t.value; save(); render(); }
      else if (t.id === 'cidr') { state.settings.baseCidr = t.value.trim(); save(); render(); }
      else if (t.id === 's-target' || t.id === 's-type') scanCommand();
      else if (t.id === 'd-range' || t.id === 'd-proto' || t.id === 'd-ident') discoveryCommand();
      else if (t.id === 'n-host' || t.id === 'n-ver' || t.id === 'n-comm') runSnmp();
      else if (t.id === 'site' && !readOnly()) { state.site = t.value; state.own.assessment = true; save(); }
      else if (t.dataset.set && !readOnly()) {
        var key = t.dataset.set;
        state.settings[key] = t.type === 'checkbox' ? t.checked : t.type === 'number' ? Number(t.value) : t.value.trim();
        save();
      } else if (t.dataset.stdSet && !readOnly()) {
        var list = state.settings.standards.filter(function (k) { return k !== t.dataset.stdSet; });
        if (t.checked) list.push(t.dataset.stdSet);
        state.settings.standards = list; save();
      }
    });
  }

  function start() {
    $('ver').textContent = VERSION;
    Promise.all(['data/controls.json', 'data/protocols.json', 'data/sample.json'].map(function (u) {
      return fetch(u).then(function (r) { if (!r.ok) throw new Error(u); return r.json(); });
    })).then(function (docs) {
      data.catalog = docs[0]; data.protocols = docs[1]; data.sample = docs[2];
      data.names = ICS.portIndex(data.protocols.protocols);
      restore(); applyTheme(); wire();
      var wasCompact = compact();
      function drawHero() { $('hero-map').innerHTML = ICSDiagram.render(data.sample.assets, ICS.defaultPlan(DEFAULT_SETTINGS.baseCidr), { compact: compact(), notes: true }); }
      drawHero();
      window.addEventListener('resize', function () {
        if (compact() === wasCompact) return;
        wasCompact = compact(); drawHero();
        if (state.role && current() === 'overview') render();
      });
      var role = null;
      try { role = sessionStorage.getItem(STORE + '-role'); } catch (e) { role = null; }
      if (role === 'admin' || role === 'analyst') enter(role); else $('signin').hidden = false;
    }).catch(function () {
      document.body.innerHTML = '<p style="padding:24px;max-width:60ch">The dashboard could not load its data files. Open it through a web server, for example <code>python -m http.server --directory gui 8080</code>, and not as a file from disk.</p>';
    });
  }
  start();
})();

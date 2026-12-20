/* Capture review in the browser.
   This file mirrors src/ics_hardening/traffic.py. The test suite runs both on
   the same capture and compares the results, so change them together. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.ICSTraffic = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var MODBUS_WRITES = { 5: 'write single coil', 6: 'write single register', 15: 'write multiple coils',
    16: 'write multiple registers', 22: 'mask write register', 23: 'read/write multiple registers' };
  var MODBUS_OTHER = { 8: 'diagnostics', 90: 'vendor programming function' };
  var S7_JOBS = { 0x05: 'write variable', 0x1A: 'request download', 0x1B: 'download block', 0x1C: 'download ended',
    0x28: 'PLC control', 0x29: 'PLC stop' };
  var DNP3_FUNCS = { 2: 'write', 3: 'select', 4: 'operate', 5: 'direct operate', 6: 'direct operate, no ack',
    13: 'cold restart', 14: 'warm restart', 18: 'stop application' };
  var SEVERE = ['PLC stop', 'cold restart', 'warm restart', 'stop application', 'download block', 'request download',
    'vendor programming function'];
  var CLEARTEXT = { 21: 'FTP', 23: 'Telnet', 69: 'TFTP', 80: 'HTTP', 161: 'SNMP', 445: 'SMB' };

  function fail(message) { var e = new Error(message); e.capture = true; throw e; }

  /* Returns a list of [timestamp, linktype, Uint8Array]. */
  function read(buffer) {
    var bytes = new Uint8Array(buffer), view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (bytes.length < 24) fail('File is too short to be a capture.');
    var m = view.getUint32(0, false);
    if (m === 0x0A0D0D0A) return readPcapng(bytes, view);
    if (m === 0xD4C3B2A1) return readClassic(bytes, view, true, 1e6);
    if (m === 0x4D3CB2A1) return readClassic(bytes, view, true, 1e9);
    if (m === 0xA1B2C3D4) return readClassic(bytes, view, false, 1e6);
    if (m === 0xA1B23C4D) return readClassic(bytes, view, false, 1e9);
    return fail('Not a pcap or pcapng file.');
  }

  function readClassic(bytes, view, little, ticks) {
    var frames = [], linktype = view.getUint32(20, little), pos = 24;
    while (pos + 16 <= bytes.length) {
      var sec = view.getUint32(pos, little), frac = view.getUint32(pos + 4, little), caplen = view.getUint32(pos + 8, little);
      pos += 16;
      if (pos + caplen > bytes.length) break;
      frames.push([sec + frac / ticks, linktype, bytes.subarray(pos, pos + caplen)]);
      pos += caplen;
    }
    return frames;
  }

  function tsresol(view, start, end, little) {
    var pos = start;
    while (pos + 4 <= end) {
      var code = view.getUint16(pos, little), length = view.getUint16(pos + 2, little);
      if (code === 0) break;
      if (code === 9 && length >= 1) {
        var value = view.getUint8(pos + 4);
        return value & 0x80 ? Math.pow(2, value & 0x7F) : Math.pow(10, value);
      }
      pos += 4 + length + ((4 - length % 4) % 4);
    }
    return 1e6;
  }

  function readPcapng(bytes, view) {
    var frames = [], little = true, pos = 0, interfaces = [];
    while (pos + 12 <= bytes.length) {
      var type = view.getUint32(pos, little);
      if (type === 0x0A0D0D0A) {
        little = view.getUint32(pos + 8, true) === 0x1A2B3C4D;
        interfaces = [];
      }
      var length = view.getUint32(pos + 4, little);
      if (length < 12 || pos + length > bytes.length) break;
      var body = pos + 8, bodyLen = length - 12;
      if (type === 1 && bodyLen >= 8) {
        interfaces.push([view.getUint16(body, little), tsresol(view, body + 8, body + bodyLen, little)]);
      } else if (type === 6 && bodyLen >= 20) {
        var iface = view.getUint32(body, little), high = view.getUint32(body + 4, little), low = view.getUint32(body + 8, little);
        var caplen = view.getUint32(body + 12, little);
        if (iface < interfaces.length && 20 + caplen <= bodyLen) {
          frames.push([(high * 4294967296 + low) / interfaces[iface][1], interfaces[iface][0], bytes.subarray(body + 20, body + 20 + caplen)]);
        }
      } else if (type === 3 && bodyLen >= 4 && interfaces.length) {
        frames.push([0, interfaces[0][0], bytes.subarray(body + 4, body + bodyLen)]);
      }
      pos += length;
    }
    return frames;
  }

  function u16(f, i) { return (f[i] << 8) | f[i + 1]; }
  function ip(f, i) { return f[i] + '.' + f[i + 1] + '.' + f[i + 2] + '.' + f[i + 3]; }

  /* [src, dst, transport, sport, dport, payload] for IPv4 TCP or UDP, else null. */
  function decode(linktype, frame) {
    var offset;
    if (linktype === 1) {
      if (frame.length < 14) return null;
      var ethertype = u16(frame, 12);
      offset = 14;
      if (ethertype === 0x8100 && frame.length >= 18) { ethertype = u16(frame, 16); offset = 18; }
      if (ethertype !== 0x0800) return null;
    } else if (linktype === 113) {
      if (frame.length < 16 || u16(frame, 14) !== 0x0800) return null;
      offset = 16;
    } else if (linktype === 101 || linktype === 228) {
      offset = 0;
    } else {
      fail('Link type ' + linktype + ' is not supported. Capture on an Ethernet interface.');
    }
    var p = frame.subarray(offset);
    if (p.length < 20 || p[0] >> 4 !== 4) return null;
    var ihl = (p[0] & 0x0F) * 4, proto = p[9], seg = p.subarray(ihl);
    if (proto === 6 && seg.length >= 20) return [ip(p, 12), ip(p, 16), 'tcp', u16(seg, 0), u16(seg, 2), seg.subarray((seg[12] >> 4) * 4)];
    if (proto === 17 && seg.length >= 8) return [ip(p, 12), ip(p, 16), 'udp', u16(seg, 0), u16(seg, 2), seg.subarray(8)];
    return null;
  }

  function operation(dport, d) {
    if (dport === 502 && d.length >= 8 && d[2] === 0 && d[3] === 0) {
      return MODBUS_WRITES[d[7]] || MODBUS_OTHER[d[7]] || null;
    }
    if (dport === 102 && d.length >= 18 && d[0] === 0x03 && d[5] === 0xF0 && d[7] === 0x32) {
      if (d[8] === 0x01) return S7_JOBS[d[17]] || null;
    }
    if (dport === 20000 && d.length >= 13 && d[0] === 0x05 && d[1] === 0x64) return DNP3_FUNCS[d[12]] || null;
    return null;
  }

  function toInt(address) {
    var o = address.split('.').map(Number);
    return ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
  }
  function zoneOf(plan, address) {
    var n = toInt(address);
    for (var i = 0; i < plan.zones.length; i++) {
      var parts = plan.zones[i].cidr.split('/'), prefix = +parts[1];
      var mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
      if (((n & mask) >>> 0) === ((toInt(parts[0]) & mask) >>> 0)) return plan.zones[i].key;
    }
    return null;
  }
  function allowed(plan, from, to, proto, port) {
    return plan.conduits.some(function (c) { return c.from === from && c.to === to && c.proto === proto && c.ports.indexOf(port) >= 0; });
  }

  /* A counter that remembers first seen order, so ties sort the way Python's most_common does. */
  function Counter() { this.keys = []; this.map = {}; }
  Counter.prototype.add = function (key, value) {
    var k = JSON.stringify(key);
    if (!(k in this.map)) { this.map[k] = { key: key, n: 0 }; this.keys.push(k); }
    this.map[k].n++;
    if (value) this.map[k].value = value;
  };
  Counter.prototype.common = function () {
    var self = this;
    return this.keys.map(function (k, i) { return [self.map[k], i]; })
      .sort(function (a, b) { return (b[0].n - a[0].n) || (a[1] - b[1]); })
      .map(function (x) { return x[0]; });
  };

  /* names maps "tcp/502" to a protocol name (ICS.portIndex). plan may be null. */
  function analyse(frames, names, plan) {
    var flows = new Counter(), protocols = new Counter(), ops = new Counter(), cleartext = new Counter(), violations = new Counter();
    var packets = 0, decoded = 0, first = null, last = null;
    frames.forEach(function (f) {
      packets++;
      if (first === null) first = f[0];
      last = f[0];
      var pkt = decode(f[1], f[2]);
      if (pkt === null) return;
      decoded++;
      var src = pkt[0], dst = pkt[1], transport = pkt[2], sport = pkt[3], dport = pkt[4], payload = pkt[5];
      var name = names[transport + '/' + dport];
      if (!name && names[transport + '/' + sport]) return; // reply direction, already counted on the request
      flows.add([src, dst, transport, dport]);
      if (name) {
        protocols.add(name);
        if (payload.length) {
          var op = operation(dport, payload);
          if (op) ops.add([src, dst, dport === 102 ? 'S7comm' : name, op]);
        }
      } else if ((transport === 'tcp' && dport in CLEARTEXT) || (transport === 'udp' && (dport === 69 || dport === 161))) {
        cleartext.add([src, dst, CLEARTEXT[dport]]);
      }
      if (plan && (name || dport in CLEARTEXT)) {
        var sz = zoneOf(plan, src), dz = zoneOf(plan, dst);
        if (sz && dz && sz !== dz && !allowed(plan, sz, dz, transport, dport)) violations.add([src, dst, sz, dz, transport, dport]);
      }
    });

    var findings = [];
    ops.common().forEach(function (e) {
      var k = e.key;
      findings.push({ severity: SEVERE.indexOf(k[3]) >= 0 ? 'critical' : 'high', type: 'control-operation', source: k[0], destination: k[1],
        protocol: k[2], count: e.n, text: k[2] + ' ' + k[3] + ' from ' + k[0] + ' to ' + k[1] });
    });
    violations.common().forEach(function (e) {
      var k = e.key;
      findings.push({ severity: 'high', type: 'zone-violation', source: k[0], destination: k[1], count: e.n,
        text: k[4] + '/' + k[5] + ' from ' + k[2] + ' (' + k[0] + ') to ' + k[3] + ' (' + k[1] + ') is not an allowed conduit' });
    });
    cleartext.common().forEach(function (e) {
      var k = e.key;
      findings.push({ severity: 'medium', type: 'cleartext', source: k[0], destination: k[1], protocol: k[2], count: e.n,
        text: k[2] + ' in plain text from ' + k[0] + ' to ' + k[1] });
    });
    var rank = { critical: 0, high: 1, medium: 2 };
    findings = findings.map(function (f, i) { return [f, i]; })
      .sort(function (a, b) { return (rank[a[0].severity] - rank[b[0].severity]) || (b[0].count - a[0].count) || (a[1] - b[1]); })
      .map(function (x) { return x[0]; });

    return {
      kind: 'ics-hardening/traffic-review',
      packets: packets,
      decoded: decoded,
      duration_seconds: packets ? Math.floor((last - first) * 1000 + 0.5) / 1000 : 0,
      protocols: protocols.common().map(function (e) { return { protocol: e.key, packets: e.n }; }),
      flows: flows.common().slice(0, 50).map(function (e) {
        var k = e.key;
        return { source: k[0], destination: k[1], transport: k[2], port: k[3], packets: e.n, protocol: names[k[2] + '/' + k[3]] || CLEARTEXT[k[3]] || '' };
      }),
      findings: findings
    };
  }

  return { read: read, analyse: analyse };
});

"""Offline review of a control network capture.

Reads pcap and pcapng files without third-party libraries, classifies flows by
industrial protocol and reports the operations a control engineer would want
to know about: writes, restarts, stops and downloads, plus plain-text
administration protocols and flows that the zone plan does not allow.
"""

import math
import socket
import struct
from collections import Counter

from .catalog import port_index

MODBUS_WRITES = {
    5: "write single coil",
    6: "write single register",
    15: "write multiple coils",
    16: "write multiple registers",
    22: "mask write register",
    23: "read/write multiple registers",
}
MODBUS_OTHER = {8: "diagnostics", 43: "device identification", 90: "vendor programming function"}
S7_JOBS = {
    0x05: "write variable",
    0x1A: "request download",
    0x1B: "download block",
    0x1C: "download ended",
    0x28: "PLC control",
    0x29: "PLC stop",
}
DNP3_FUNCS = {
    2: "write",
    3: "select",
    4: "operate",
    5: "direct operate",
    6: "direct operate, no ack",
    13: "cold restart",
    14: "warm restart",
    18: "stop application",
}
SEVERE = {
    "PLC stop",
    "cold restart",
    "warm restart",
    "stop application",
    "download block",
    "request download",
    "vendor programming function",
}
CLEARTEXT = {21: "FTP", 23: "Telnet", 69: "TFTP", 80: "HTTP", 161: "SNMP", 445: "SMB"}


class CaptureError(ValueError):
    pass


def read_pcap(path):
    """Yield (timestamp, linktype, frame bytes) from a pcap or pcapng file."""
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 24:
        raise CaptureError("File is too short to be a capture.")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        return _read_pcapng(data)
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        return _read_classic(data, "<", 1e9 if magic[0] == 0x4D else 1e6)
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        return _read_classic(data, ">", 1e9 if magic[3] == 0x4D else 1e6)
    raise CaptureError("Not a pcap or pcapng file.")


def _read_classic(data, endian, ticks):
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    pos = 24
    while pos + 16 <= len(data):
        sec, frac, caplen, _ = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        if pos + caplen > len(data):
            return
        yield sec + frac / ticks, linktype, data[pos : pos + caplen]
        pos += caplen


def _read_pcapng(data):
    endian, pos = "<", 0
    interfaces = []  # (linktype, ticks per second), reset at each section
    while pos + 12 <= len(data):
        block_type = struct.unpack_from(endian + "I", data, pos)[0]
        if block_type == 0x0A0D0D0A:
            endian = "<" if data[pos + 8 : pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        length = struct.unpack_from(endian + "I", data, pos + 4)[0]
        if length < 12 or pos + length > len(data):
            return
        body = data[pos + 8 : pos + length - 4]
        if block_type == 1 and len(body) >= 8:
            interfaces.append((struct.unpack_from(endian + "H", body, 0)[0], _tsresol(body[8:], endian)))
        elif block_type == 6 and len(body) >= 20:
            iface, high, low, caplen, _ = struct.unpack_from(endian + "IIIII", body, 0)
            if iface < len(interfaces) and 20 + caplen <= len(body):
                linktype, ticks = interfaces[iface]
                yield ((high << 32) | low) / ticks, linktype, body[20 : 20 + caplen]
        elif block_type == 3 and len(body) >= 4 and interfaces:
            yield 0.0, interfaces[0][0], body[4:]
        pos += length


def _tsresol(options, endian):
    """Ticks per second from the if_tsresol option, microseconds when absent."""
    pos = 0
    while pos + 4 <= len(options):
        code, length = struct.unpack_from(endian + "HH", options, pos)
        if code == 0:
            break
        if code == 9 and length >= 1:
            value = options[pos + 4]
            return float(2 ** (value & 0x7F)) if value & 0x80 else float(10**value)
        pos += 4 + length + (-length % 4)
    return 1e6


def decode(linktype, frame):
    """Return (src, dst, transport, sport, dport, payload) for IPv4 TCP/UDP, else None."""
    if linktype == 1:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack_from(">H", frame, 12)[0]
        offset = 14
        if ethertype == 0x8100 and len(frame) >= 18:
            ethertype = struct.unpack_from(">H", frame, 16)[0]
            offset = 18
        if ethertype != 0x0800:
            return None
    elif linktype == 113:
        if len(frame) < 16 or struct.unpack_from(">H", frame, 14)[0] != 0x0800:
            return None
        offset = 16
    elif linktype in (101, 228):
        offset = 0
    else:
        raise CaptureError(f"Link type {linktype} is not supported. Capture on an Ethernet interface.")
    ip = frame[offset:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    proto = ip[9]
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    seg = ip[ihl:]
    if proto == 6 and len(seg) >= 20:
        sport, dport = struct.unpack_from(">HH", seg, 0)
        return src, dst, "tcp", sport, dport, seg[(seg[12] >> 4) * 4 :]
    if proto == 17 and len(seg) >= 8:
        sport, dport = struct.unpack_from(">HH", seg, 0)
        return src, dst, "udp", sport, dport, seg[8:]
    return None


def operation(dport, payload):
    """Name the control operation carried by a request, if it is one we track."""
    if dport == 502 and len(payload) >= 8 and payload[2:4] == b"\x00\x00":
        fc = payload[7]
        return MODBUS_WRITES.get(fc) or (MODBUS_OTHER.get(fc) if fc in (8, 90) else None)
    if dport == 102 and len(payload) >= 18 and payload[0] == 0x03 and payload[5] == 0xF0 and payload[7] == 0x32:
        if payload[8] == 0x01:
            return S7_JOBS.get(payload[17])
    if dport == 20000 and len(payload) >= 13 and payload[0:2] == b"\x05\x64":
        return DNP3_FUNCS.get(payload[12])
    return None


def analyse(frames, plan=None):
    """Summarise an iterable of (timestamp, linktype, frame)."""
    from .firewall import allowed, zone_of

    names = port_index()
    flows, protocols, ops = Counter(), Counter(), Counter()
    cleartext, violations = Counter(), Counter()
    packets = decoded = 0
    first = last = None
    for ts, linktype, frame in frames:
        packets += 1
        first = ts if first is None else first
        last = ts
        pkt = decode(linktype, frame)
        if pkt is None:
            continue
        decoded += 1
        src, dst, transport, sport, dport, payload = pkt
        name = names.get((transport, dport))
        if name is None and (transport, sport) in names:
            continue  # reply direction of an industrial flow, already counted on the request
        flows[(src, dst, transport, dport)] += 1
        if name:
            protocols[name] += 1
            if payload:
                op = operation(dport, payload)
                if op:
                    # Port 102 is shared; an S7 job header settles which protocol it was.
                    ops[(src, dst, "S7comm" if dport == 102 else name, op)] += 1
        elif transport == "tcp" and dport in CLEARTEXT or (transport == "udp" and dport in (69, 161)):
            cleartext[(src, dst, CLEARTEXT[dport])] += 1
        if plan and (name or dport in CLEARTEXT):
            sz, dz = zone_of(plan, src), zone_of(plan, dst)
            if sz and dz and sz != dz and not allowed(plan, sz, dz, transport, dport):
                violations[(src, dst, sz, dz, transport, dport)] += 1

    findings = []
    for (src, dst, name, op), n in ops.most_common():
        findings.append(
            {
                "severity": "critical" if op in SEVERE else "high",
                "type": "control-operation",
                "source": src,
                "destination": dst,
                "protocol": name,
                "count": n,
                "text": f"{name} {op} from {src} to {dst}",
            }
        )
    for (src, dst, sz, dz, transport, dport), n in violations.most_common():
        findings.append(
            {
                "severity": "high",
                "type": "zone-violation",
                "source": src,
                "destination": dst,
                "count": n,
                "text": f"{transport}/{dport} from {sz} ({src}) to {dz} ({dst}) is not an allowed conduit",
            }
        )
    for (src, dst, name), n in cleartext.most_common():
        findings.append(
            {
                "severity": "medium",
                "type": "cleartext",
                "source": src,
                "destination": dst,
                "protocol": name,
                "count": n,
                "text": f"{name} in plain text from {src} to {dst}",
            }
        )
    rank = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda f: (rank[f["severity"]], -f["count"]))
    return {
        "kind": "ics-hardening/traffic-review",
        "packets": packets,
        "decoded": decoded,
        "duration_seconds": math.floor((last - first) * 1000 + 0.5) / 1000 if packets else 0,
        "protocols": [{"protocol": k, "packets": v} for k, v in protocols.most_common()],
        "flows": [
            {
                "source": s,
                "destination": d,
                "transport": t,
                "port": p,
                "packets": n,
                "protocol": names.get((t, p), CLEARTEXT.get(p, "")),
            }
            for (s, d, t, p), n in flows.most_common(50)
        ],
        "findings": findings,
    }


def capture_live(interface, seconds, limit=200000):
    """Yield frames from a Linux interface for a number of seconds. Needs root."""
    import time

    if not hasattr(socket, "AF_PACKET"):
        raise CaptureError(
            "Live capture needs Linux. On other systems record with tcpdump and pass the file with --pcap."
        )
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((interface, 0))
    except PermissionError as exc:
        raise CaptureError("Live capture needs root or CAP_NET_RAW.") from exc
    except OSError as exc:
        raise CaptureError(f"Cannot open interface '{interface}': {exc.strerror}.") from exc
    sock.settimeout(0.5)
    end = time.time() + seconds
    count = 0
    try:
        while time.time() < end and count < limit:
            try:
                frame = sock.recv(65535)
            except socket.timeout:
                continue
            count += 1
            yield time.time(), 1, frame
    finally:
        sock.close()

"""Read only identification of control system devices.

Every probe here either opens a TCP connection and closes it, or sends a
request that the protocol defines as an identity query. Nothing writes to a
device and nothing reads process data. Even so, old controllers can misbehave
when scanned, so the caller has to confirm authorisation and the default
pace is slow.
"""

import ipaddress
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from .catalog import port_index

MAX_HOSTS = 1024
QUICK_PORTS = [102, 502, 2404, 4840, 20000, 44818]


class ScopeError(ValueError):
    pass


def expand(target, allow_public=False):
    """Turn an address or CIDR into a list of host addresses, within limits."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ScopeError(f"'{target}' is not an address or a network in CIDR notation.") from exc
    if net.version != 4:
        raise ScopeError("Only IPv4 targets are supported.")
    if not (net.is_private or net.is_loopback) and not allow_public:
        raise ScopeError(
            f"{net} is not a private range. Scanning public addresses needs --allow-public and the owner's permission."
        )
    if net.num_addresses > MAX_HOSTS:
        raise ScopeError(f"{net} has {net.num_addresses} addresses. The limit is {MAX_HOSTS} per run; split the range.")
    return [str(h) for h in (net.hosts() if net.prefixlen < 31 else net)]


def tcp_open(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _exchange(host, port, payload, timeout, size=1024):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        return sock.recv(size)


def modbus_identity(host, port=502, timeout=2.0, unit=1):
    """Read Device Identification (function 43, MEI type 14), basic category."""
    request = struct.pack(">HHHB", 1, 0, 5, unit) + bytes([0x2B, 0x0E, 0x01, 0x00])
    try:
        data = _exchange(host, port, request, timeout)
    except OSError:
        return None
    if len(data) < 9 or data[2:4] != b"\x00\x00":
        return None
    if data[7] == 0xAB:
        # The device speaks Modbus but does not implement the identity object.
        return {"protocol": "Modbus TCP", "note": "Device identification not supported"}
    if data[7] != 0x2B or len(data) < 15:
        return None
    names = {0: "vendor", 1: "product", 2: "revision"}
    info = {"protocol": "Modbus TCP"}
    pos, count = 14, data[13]
    for _ in range(count):
        if pos + 2 > len(data):
            break
        obj_id, length = data[pos], data[pos + 1]
        value = data[pos + 2 : pos + 2 + length].decode("ascii", "replace").strip()
        if obj_id in names:
            info[names[obj_id]] = value
        pos += 2 + length
    return info


def enip_identity(host, port=44818, timeout=2.0):
    """EtherNet/IP ListIdentity (encapsulation command 0x0063)."""
    request = struct.pack("<HHII8sI", 0x0063, 0, 0, 0, b"\x00" * 8, 0)
    try:
        data = _exchange(host, port, request, timeout)
    except OSError:
        return None
    if len(data) < 26 or struct.unpack_from("<H", data, 0)[0] != 0x0063:
        return None
    try:
        item_count = struct.unpack_from("<H", data, 24)[0]
        if item_count < 1 or struct.unpack_from("<H", data, 26)[0] != 0x000C:
            return {"protocol": "EtherNet/IP"}
        body = 30
        vendor_id, device_type, product_code, major, minor = struct.unpack_from("<HHHBB", data, body + 18)
        serial = struct.unpack_from("<I", data, body + 28)[0]
        name_len = data[body + 32]
        name = data[body + 33 : body + 33 + name_len].decode("ascii", "replace")
    except (struct.error, IndexError):
        return {"protocol": "EtherNet/IP"}
    return {
        "protocol": "EtherNet/IP",
        "product": name,
        "revision": f"{major}.{minor}",
        "vendor": f"CIP vendor id {vendor_id}",
        "detail": f"device type {device_type}, product code {product_code}, serial {serial:08x}",
    }


def cotp_check(host, port=102, timeout=2.0):
    """ISO transport connection request. A confirm means an S7 or MMS stack is listening."""
    request = bytes.fromhex("0300001611e00000000100c0010ac1020100c2020102")
    try:
        data = _exchange(host, port, request, timeout)
    except OSError:
        return None
    if len(data) >= 6 and data[0] == 0x03 and data[5] == 0xD0:
        return {
            "protocol": "ISO-TSAP (S7comm or IEC 61850 MMS)",
            "note": "Connection confirmed, no further requests sent",
        }
    return None


IDENTITY_PROBES = {502: modbus_identity, 44818: enip_identity, 102: cotp_check}


def scan_host(host, ports, timeout=2.0, identify=True, pause=0.0):
    names = port_index()
    services = []
    for port in ports:
        if pause:
            time.sleep(pause)
        if not tcp_open(host, port, timeout):
            continue
        entry = {"port": port, "transport": "tcp", "protocol": names.get(("tcp", port), "unclassified")}
        probe = IDENTITY_PROBES.get(port) if identify else None
        if probe:
            info = probe(host, port, timeout)
            if info:
                entry.update(info)
        services.append(entry)
    return {"address": host, "services": services} if services else None


def scan(hosts, ports, timeout=2.0, workers=4, identify=True, pause=0.05, progress=None):
    """Scan hosts with a small worker pool. Returns hosts that answered on at least one port."""
    found = []

    def one(host):
        result = scan_host(host, ports, timeout, identify, pause)
        if progress:
            progress(host, result)
        return result

    with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as pool:
        for result in pool.map(one, hosts):
            if result:
                found.append(result)
    return found


def tcp_ports(protocol_ids=None):
    from .catalog import protocols

    ports = []
    for proto in protocols():
        if protocol_ids and proto["id"] not in protocol_ids:
            continue
        ports += [p["port"] for p in proto["ports"] if p["transport"] == "tcp"]
    return sorted(set(ports))

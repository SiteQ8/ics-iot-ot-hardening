#!/usr/bin/env python3
"""Build examples/sample-capture.pcap, a small synthetic capture.

The packets are constructed by hand for the default 10.100.0.0/16 plan.
They are not taken from any real network.
"""

import socket
import struct
import sys
from pathlib import Path


def frame(src, dst, sport, dport, payload, udp=False):
    if udp:
        seg = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    else:
        seg = struct.pack(">HHIIBBHHH", sport, dport, 1, 1, 5 << 4, 0x18, 8192, 0, 0) + payload
    ip = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(seg),
        0,
        0,
        64,
        17 if udp else 6,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + ip + seg


def modbus(function, body=b"\x00\x01\x00\x01"):
    pdu = bytes([function]) + body
    return struct.pack(">HHHB", 1, 0, len(pdu) + 1, 1) + pdu


def s7_job(function):
    return bytes.fromhex("0300001902f080" "32010000000100080000") + bytes([function]) + b"\x00" * 7


def dnp3(function):
    return b"\x05\x64\x08\xc4\x01\x00\x02\x00\x00\x00" + bytes([0xC0, 0xC1, function]) + b"\x00\x00"


HMI, PLC_A, PLC_B, RTU = "10.100.50.11", "10.100.60.21", "10.100.60.22", "10.100.60.31"
OFFICE_PC, EWS, SWITCH = "10.100.10.57", "10.100.40.15", "10.100.50.2"

PACKETS = (
    [(HMI, PLC_A, 502, modbus(3), False)] * 40  # normal polling
    + [(HMI, PLC_A, 502, modbus(6), False)] * 3  # setpoint writes from the HMI
    + [(OFFICE_PC, PLC_A, 502, modbus(16, b"\x00\x10\x00\x02\x04\x00\x01\x00\x02"), False)] * 2
    + [(EWS, PLC_B, 102, s7_job(0x04), False)] * 12  # read variable
    + [(EWS, PLC_B, 102, s7_job(0x29), False)]  # PLC stop
    + [(HMI, RTU, 20000, dnp3(1), False)] * 20  # DNP3 read
    + [(HMI, RTU, 20000, dnp3(13), False)]  # cold restart
    + [(EWS, SWITCH, 23, b"admin\r\n", False)] * 4  # Telnet to a switch
)


def main(path):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for n, (src, dst, dport, payload, udp) in enumerate(PACKETS):
        data = frame(src, dst, 49152 + n % 200, dport, payload, udp)
        out += struct.pack("<IIII", 1767225600 + n // 4, (n % 4) * 250000, len(data), len(data)) + data
    Path(path).write_bytes(out)
    print(f"{len(PACKETS)} packets written to {path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "examples/sample-capture.pcap")

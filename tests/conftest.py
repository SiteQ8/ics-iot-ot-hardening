import socket
import struct
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _serve(handler):
    """One shot TCP servers on a free localhost port. Returns the port."""
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(8)

    def loop():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(1)
                try:
                    data = conn.recv(1024)
                    if data:
                        conn.sendall(handler(data))
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()
    return server


@pytest.fixture
def modbus_device():
    def handler(request):
        objects = [(0, b"Acme Controls"), (1, b"AC-500"), (2, b"1.4.2")]
        body = bytes([0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, len(objects)])
        for oid, value in objects:
            body += bytes([oid, len(value)]) + value
        return request[:4] + struct.pack(">HB", len(body) + 1, request[6]) + body

    server = _serve(handler)
    yield server.getsockname()[1]
    server.close()


@pytest.fixture
def enip_device():
    def handler(request):
        name = b"Demo Logix"
        identity = (
            struct.pack("<H", 1)
            + b"\x00" * 16
            + struct.pack("<HHHBBHI", 77, 14, 96, 33, 11, 0, 0xC0FFEE)
            + bytes([len(name)])
            + name
            + b"\x03"
        )
        items = struct.pack("<HHH", 1, 0x000C, len(identity)) + identity
        return struct.pack("<HHII8sI", 0x0063, len(items), 0, 0, b"\x00" * 8, 0) + items

    server = _serve(handler)
    yield server.getsockname()[1]
    server.close()

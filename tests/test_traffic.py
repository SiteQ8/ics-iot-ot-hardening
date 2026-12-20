import importlib.util
import struct

import pytest

from ics_hardening import firewall, traffic
from .conftest import ROOT

spec = importlib.util.spec_from_file_location("make_sample_capture", ROOT / "tools" / "make_sample_capture.py")
sample = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sample)


@pytest.fixture
def capture(tmp_path):
    path = tmp_path / "sample.pcap"
    sample.main(str(path))
    return path


def test_sample_capture_findings(capture):
    review = traffic.analyse(traffic.read_pcap(capture), firewall.default_plan("10.100.0.0/16"))
    assert review["packets"] == review["decoded"] == len(sample.PACKETS)
    texts = [f["text"] for f in review["findings"]]
    assert "S7comm PLC stop from 10.100.40.15 to 10.100.60.22" in texts
    assert "DNP3 cold restart from 10.100.50.11 to 10.100.60.31" in texts
    assert "Modbus TCP write multiple registers from 10.100.10.57 to 10.100.60.21" in texts
    assert "Telnet in plain text from 10.100.40.15 to 10.100.50.2" in texts
    assert any("tcp/502 from enterprise" in t and "not an allowed conduit" in t for t in texts)
    assert [f["severity"] for f in review["findings"]][:2] == ["critical", "critical"]
    # reads are not findings
    assert not any("read" in t.lower() and "write" not in t.lower() for t in texts)


def test_allowed_polling_is_not_a_violation(capture):
    review = traffic.analyse(traffic.read_pcap(capture), firewall.default_plan("10.100.0.0/16"))
    assert not any(f["type"] == "zone-violation" and f["source"] == sample.HMI for f in review["findings"])


def test_committed_sample_matches_the_generator(capture):
    assert (ROOT / "examples" / "sample-capture.pcap").read_bytes() == capture.read_bytes()


def test_rejects_other_files(tmp_path):
    for name, content in (("a.pcap", b"hello world, not a capture at all"), ("c.pcap", b"\0\0")):
        path = tmp_path / name
        path.write_bytes(content)
        with pytest.raises(traffic.CaptureError):
            list(traffic.read_pcap(path))


def pcapng(frames, endian="<", tsresol=None):
    """A minimal pcapng file: section header, one Ethernet interface, enhanced packet blocks."""

    def block(kind, body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack(endian + "II", kind, len(body) + 12) + body + struct.pack(endian + "I", len(body) + 12)

    options = (
        b"" if tsresol is None else struct.pack(endian + "HHB3x", 9, 1, tsresol) + struct.pack(endian + "HH", 0, 0)
    )
    out = block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack(endian + "HHI", 1, 0, 65535) + options)
    for ticks, data in frames:
        out += block(6, struct.pack(endian + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)) + data)
    return out


@pytest.mark.parametrize("endian", ["<", ">"])
def test_pcapng_gives_the_same_review_as_pcap(tmp_path, capture, endian):
    classic = list(traffic.read_pcap(capture))
    path = tmp_path / "sample.pcapng"
    path.write_bytes(pcapng([(round(ts * 1e6), frame) for ts, _, frame in classic], endian))
    plan = firewall.default_plan("10.100.0.0/16")
    assert traffic.analyse(traffic.read_pcap(path), plan) == traffic.analyse(iter(classic), plan)


def test_pcapng_nanosecond_resolution(tmp_path):
    data = sample.frame("10.0.0.1", "10.0.0.2", 40000, 502, sample.modbus(6))
    path = tmp_path / "ns.pcapng"
    path.write_bytes(pcapng([(5_000_000_000, data), (7_500_000_000, data)], tsresol=9))
    review = traffic.analyse(traffic.read_pcap(path))
    assert review["duration_seconds"] == 2.5 and review["findings"][0]["count"] == 2


def test_truncated_and_non_ip_frames_are_skipped():
    assert traffic.decode(1, b"\x00" * 10) is None
    arp = b"\xff" * 12 + b"\x08\x06" + b"\x00" * 28
    assert traffic.decode(1, arp) is None
    review = traffic.analyse([(0.0, 1, arp)])
    assert review["packets"] == 1 and review["decoded"] == 0 and review["findings"] == []


def test_big_endian_header(tmp_path):
    data = sample.frame("10.0.0.1", "10.0.0.2", 40000, 502, sample.modbus(5))
    path = tmp_path / "be.pcap"
    path.write_bytes(
        struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack(">IIII", 1, 0, len(data), len(data))
        + data
    )
    review = traffic.analyse(traffic.read_pcap(path))
    assert review["findings"][0]["text"] == "Modbus TCP write single coil from 10.0.0.1 to 10.0.0.2"

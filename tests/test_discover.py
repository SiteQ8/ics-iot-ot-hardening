import pytest

from ics_hardening import discover


def test_modbus_identity_against_a_local_device(modbus_device):
    info = discover.modbus_identity("127.0.0.1", modbus_device, timeout=1)
    assert info == {"protocol": "Modbus TCP", "vendor": "Acme Controls", "product": "AC-500", "revision": "1.4.2"}


def test_enip_identity_against_a_local_device(enip_device):
    info = discover.enip_identity("127.0.0.1", enip_device, timeout=1)
    assert info["product"] == "Demo Logix" and info["revision"] == "33.11"
    assert "serial 00c0ffee" in info["detail"]


def test_scan_reports_only_hosts_that_answer(modbus_device):
    found = discover.scan(["127.0.0.1"], [modbus_device, 1], timeout=0.5, pause=0)
    assert len(found) == 1 and [s["port"] for s in found[0]["services"]] == [modbus_device]


def test_closed_port_returns_none():
    assert discover.modbus_identity("127.0.0.1", 1, timeout=0.3) is None


def test_scope_limits():
    assert discover.expand("10.1.2.3") == ["10.1.2.3"]
    assert len(discover.expand("192.168.5.0/29")) == 6
    for target in ("8.8.8.0/24", "10.0.0.0/16", "plant-a", "fd00::1"):
        with pytest.raises(discover.ScopeError):
            discover.expand(target)
    assert discover.expand("8.8.8.8", allow_public=True) == ["8.8.8.8"]


def test_quick_ports_are_in_the_reference():
    assert set(discover.QUICK_PORTS) <= set(discover.tcp_ports())
    assert discover.tcp_ports({"modbus"}) == [502]

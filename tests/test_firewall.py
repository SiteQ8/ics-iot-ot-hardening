import shutil
import subprocess

import pytest

from ics_hardening import firewall


def test_default_plan_subnets():
    plan = firewall.default_plan("10.100.0.0/16")
    assert [z["cidr"] for z in plan["zones"]] == [f"10.100.{n}.0/24" for n in range(10, 80, 10)]
    assert firewall.review(plan) == []


@pytest.mark.parametrize("cidr", ["10.0.0.0/24", "not-a-network", "fd00::/16"])
def test_default_plan_rejects_unusable_networks(cidr):
    with pytest.raises(firewall.PlanError):
        firewall.default_plan(cidr)


def test_review_flags_dmz_bypass_and_overlap():
    plan = firewall.default_plan("10.100.0.0/16")
    plan["conduits"].append({"from": "enterprise", "to": "control", "proto": "tcp", "ports": [502], "note": ""})
    plan["zones"][1]["cidr"] = "10.100.10.128/25"
    texts = " ".join(f["text"] for f in firewall.review(plan))
    assert "bypasses the industrial DMZ" in texts and "overlapping" in texts


def test_every_format_ends_in_deny_and_lists_each_conduit():
    plan = firewall.default_plan("192.168.0.0/16")
    ipt, nft, asa = (firewall.render(plan, f) for f in ("iptables", "nftables", "asa"))
    assert ipt.rstrip().endswith("iptables -A FORWARD -j DROP")
    assert "policy drop" in nft and asa.rstrip().endswith("deny ip any any log")
    assert ipt.count("-j ACCEPT") == len(plan["conduits"]) + 1
    assert nft.count("ct state new accept") == len(plan["conduits"])
    assert asa.count("extended permit") == sum(len(c["ports"]) for c in plan["conduits"])


@pytest.mark.skipif(shutil.which("nft") is None, reason="nft not installed")
def test_nftables_output_passes_the_real_parser(tmp_path):
    path = tmp_path / "rules.nft"
    path.write_text(firewall.render(firewall.default_plan("10.100.0.0/16"), "nftables"))
    check = subprocess.run(["nft", "-c", "-f", str(path)], capture_output=True, text=True)
    if "Operation not permitted" in check.stderr:
        pytest.skip("nft needs privileges here")
    assert check.returncode == 0, check.stderr


def test_load_plan_validation():
    good = {
        "zones": [{"key": "a", "cidr": "10.0.1.0/24"}, {"key": "b", "cidr": "10.0.2.0/24"}],
        "conduits": [{"from": "a", "to": "b", "ports": [443], "note": "x\ny"}],
    }
    plan = firewall.load_plan(good)
    assert plan["conduits"][0]["proto"] == "tcp" and plan["conduits"][0]["note"] == "x y"
    assert firewall.zone_of(plan, "10.0.2.9") == "b" and firewall.allowed(plan, "a", "b", "tcp", 443)
    for bad in (
        {},
        {"zones": [{"key": "a", "cidr": "nope"}]},
        {"zones": good["zones"], "conduits": [{"from": "a", "to": "c", "ports": [1]}]},
        {"zones": good["zones"], "conduits": [{"from": "a", "to": "b", "ports": [70000]}]},
    ):
        with pytest.raises(firewall.PlanError):
            firewall.load_plan(bad)

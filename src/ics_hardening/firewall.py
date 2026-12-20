"""Purdue zone plan and firewall rule generation.

The generator works from a plan: named zones with subnets, and the conduits
allowed between them. Everything else is dropped and logged. The default
plan follows the Purdue reference model with an industrial DMZ.
"""

import ipaddress

# (zone key, Purdue level label, display name, third octet step)
PURDUE = [
    ("enterprise", "L5", "Enterprise", 10),
    ("business", "L4", "Site business", 20),
    ("dmz", "DMZ", "Industrial DMZ", 30),
    ("operations", "L3", "Site operations", 40),
    ("supervisory", "L2", "Area supervisory", 50),
    ("control", "L1", "Basic control", 60),
    ("process", "L0", "Process", 70),
]
ORDER = [z[0] for z in PURDUE]

DEFAULT_CONDUITS = [
    ("enterprise", "dmz", "tcp", [443], "HTTPS to DMZ services"),
    ("business", "dmz", "tcp", [443], "Historian replica and reporting"),
    ("business", "dmz", "tcp", [3389], "Remote desktop to the jump host"),
    ("dmz", "operations", "tcp", [4840], "OPC UA from the DMZ gateway"),
    ("dmz", "operations", "tcp", [3389], "Jump host to engineering workstations"),
    ("operations", "dmz", "tcp", [443], "Patch and antivirus relay"),
    ("operations", "supervisory", "tcp", [4840], "OPC UA to area HMIs"),
    ("operations", "control", "tcp", [102, 502, 44818], "Engineering access to controllers"),
    ("supervisory", "control", "tcp", [102, 502, 44818, 20000], "HMI polling of controllers"),
    ("control", "process", "tcp", [502], "Controller to field gateways"),
]

FORMATS = ("iptables", "nftables", "asa", "json")
LOG_PREFIX = "ics-fw-deny "


class PlanError(ValueError):
    pass


def default_plan(base_cidr):
    """Split a base network into seven /24 zones and attach the default conduits."""
    try:
        base = ipaddress.ip_network(base_cidr, strict=False)
    except ValueError as exc:
        raise PlanError(f"'{base_cidr}' is not a network in CIDR notation.") from exc
    if base.version != 4 or base.prefixlen > 16:
        raise PlanError(
            "The default plan needs an IPv4 network of /16 or larger. Supply a zones file for other layouts."
        )
    start = int(base.network_address)
    zones = [
        {"key": key, "level": level, "name": name, "cidr": str(ipaddress.ip_network((start + (step << 8), 24)))}
        for key, level, name, step in PURDUE
    ]
    conduits = [
        {"from": s, "to": d, "proto": p, "ports": list(ports), "note": note}
        for s, d, p, ports, note in DEFAULT_CONDUITS
    ]
    return {"base": str(base), "zones": zones, "conduits": conduits}


def load_plan(doc):
    """Validate a plan read from a zones file."""
    if not isinstance(doc, dict) or not doc.get("zones"):
        raise PlanError("The zones file needs a 'zones' list.")
    zones, seen = [], set()
    for z in doc["zones"]:
        try:
            cidr = str(ipaddress.ip_network(z["cidr"], strict=False))
            key = str(z["key"])
        except (KeyError, ValueError, TypeError) as exc:
            raise PlanError(f"Zone entry {z!r} needs a 'key' and a valid 'cidr'.") from exc
        if key in seen or not key.replace("_", "").replace("-", "").isalnum():
            raise PlanError(f"Zone key '{key}' is duplicated or not alphanumeric.")
        seen.add(key)
        zones.append({"key": key, "level": str(z.get("level", "")), "name": str(z.get("name", key)), "cidr": cidr})
    conduits = []
    for c in doc.get("conduits", []):
        if c.get("from") not in seen or c.get("to") not in seen:
            raise PlanError(f"Conduit {c!r} refers to a zone that is not defined.")
        proto = str(c.get("proto", "tcp")).lower()
        ports = [int(p) for p in c.get("ports", [])]
        if proto not in ("tcp", "udp") or not ports or any(not 0 < p < 65536 for p in ports):
            raise PlanError(f"Conduit {c!r} needs proto tcp or udp and at least one valid port.")
        conduits.append(
            {
                "from": c["from"],
                "to": c["to"],
                "proto": proto,
                "ports": ports,
                "note": " ".join(str(c.get("note", "")).split()),
            }
        )
    return {"base": str(doc.get("base", "")), "zones": zones, "conduits": conduits}


def review(plan):
    """Findings about the plan itself: the things a reviewer would question."""
    from .catalog import port_index

    findings = []
    rank = {k: i for i, k in enumerate(ORDER)}
    names = port_index()
    for a in plan["zones"]:
        for b in plan["zones"]:
            if a["key"] < b["key"] and ipaddress.ip_network(a["cidr"]).overlaps(ipaddress.ip_network(b["cidr"])):
                findings.append(
                    {"severity": "high", "text": f"Zones {a['key']} and {b['key']} have overlapping subnets."}
                )
    for c in plan["conduits"]:
        s, d = c["from"], c["to"]
        if s in rank and d in rank:
            it, ot = ("enterprise", "business"), ORDER[3:]
            if (s in it and d in ot) or (s in ot and d in it):
                findings.append({"severity": "high", "text": f"Conduit {s} to {d} bypasses the industrial DMZ."})
            elif abs(rank[s] - rank[d]) > 1 and "dmz" not in (s, d) and not (s == "operations" and d == "control"):
                findings.append({"severity": "medium", "text": f"Conduit {s} to {d} skips a Purdue level."})
        if "dmz" in (s, d):
            for port in c["ports"]:
                name = names.get((c["proto"], port))
                if name and port not in (4840, 8883):
                    findings.append(
                        {
                            "severity": "medium",
                            "text": f"{name} (port {port}) crosses the DMZ between {s} and {d}. "
                            "Prefer a broker or OPC UA at this boundary.",
                        }
                    )
    return findings


def _zone(plan, key):
    return next(z for z in plan["zones"] if z["key"] == key)


def _header(plan, comment):
    lines = [
        f"{comment} ICS zone firewall rules",
        f"{comment} Default action: drop and log. Allowed conduits are listed below.",
        f"{comment} Review before use. Test on a maintenance window, never on a live process first.",
    ]
    for z in plan["zones"]:
        lines.append(f"{comment}   {z['level'] or '-':<4} {z['name']:<18} {z['cidr']}")
    return lines


def render_iptables(plan):
    out = (
        ["#!/bin/sh"]
        + _header(plan, "#")
        + [
            "set -e",
            "",
            "iptables -P FORWARD DROP",
            "iptables -F FORWARD",
            "iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            "",
        ]
    )
    for c in plan["conduits"]:
        s, d = _zone(plan, c["from"]), _zone(plan, c["to"])
        ports = ",".join(str(p) for p in c["ports"])
        match = f"--dport {ports}" if len(c["ports"]) == 1 else f"-m multiport --dports {ports}"
        out.append(f"# {s['name']} to {d['name']}: {c['note']}")
        out.append(
            f"iptables -A FORWARD -s {s['cidr']} -d {d['cidr']} -p {c['proto']} {match} "
            f"-m conntrack --ctstate NEW -j ACCEPT"
        )
    out += ["", f'iptables -A FORWARD -j LOG --log-prefix "{LOG_PREFIX}" --log-level 4', "iptables -A FORWARD -j DROP"]
    return "\n".join(out) + "\n"


def render_nftables(plan):
    out = _header(plan, "#") + [
        "",
        "table inet ics_zones {",
        "  chain forward {",
        "    type filter hook forward priority 0; policy drop;",
        "    ct state established,related accept",
        "",
    ]
    for c in plan["conduits"]:
        s, d = _zone(plan, c["from"]), _zone(plan, c["to"])
        ports = ", ".join(str(p) for p in c["ports"])
        note = c["note"].replace('"', "'")
        out.append(
            f"    ip saddr {s['cidr']} ip daddr {d['cidr']} {c['proto']} dport {{ {ports} }} "
            f'ct state new accept comment "{s["key"]} to {d["key"]}: {note}"'
        )
    out += ["", f'    log prefix "{LOG_PREFIX}" counter drop', "  }", "}"]
    return "\n".join(out) + "\n"


def render_asa(plan):
    out = _header(plan, "!") + [""]
    for z in plan["zones"]:
        net = ipaddress.ip_network(z["cidr"])
        out += [f"object network ZONE_{z['key'].upper()}", f" subnet {net.network_address} {net.netmask}"]
    out.append("")
    for c in plan["conduits"]:
        out.append(f"access-list ICS_ZONES remark {c['from']} to {c['to']}: {c['note']}")
        for port in c["ports"]:
            out.append(
                f"access-list ICS_ZONES extended permit {c['proto']} object ZONE_{c['from'].upper()} "
                f"object ZONE_{c['to'].upper()} eq {port}"
            )
    out.append("access-list ICS_ZONES extended deny ip any any log")
    return "\n".join(out) + "\n"


def render(plan, fmt):
    if fmt == "iptables":
        return render_iptables(plan)
    if fmt == "nftables":
        return render_nftables(plan)
    if fmt == "asa":
        return render_asa(plan)
    if fmt == "json":
        import json

        return json.dumps({"kind": "ics-hardening/zone-plan", **plan, "review": review(plan)}, indent=2) + "\n"
    raise PlanError(f"Unknown format '{fmt}'. Choose one of: {', '.join(FORMATS)}.")


def zone_of(plan, address):
    """Key of the zone that contains an address, or None."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    for z in plan["zones"]:
        if ip in ipaddress.ip_network(z["cidr"]):
            return z["key"]
    return None


def allowed(plan, src_zone, dst_zone, proto, port):
    return any(
        c["from"] == src_zone and c["to"] == dst_zone and c["proto"] == proto and port in c["ports"]
        for c in plan["conduits"]
    )

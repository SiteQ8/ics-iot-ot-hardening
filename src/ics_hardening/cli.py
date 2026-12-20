"""Command line entry points: ics-harden, ics-scan, ics-comply, ics-monitor."""

import json
import sys
from pathlib import Path

import click

from . import __version__, assess as assess_mod, catalog, discover, firewall, report as report_mod, traffic

try:
    from rich import box
    from rich.console import Console
    from rich.table import Table

    console = Console()
except ImportError:  # rich is optional; plain text output is used without it
    console = None

STANDARDS = {
    "iec62443": "ISA/IEC 62443-3-3, system security requirements",
    "nist800-82": "NIST SP 800-82 Rev. 3, guide to OT security",
    "nerc-cip": "NERC CIP, critical infrastructure protection",
    "mitre-ics": "MITRE ATT&CK for ICS",
    "cis-v8": "CIS Controls v8",
    "cbk-corf": "CBK Cyber and Operational Resilience Framework",
}
SEVERITY_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow"}
AUTHORISED_HELP = "Confirm that you are authorised to scan this network. Without it the command asks."


def say(message="", style=None):
    if console:
        console.print(message, style=style, highlight=False)
    else:
        click.echo(message)


def table(title, columns, rows):
    if console:
        t = Table(title=title, box=box.SIMPLE_HEAD, title_justify="left", title_style="bold")
        for col in columns:
            t.add_column(col)
        for row in rows:
            t.add_row(*[str(c) for c in row])
        console.print(t)
        return
    click.echo(title)
    widths = [max(len(str(x)) for x in [col] + [r[i] for r in rows]) for i, col in enumerate(columns)]
    click.echo("  ".join(str(c).ljust(w) for c, w in zip(columns, widths)))
    for row in rows:
        click.echo("  ".join(str(c).ljust(w) for c, w in zip(row, widths)))


def fail(message):
    raise click.ClickException(message)


def write(path, text):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    say(f"Wrote {target}")


def pct(value):
    return "n/a" if value is None else f"{value:.0f}%"


def read_doc(path):
    text = Path(path).read_text(encoding="utf-8")
    if str(path).lower().endswith((".yml", ".yaml")):
        import yaml

        return yaml.safe_load(text)
    return json.loads(text)


def resolve_plan(cidr, zones):
    try:
        if zones:
            return firewall.load_plan(read_doc(zones))
        if cidr:
            return firewall.default_plan(cidr)
    except firewall.PlanError as exc:
        fail(str(exc))
    return None


@click.group()
@click.version_option(version=__version__, prog_name="ics-harden")
def main():
    """Hardening toolkit for industrial control systems.

    \b
    assess     score a self assessment against IEC 62443-3-3
    network    draft a Purdue zone plan and generate firewall rules
    assets     identify control system devices with read only probes
    harden     turn assessment gaps into a work list
    report     render an assessment result as HTML or Markdown
    protocols  security reference for common industrial protocols
    """


@main.command()
@click.option("--answers", "-a", type=click.Path(exists=True, dir_okay=False), help="Answers file (YAML or JSON).")
@click.option("--init", "init_path", type=click.Path(dir_okay=False), help="Write an empty answers file and exit.")
@click.option("--output", "-o", type=click.Path(dir_okay=False), help="Write the result to this file.")
@click.option("--format", "-f", "fmt", type=click.Choice(["json", "html", "md"]), default="json", show_default=True)
@click.option(
    "--fail-under", type=click.FloatRange(0, 100), help="Exit with status 1 if the score is below this value."
)
def assess(answers, init_path, output, fmt, fail_under):
    """Score a self assessment.

    Start with --init to get a file listing every control, mark each one as
    met, partial, unmet or na, then run again with --answers.
    """
    if init_path:
        lines = [
            "# Mark each control: met, partial, unmet or na. Leave blank if not assessed yet.",
            "site: Unnamed site",
            "answers:",
        ]
        for group in catalog.controls()["groups"]:
            lines.append(f"  # {group['id']} {group['name']}")
            for c in group["controls"]:
                lines.append(f"  # {c['check']}")
                lines.append(f"  {c['id']}: ")
        write(init_path, "\n".join(lines) + "\n")
        return
    if not answers:
        fail("Give an answers file with --answers, or create one with --init answers.yml.")
    try:
        site, parsed = assess_mod.load_answers(answers)
    except (assess_mod.AssessmentError, ValueError) as exc:
        fail(str(exc))
    result = assess_mod.score(parsed, site)
    table(
        f"Assessment of {site or 'unnamed site'}",
        ["Group", "Name", "Score"],
        [(g["id"], g["name"], pct(g["score"])) for g in result["groups"]],
    )
    c = result["counts"]
    say(
        f"Overall {pct(result['score'])}: {c['met']} met, {c['partial']} partial, {c['unmet']} not met, "
        f"{c['na']} not applicable, {c['not_assessed']} not assessed",
        style="bold",
    )
    if result["gaps"]:
        table(
            "Largest gaps",
            ["Control", "Title", "Status", "Weight"],
            [(g["id"], g["title"], report_mod.STATUS_LABEL[g["status"]], g["weight"]) for g in result["gaps"][:8]],
        )
    if output:
        body = {
            "json": lambda r: json.dumps(r, indent=2) + "\n",
            "html": report_mod.to_html,
            "md": report_mod.to_markdown,
        }[fmt](result)
        write(output, body)
    if fail_under is not None and (result["score"] or 0) < fail_under:
        say(f"Score is below the required {fail_under:.0f}%.", style="red")
        sys.exit(1)


@main.command()
@click.option("--cidr", "-c", help="Base network for the default Purdue plan, for example 10.100.0.0/16.")
@click.option(
    "--zones", "-z", type=click.Path(exists=True, dir_okay=False), help="Zones file with your own zones and conduits."
)
@click.option("--format", "-f", "fmt", type=click.Choice(firewall.FORMATS), default="iptables", show_default=True)
@click.option(
    "--output", "-o", type=click.Path(dir_okay=False), help="Write the rules to this file instead of the terminal."
)
def network(cidr, zones, fmt, output):
    """Draft a zone plan and generate default deny firewall rules."""
    plan = resolve_plan(cidr, zones)
    if plan is None:
        fail("Give a base network with --cidr or a zones file with --zones.")
    rules = firewall.render(plan, fmt)
    findings = firewall.review(plan)
    if not output:
        # Rules go to stdout so they can be piped; keep everything else off it.
        click.echo(rules, nl=False)
        for finding in findings:
            click.echo(f"{finding['severity']}: {finding['text']}", err=True)
        return
    table("Zones", ["Level", "Zone", "Subnet"], [(z["level"], z["name"], z["cidr"]) for z in plan["zones"]])
    table(
        "Allowed conduits",
        ["From", "To", "Service", "Purpose"],
        [(c["from"], c["to"], f"{c['proto']}/{','.join(map(str, c['ports']))}", c["note"]) for c in plan["conduits"]],
    )
    for finding in findings:
        say(f"{finding['severity']}: {finding['text']}", style=SEVERITY_STYLE.get(finding["severity"]))
    write(output, rules)


def run_scan(target, ports, confirm, allow_public, timeout, workers, identify, output):
    try:
        hosts = discover.expand(target, allow_public)
    except discover.ScopeError as exc:
        fail(str(exc))
    if not confirm:
        click.confirm(
            f"Scan {len(hosts)} address(es) in {target} on {len(ports)} port(s)? "
            "Only continue if you are authorised and the plant knows",
            abort=True,
        )
    say(f"Scanning {len(hosts)} address(es), ports {', '.join(map(str, ports))}")
    found = discover.scan(hosts, ports, timeout=timeout, workers=workers, identify=identify)
    rows = []
    for host in found:
        for s in host["services"]:
            rows.append(
                (
                    host["address"],
                    s["port"],
                    s["protocol"],
                    " ".join(x for x in (s.get("vendor"), s.get("product"), s.get("revision")) if x)
                    or s.get("note", ""),
                )
            )
    if rows:
        table("Devices that answered", ["Address", "Port", "Protocol", "Identity"], rows)
    say(f"{len(found)} of {len(hosts)} address(es) answered on an industrial port.", style="bold")
    if output:
        write(
            output, json.dumps({"kind": "ics-hardening/inventory", "target": target, "hosts": found}, indent=2) + "\n"
        )


scan_options = [
    click.option("--confirm-authorised", "confirm", is_flag=True, help=AUTHORISED_HELP),
    click.option("--allow-public", is_flag=True, help="Permit targets outside private address space."),
    click.option(
        "--timeout", type=click.FloatRange(0.2, 30), default=2.0, show_default=True, help="Seconds per connection."
    ),
    click.option(
        "--workers", type=click.IntRange(1, 16), default=4, show_default=True, help="Hosts scanned in parallel."
    ),
    click.option("--output", "-o", type=click.Path(dir_okay=False), help="Write the inventory as JSON."),
]


def with_scan_options(func):
    for option in reversed(scan_options):
        func = option(func)
    return func


@main.command()
@click.option("--cidr", "-c", required=True, help="Address or network to scan.")
@click.option(
    "--protocols",
    "-p",
    multiple=True,
    type=click.Choice([p["id"] for p in catalog.protocols()]),
    help="Limit to these protocols. Repeat the option for several.",
)
@click.option("--no-identify", is_flag=True, help="Only check which ports are open; send no identity requests.")
@with_scan_options
def assets(cidr, protocols, no_identify, confirm, allow_public, timeout, workers, output):
    """Identify control system devices with read only probes.

    Opens TCP connections on industrial ports and, where a protocol defines
    an identity query (Modbus, EtherNet/IP), asks for it. Nothing is written
    to any device.
    """
    run_scan(
        cidr,
        discover.tcp_ports(set(protocols) or None),
        confirm,
        allow_public,
        timeout,
        workers,
        not no_identify,
        output,
    )


@main.command()
@click.option(
    "--assessment", "-a", type=click.Path(exists=True, dir_okay=False), help="Result file from 'assess --output'."
)
@click.option(
    "--profile", "-p", type=click.Choice(["minimal", "moderate", "strict"]), default="moderate", show_default=True
)
@click.option("--output", "-o", type=click.Path(dir_okay=False), help="Write the plan to this Markdown file.")
def harden(assessment, profile, output):
    """Turn assessment gaps into a hardening work list.

    This command writes a plan. It never changes a device or a host.
    """
    result = json.loads(Path(assessment).read_text(encoding="utf-8")) if assessment else None
    plan = report_mod.hardening_plan(profile, result)
    if output:
        write(output, plan)
    else:
        click.echo(plan)


@main.command()
@click.option(
    "--input",
    "-i",
    "input_file",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Result file from 'assess --output'.",
)
@click.option("--format", "-f", "fmt", type=click.Choice(["html", "md"]), default="html", show_default=True)
@click.option("--output", "-o", required=True, type=click.Path(dir_okay=False))
def report(input_file, fmt, output):
    """Render an assessment result as HTML or Markdown."""
    result = json.loads(Path(input_file).read_text(encoding="utf-8"))
    if result.get("kind") != "ics-hardening/assessment":
        fail(
            "That file is not an assessment result. "
            "Create one with: ics-harden assess --answers FILE --output result.json"
        )
    write(output, report_mod.to_html(result) if fmt == "html" else report_mod.to_markdown(result))


@main.command()
def protocols():
    """Security reference for common industrial protocols."""
    table(
        "Industrial protocols",
        ["Protocol", "Ports", "Authentication", "Encryption", "Exposure"],
        [
            (
                p["name"],
                ", ".join(f"{x['port']}/{x['transport']}" for x in p["ports"]),
                p["auth"],
                p["encryption"],
                p["risk"],
            )
            for p in catalog.protocols()
        ],
    )


@click.command()
@click.option("--target", "-t", required=True, help="Address or network to scan.")
@click.option(
    "--type",
    "-T",
    "scan_type",
    type=click.Choice(["quick", "full", "protocol"]),
    default="quick",
    show_default=True,
    help="quick: six common ports. full: every TCP port in the protocol reference. protocol: one protocol.",
)
@click.option(
    "--protocol", type=click.Choice([p["id"] for p in catalog.protocols()]), help="Protocol for --type protocol."
)
@with_scan_options
@click.version_option(version=__version__, prog_name="ics-scan")
def scan(target, scan_type, protocol, confirm, allow_public, timeout, workers, output):
    """Find hosts that expose industrial protocol ports."""
    if scan_type == "protocol":
        if not protocol:
            fail("--type protocol needs --protocol.")
        ports = discover.tcp_ports({protocol})
    else:
        ports = discover.QUICK_PORTS if scan_type == "quick" else discover.tcp_ports()
    run_scan(target, ports, confirm, allow_public, timeout, workers, scan_type != "quick", output)


@click.command()
@click.option(
    "--standard", "-s", type=click.Choice(list(STANDARDS)), required=True, help="Publication to view the result under."
)
@click.option(
    "--input",
    "-i",
    "input_file",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Answers file (YAML or JSON).",
)
@click.option("--output", "-o", type=click.Path(dir_okay=False), help="Write the view as JSON.")
@click.version_option(version=__version__, prog_name="ics-comply")
def comply(standard, input_file, output):
    """View an assessment under the families of another publication.

    The cross references are at family level. They point to where to look,
    they are not a statement of compliance.
    """
    try:
        site, parsed = assess_mod.load_answers(input_file)
    except (assess_mod.AssessmentError, ValueError) as exc:
        fail(str(exc))
    view = assess_mod.crosswalk(assess_mod.score(parsed, site), standard)
    if not view["rows"]:
        if not catalog.controls()["crosswalk"]["standards"][standard]["map"]:
            fail(f"No cross reference for {view['name']} is bundled with this release.")
        fail("Nothing has been assessed yet, so there is nothing to show.")
    table(
        STANDARDS[standard],
        [view["label"], "Derived from", "Score"],
        [(r["family"], ", ".join(r["from"]), pct(r["score"])) for r in view["rows"]],
    )
    say(catalog.controls()["crosswalk"]["notice"])
    if output:
        write(output, json.dumps(view, indent=2) + "\n")


@click.command()
@click.option("--pcap", type=click.Path(exists=True, dir_okay=False), help="Capture file to review (pcap or pcapng).")
@click.option("--interface", "-i", help="Capture live from this interface instead (Linux, needs root).")
@click.option(
    "--duration", type=click.IntRange(1, 86400), default=60, show_default=True, help="Seconds of live capture."
)
@click.option("--cidr", "-c", help="Base network of the default Purdue plan, to flag flows the plan does not allow.")
@click.option(
    "--zones",
    "-z",
    type=click.Path(exists=True, dir_okay=False),
    help="Zones file, to flag flows your plan does not allow.",
)
@click.option("--output", "-o", type=click.Path(dir_okay=False), help="Write the review as JSON.")
@click.version_option(version=__version__, prog_name="ics-monitor")
def monitor(pcap, interface, duration, cidr, zones, output):
    """Review control network traffic.

    Listens only. Reports write, restart, stop and download operations,
    plain text administration protocols and, with a zone plan, flows that
    cross zones without an allowed conduit.
    """
    if bool(pcap) == bool(interface):
        fail("Give either --pcap FILE or --interface NAME.")
    plan = resolve_plan(cidr, zones)
    try:
        frames = traffic.read_pcap(pcap) if pcap else traffic.capture_live(interface, duration)
        if interface:
            say(f"Listening on {interface} for {duration} s")
        review = traffic.analyse(frames, plan)
    except traffic.CaptureError as exc:
        fail(str(exc))
    say(
        f"{review['packets']} packets over {review['duration_seconds']} s, {review['decoded']} IPv4 TCP or UDP",
        style="bold",
    )
    if review["protocols"]:
        table(
            "Industrial protocols seen",
            ["Protocol", "Packets"],
            [(p["protocol"], p["packets"]) for p in review["protocols"]],
        )
    if review["findings"]:
        table(
            "Findings",
            ["Severity", "Finding", "Packets"],
            [(f["severity"], f["text"], f["count"]) for f in review["findings"]],
        )
    else:
        say("No tracked operations, plain text protocols or zone violations in this capture.")
    if output:
        write(output, json.dumps(review, indent=2) + "\n")


if __name__ == "__main__":
    main()

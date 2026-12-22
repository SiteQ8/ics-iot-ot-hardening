"""Render an assessment result as HTML or Markdown."""

from html import escape

STATUS_LABEL = {
    "met": "Met",
    "partial": "Partial",
    "unmet": "Not met",
    "na": "Not applicable",
    "not_assessed": "Not assessed",
}

CSS = """
body{font:15px/1.5 Barlow,"DIN Alternate",Bahnschrift,"Segoe UI",Arial,sans-serif;color:#1c211e;background:#dddfdb;margin:0}
main{max-width:920px;margin:0 auto;padding:40px 24px 64px}
h1{font-size:30px;line-height:1.15;margin:0 0 4px}h2{font-size:20px;margin:40px 0 8px}
p.meta{color:#555c56;margin:0 0 24px}
table{border-collapse:collapse;width:100%;background:#ebece9;border:1px solid #aeb2ac}
th,td{text-align:left;padding:7px 10px;border-top:1px solid #c9ccc7;vertical-align:top}
th{font-weight:600;border-top:0;background:#d3d6d1}td.n{font-variant-numeric:tabular-nums;white-space:nowrap}
.score{font-size:56px;font-weight:600;color:#14365c;font-variant-numeric:tabular-nums;line-height:1}
.s-unmet{border-left:5px solid #c2261b}.s-partial{border-left:5px solid #e08a00}
.note{color:#555c56;font-size:13px;margin-top:32px}
@media print{body{background:#fff}table{background:#fff}}
"""


def pct(value):
    # a half goes up, as it does in the dashboard: 62.5 is 63 in both
    return "n/a" if value is None else f"{int(value + 0.5)}%"


def to_html(result):
    c = result["counts"]
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>Assessment report: {escape(result.get('site') or 'site')}</title><style>{CSS}</style></head><body><main>",
        f"<h1>Control system security assessment</h1><p class=\"meta\">{escape(result.get('site') or 'Unnamed site')}, scored on {escape(result['generated'][:10])}</p>",
        f"<div class=\"score\">{pct(result['score'])}</div>",
        f"<p class=\"meta\">{c['met']} met, {c['partial']} partial, {c['unmet']} not met, {c['na']} not applicable, {c['not_assessed']} not assessed</p>",
        "<h2>Score by requirement group</h2><table><tr><th>Group</th><th>Name</th><th>Score</th></tr>",
    ]
    for g in result["groups"]:
        parts.append(
            f"<tr><td class=\"n\">{escape(g['id'])}</td><td>{escape(g['name'])}</td><td class=\"n\">{pct(g['score'])}</td></tr>"
        )
    parts.append("</table><h2>Gaps, highest weight first</h2>")
    if result["gaps"]:
        parts.append("<table><tr><th>Control</th><th>What is expected</th><th>Status</th><th>Weight</th></tr>")
        for gap in result["gaps"]:
            parts.append(
                f"<tr class=\"s-{gap['status']}\"><td class=\"n\">{escape(gap['id'])}</td>"
                f"<td><strong>{escape(gap['title'])}</strong><br>{escape(gap['check'])}</td>"
                f"<td class=\"n\">{STATUS_LABEL[gap['status']]}</td><td class=\"n\">{gap['weight']}</td></tr>"
            )
        parts.append("</table>")
    else:
        parts.append("<p>No gaps among the assessed controls.</p>")
    parts.append(
        '<p class="note">Requirement identifiers and titles follow IEC 62443-3-3. The expectation text and '
        "weights are editorial. This is a self-assessment aid, not a certification or an audit opinion.</p>"
        "</main></body></html>"
    )
    return "".join(parts)


def to_markdown(result):
    c = result["counts"]
    lines = [
        "# Control system security assessment",
        "",
        f"Site: {result.get('site') or 'Unnamed site'}  ",
        f"Date: {result['generated'][:10]}  ",
        f"Overall score: **{pct(result['score'])}**",
        "",
        f"{c['met']} met, {c['partial']} partial, {c['unmet']} not met, {c['na']} not applicable, "
        f"{c['not_assessed']} not assessed",
        "",
        "## Score by requirement group",
        "",
        "| Group | Name | Score |",
        "|---|---|---|",
    ]
    lines += [f"| {g['id']} | {g['name']} | {pct(g['score'])} |" for g in result["groups"]]
    lines += ["", "## Gaps, highest weight first", ""]
    if result["gaps"]:
        lines += ["| Control | Title | Status | Weight |", "|---|---|---|---|"]
        lines += [f"| {g['id']} | {g['title']} | {STATUS_LABEL[g['status']]} | {g['weight']} |" for g in result["gaps"]]
    else:
        lines.append("No gaps among the assessed controls.")
    return "\n".join(lines) + "\n"


# Where a gap can be worked on with something in this repository.
TOOLING = {
    "SR 5.1": "ics-harden network --cidr <base> to draft the zone plan",
    "SR 5.2": "ics-harden network --format nftables to generate default-deny rules",
    "SR 6.2": "ics-monitor --pcap <capture> to review control traffic",
    "SR 7.6": "scripts/system-hardening/ for Windows and Linux baselines",
    "SR 7.7": "scripts/system-hardening/ to disable unused services",
    "SR 7.8": "ics-harden assets --cidr <range> to build the inventory",
    "SR 2.8": "scripts/siem/ for forwarding events to a SIEM",
}
PROFILE_WEIGHT = {"minimal": 3, "moderate": 2, "strict": 1}


def hardening_plan(profile, result=None):
    """A work list in Markdown. With a result it lists the gaps, without one the baseline."""
    from .catalog import all_controls

    floor = PROFILE_WEIGHT[profile]
    if result:
        items = [
            (g["id"], g["title"], g["check"], g["weight"], STATUS_LABEL[g["status"]])
            for g in result["gaps"]
            if g["weight"] >= floor
        ]
        intro = f"Open gaps from the assessment of {result.get('site') or 'the site'}, weight {floor} and above."
    else:
        items = [
            (c["id"], c["title"], c["check"], c["weight"], "To verify")
            for _, c in all_controls()
            if c["weight"] >= floor
        ]
        intro = f"Baseline work list for the {profile} profile: every control of weight {floor} and above."
    items.sort(key=lambda i: -i[3])
    lines = [
        f"# Hardening plan ({profile} profile)",
        "",
        intro,
        "Nothing in this plan is applied automatically. Each item needs an owner and a maintenance window.",
        "",
    ]
    for cid, title, check, weight, status in items:
        lines.append(f"- [ ] **{cid} {title}** (weight {weight}, {status.lower()})  ")
        lines.append(f"  {check}")
        if cid in TOOLING:
            lines.append(f"  Tooling: `{TOOLING[cid]}`")
    if not items:
        lines.append("No items at this profile.")
    return "\n".join(lines) + "\n"

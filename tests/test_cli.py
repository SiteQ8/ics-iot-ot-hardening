import json

from click.testing import CliRunner

from ics_hardening import __version__, cli
from .conftest import ROOT

EXAMPLES = ROOT / "examples"


def run(command, args):
    result = CliRunner().invoke(command, args, catch_exceptions=False)
    return result


def test_entry_points_and_version():
    assert set(cli.main.commands) == {"assess", "network", "assets", "harden", "report", "protocols"}
    assert __version__ in run(cli.main, ["--version"]).output
    assert set(cli.STANDARDS) == {"iec62443", "nist800-82", "nerc-cip", "mitre-ics", "cis-v8", "cbk-corf"}


def test_assess_init_then_score_then_report(tmp_path):
    template = tmp_path / "answers.yml"
    assert run(cli.main, ["assess", "--init", str(template)]).exit_code == 0
    assert template.read_text().count("SR ") == 51 and "OP 10:" in template.read_text()
    blank = run(cli.main, ["assess", "-a", str(template)])
    assert blank.exit_code == 0 and "61 not assessed" in blank.output

    out = tmp_path / "result.json"
    scored = run(cli.main, ["assess", "-a", str(EXAMPLES / "answers.example.yml"), "-o", str(out)])
    assert scored.exit_code == 0
    result = json.loads(out.read_text())
    assert result["kind"] == "ics-hardening/assessment" and 0 < result["score"] < 100

    html = tmp_path / "report.html"
    assert run(cli.main, ["report", "-i", str(out), "-o", str(html)]).exit_code == 0
    assert "SR 6.2" in html.read_text() and "<script" not in html.read_text()

    plan = run(cli.main, ["harden", "-a", str(out), "-p", "minimal"])
    assert "SR 6.2 Continuous monitoring" in plan.output and "ics-monitor --pcap" in plan.output


def test_fail_under_sets_exit_status():
    args = ["assess", "-a", str(EXAMPLES / "answers.example.yml"), "--fail-under"]
    assert run(cli.main, args + ["10"]).exit_code == 0
    assert run(cli.main, args + ["99"]).exit_code == 1


def test_network_prints_only_rules_on_stdout():
    result = run(cli.main, ["network", "--cidr", "10.100.0.0/16", "--format", "json"])
    assert json.loads(result.stdout)["zones"][0]["cidr"] == "10.100.10.0/24"
    custom = run(cli.main, ["network", "-z", str(EXAMPLES / "zones.example.yml"), "-f", "asa"])
    assert "object network ZONE_CONTROL" in custom.stdout and "172.20.60.0 255.255.254.0" in custom.stdout
    assert run(cli.main, ["network"]).exit_code != 0


def test_scan_refuses_public_ranges_and_asks_before_scanning():
    assert "not a private range" in run(cli.scan, ["-t", "8.8.8.0/28"]).output
    declined = CliRunner().invoke(cli.scan, ["-t", "127.0.0.1"], input="n\n")
    assert declined.exit_code == 1 and "authorised" in declined.output


def test_comply_views():
    answers = str(EXAMPLES / "answers.example.yml")
    assert "CIP-005 Electronic Security Perimeters" in run(cli.comply, ["-s", "nerc-cip", "-i", answers]).output
    missing = run(cli.comply, ["-s", "cbk-corf", "-i", answers])
    assert missing.exit_code != 0 and "No cross-reference" in missing.output


def test_monitor_on_sample_capture(tmp_path):
    out = tmp_path / "review.json"
    result = run(
        cli.monitor, ["--pcap", str(EXAMPLES / "sample-capture.pcap"), "--cidr", "10.100.0.0/16", "-o", str(out)]
    )
    assert result.exit_code == 0 and "PLC stop" in result.output
    assert json.loads(out.read_text())["kind"] == "ics-hardening/traffic-review"
    assert run(cli.monitor, []).exit_code != 0

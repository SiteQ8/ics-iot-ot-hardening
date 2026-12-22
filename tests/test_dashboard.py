"""The dashboard carries its own copy of the catalogue and its own scoring and
rule generation in JavaScript. These tests keep them from drifting."""

import ipaddress
import json
import re
import shutil
import subprocess

import pytest
import yaml

from ics_hardening import assess, firewall
from .conftest import ROOT

GUI = ROOT / "gui"
node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


def run_js(expression):
    core = json.dumps(str(GUI / "js" / "core.js"))
    script = f"const ICS=require({core});process.stdout.write(JSON.stringify({expression}))"
    return json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout)


@pytest.mark.parametrize("name", ["controls.json", "protocols.json"])
def test_dashboard_data_is_the_packaged_data(name):
    assert (GUI / "data" / name).read_bytes() == (ROOT / "src" / "ics_hardening" / "data" / name).read_bytes()


def test_sample_answers_match_the_example_file():
    sample = json.loads((GUI / "data" / "sample.json").read_text(encoding="utf-8"))
    example = yaml.safe_load((ROOT / "examples" / "answers.example.yml").read_text(encoding="utf-8"))
    assert sample["assessment"]["answers"] == assess.normalise(example["answers"])
    assert sample["assessment"]["site"] == example["site"]


@node
@pytest.mark.parametrize("cidr", ["10.100.0.0/16", "172.16.9.4/12", "192.168.0.0/16"])
@pytest.mark.parametrize("fmt", firewall.FORMATS)
def test_firewall_output_is_identical(cidr, fmt):
    js = run_js(f"ICS.render(ICS.defaultPlan({json.dumps(cidr)}), {json.dumps(fmt)})")
    assert js == firewall.render(firewall.default_plan(cidr), fmt)


@node
def test_scoring_is_identical():
    example = yaml.safe_load((ROOT / "examples" / "answers.example.yml").read_text(encoding="utf-8"))
    answers = assess.normalise(example["answers"])
    expected = assess.score(answers)
    catalog = json.dumps(str(GUI / "data" / "controls.json"))
    js = run_js(
        f"(()=>{{const c=require({catalog});const r=ICS.score(c,{json.dumps(answers)});"
        f"return {{r, x: ICS.crosswalk(c, r, 'cis-v8')}}}})()"
    )
    for key in ("score", "counts", "groups", "gaps"):
        assert js["r"][key] == expected[key]
    assert js["x"] == assess.crosswalk(expected, "cis-v8")


@node
def test_sample_runs_stay_inside_the_range_that_was_typed():
    addresses = [a["address"] for a in json.loads((GUI / "data" / "sample.json").read_text(encoding="utf-8"))["assets"]]
    for text in ("10.100.60.0/24", "10.100.60.22", "10.100.32.7/19", "0.0.0.0/0", "192.168.0.0/16"):
        net = ipaddress.ip_network(text, strict=False)
        js = run_js(f"{json.dumps(addresses)}.map(a=>ICS.inRange(a,{json.dumps(text)}))")
        assert js == [ipaddress.ip_address(a) in net for a in addresses], text
    for text in ("", "plant", "10.100.60/24", "10.100.60.300", "10.100.60.0/33"):
        assert run_js(f"ICS.inRange('10.100.60.22',{json.dumps(text)})") is None, text


def test_the_sample_plant_does_not_contradict_itself():
    sample = json.loads((GUI / "data" / "sample.json").read_text(encoding="utf-8"))
    assets = {a["id"]: a for a in sample["assets"]}
    for address, reading in sample["snmp"].items():
        assert assets[reading["name"]]["address"] == address
        assert assets[reading["name"]]["firmware"] in reading["descr"]
    open_findings = [a for a in assets.values() if a["finding"] and a["status"] == "online"]
    review = next(i for i in sample["incidents"] if "inventory review" in i["title"])
    assert len(assets) == 20 and review["detail"].startswith("Twenty devices")
    assert len(open_findings) == 9 and "nine with open configuration findings" in review["detail"]


def test_the_terminal_rounds_a_score_as_the_dashboard_does():
    from ics_hardening import report

    assert [report.pct(v) for v in (62.5, 61.5, 59.4, 0, 100, None)] == ["63%", "62%", "59%", "0%", "100%", "n/a"]


def test_no_remote_requests_in_the_dashboard():
    # It has to work on an isolated network, so nothing may load from elsewhere.
    for path in list(GUI.glob("*.html")) + list(GUI.glob("*.css")) + list(GUI.glob("js/*.js")):
        text = path.read_text(encoding="utf-8")
        loads = re.findall(
            r"""(?:src|href)=["'](https?:)?//[^"']+|url\(["']?https?:|@import|fetch\(["']https?:""", text
        )
        links = [m for m in re.findall(r"""<a [^>]*href=["']https?://""", text)]
        assert len(loads) <= len(links), f"{path.name} loads a remote resource"


def test_the_network_and_the_rule_format_are_not_cut_in_a_narrow_window():
    css = (GUI / "app.css").read_text(encoding="utf-8")
    narrow = css.split("@media (max-width:1080px){", 1)[1].split("@media", 1)[0]
    assert ".form.wide{grid-template-columns:repeat(2,minmax(0,1fr))}" in narrow
    assert ".form.wide .actions{grid-column:1/-1}" in narrow      # the buttons go under the two fields


@node
def test_capture_review_is_identical(tmp_path):
    from ics_hardening import traffic

    capture = ROOT / "examples" / "sample-capture.pcap"
    plan = firewall.default_plan("10.100.0.0/16")
    expected = traffic.analyse(traffic.read_pcap(capture), plan)
    script = (
        f"const ICS=require({json.dumps(str(GUI / 'js' / 'core.js'))});"
        f"const T=require({json.dumps(str(GUI / 'js' / 'traffic.js'))});"
        f"const names=ICS.portIndex(require({json.dumps(str(GUI / 'data' / 'protocols.json'))}).protocols);"
        f"const buf=require('fs').readFileSync({json.dumps(str(capture))});"
        "const frames=T.read(buf.buffer.slice(buf.byteOffset,buf.byteOffset+buf.byteLength));"
        "const plan=ICS.defaultPlan('10.100.0.0/16');"
        "process.stdout.write(JSON.stringify([T.analyse(frames,names,plan),T.analyse(frames,names,null)]))"
    )
    with_plan, without = json.loads(
        subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout
    )
    assert with_plan == expected
    assert without == traffic.analyse(traffic.read_pcap(capture))


@node
def test_edited_plan_round_trips_through_the_zones_file():
    """A plan edited in the dashboard, exported as YAML and fed to the CLI gives the same rules and review."""
    names = json.dumps(str(GUI / "data" / "protocols.json"))
    js = run_js(
        "(()=>{const p=ICS.defaultPlan('10.100.0.0/16');"
        f"const names=ICS.portIndex(require({names}).protocols);"
        "p.conduits.splice(1,2);"
        "p.conduits.push(ICS.conduit(p,'enterprise','control','tcp','502, 44818','  Legacy  \"report\"  link '));"
        "p.conduits.push(ICS.conduit(p,'dmz','operations','tcp','502','Historian poll'));"
        "p.conduits.push(ICS.conduit(p,'supervisory','process','udp','47808',''));"
        "return {yaml:ICS.toYaml(p),out:['iptables','nftables','asa','json'].map(f=>ICS.render(p,f,names))}})()"
    )
    plan = firewall.load_plan(yaml.safe_load(js["yaml"]))
    assert [firewall.render(plan, f) for f in firewall.FORMATS] == js["out"]
    severities = [f["severity"] for f in firewall.review(plan)]
    assert severities == ["high", "medium", "medium"]


@node
@pytest.mark.parametrize(
    "bad",
    [
        ["a", "dmz", "tcp", "1"],
        ["dmz", "dmz", "tcp", "1"],
        ["dmz", "control", "icmp", "1"],
        ["dmz", "control", "tcp", "0"],
        ["dmz", "control", "tcp", "80,x"],
        ["dmz", "control", "tcp", ""],
    ],
)
def test_conduit_validation(bad):
    args = ",".join(json.dumps(a) for a in bad)
    attempt = f"ICS.conduit(ICS.defaultPlan('10.100.0.0/16'),{args},'')"
    assert run_js(f"(()=>{{try{{{attempt};return 'ok'}}catch(e){{return 'rejected'}}}})()") == "rejected"


@node
@pytest.mark.parametrize("profile", ["minimal", "moderate", "strict"])
def test_work_list_is_identical(profile):
    from ics_hardening import report

    example = yaml.safe_load((ROOT / "examples" / "answers.example.yml").read_text(encoding="utf-8"))
    answers = assess.normalise(example["answers"])
    result = assess.score(answers, example["site"])
    catalog = json.dumps(str(GUI / "data" / "controls.json"))
    scored = f"ICS.score(require({catalog}), {json.dumps(answers)})"
    js = run_js(f"ICS.hardeningPlan({json.dumps(profile)}, {scored}, {json.dumps(example['site'])})")
    assert js == report.hardening_plan(profile, result)

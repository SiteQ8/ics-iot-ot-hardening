"""The dashboard carries its own copy of the catalogue and its own scoring and
rule generation in JavaScript. These tests keep them from drifting."""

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


def test_no_remote_requests_in_the_dashboard():
    # It has to work on an isolated network, so nothing may load from elsewhere.
    for path in list(GUI.glob("*.html")) + list(GUI.glob("*.css")) + list(GUI.glob("js/*.js")):
        text = path.read_text(encoding="utf-8")
        loads = re.findall(
            r"""(?:src|href)=["'](https?:)?//[^"']+|url\(["']?https?:|@import|fetch\(["']https?:""", text
        )
        links = [m for m in re.findall(r"""<a [^>]*href=["']https?://""", text)]
        assert len(loads) <= len(links), f"{path.name} loads a remote resource"

# <img src="gui/about/mark.svg" width="36" height="36" alt="" align="center"> ICS/IoT/OT Hardening Framework

<!-- film -->
![Eleven seconds of the dashboard: a line from the office network to the controllers is added to the plan, the review says that it bypasses the DMZ, it is taken out, and the firewall rules of the plan are read](gui/about/flow.gif)

Score your plant against IEC 62443 and take away the firewall rules for its zones.

**[Open it](https://siteq8.github.io/ics-iot-ot-hardening/gui/)** | [How it works](https://siteq8.github.io/ics-iot-ot-hardening/gui/about/) | [بالعربية](#بالعربية)
<!-- /film -->

[![MIT licence](https://img.shields.io/badge/licence-MIT-16202b.svg)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/SiteQ8/ics-iot-ot-hardening?color=1d5fbf&label=release)](https://github.com/SiteQ8/ics-iot-ot-hardening/releases)
[![Tests](https://github.com/SiteQ8/ics-iot-ot-hardening/actions/workflows/ci.yml/badge.svg)](https://github.com/SiteQ8/ics-iot-ot-hardening/actions/workflows/ci.yml)

A toolkit for people who secure industrial control systems. It scores a plant against IEC 62443-3-3, drafts firewall rules for its Purdue zones, identifies devices with read-only probes, and reviews network captures for the operations that matter on a control network: writes, stops, restarts and downloads.

There are two parts. The command line tools do the work on your network. The dashboard is a static page that runs offline, where you fill in the assessment and read the results.

Enter the dashboard with one of its two buttons, or sign in as `admin` / `ICS@Secure2025`, or as `analyst` / `OT@View2025` for the read-only role.

## What it does

| Task | Command | What you get |
|---|---|---|
| Self-assessment | `ics-harden assess` | A weighted score across the 51 system requirements of IEC 62443-3-3 and 10 operational practices, with the gaps ranked |
| Zone firewall rules | `ics-harden network` | A seven-zone Purdue plan with an industrial DMZ, rendered as iptables, nftables or Cisco ASA rules that drop and log by default |
| Device identification | `ics-harden assets`, `ics-scan` | Hosts answering on industrial ports, with vendor and model where Modbus or EtherNet/IP offer an identity query |
| Traffic review | `ics-monitor` | Modbus writes, S7 stops and downloads, DNP3 operates and restarts, plain-text administration protocols, and flows the zone plan does not allow |
| Views by publication | `ics-comply` | The same assessment regrouped under NIST SP 800-53 families, NERC CIP standards, CIS Controls or ATT&CK for ICS tactics |
| Work list | `ics-harden harden` | A Markdown plan built from the assessment gaps |
| Protocol reference | `ics-harden protocols` | Ports, native security and hardening notes for 12 industrial protocols |

## Safety

A careless scan can stop a control system, so the tools hold back:

- Nothing writes to a device. The probes open a TCP connection and close it, or send a request the protocol defines as an identity query.
- Scanning asks you to confirm authorisation, refuses public address ranges unless you pass `--allow-public`, and stops at 1,024 addresses per run.
- `ics-monitor` only listens. The safest way to use it is on a capture file taken from a span port.
- `ics-harden harden` writes a plan. It never changes a host or a device.
- The firewall rules are a draft for review. Test them in a maintenance window before they go near a live process.

## Install

Python 3.10 or later. CI runs on 3.11, 3.12 and 3.13.

```bash
pip install git+https://github.com/SiteQ8/ics-iot-ot-hardening.git
```

Or from a clone, with the test tools:

```bash
git clone https://github.com/SiteQ8/ics-iot-ot-hardening.git
cd ics-iot-ot-hardening
pip install -e ".[dev]"
pytest
```

Or with Docker:

```bash
docker build -t ics-hardening .
docker run --rm ics-hardening --help
```

## A first run

The repository ships a fictional plant under `examples/`, so every command below works straight after install.

```bash
# 1. Score the sample assessment and write the result
ics-harden assess --answers examples/answers.example.yml --output result.json

# 2. Turn the gaps into a report and a work list
ics-harden report --input result.json --output report.html
ics-harden harden --assessment result.json --profile moderate --output plan.md

# 3. Draft firewall rules for a plant on 10.100.0.0/16
ics-harden network --cidr 10.100.0.0/16 --format nftables > ics-zones.nft

# 4. Review the sample capture against that zone plan
ics-monitor --pcap examples/sample-capture.pcap --cidr 10.100.0.0/16 --output review.json
```

![Output of ics-monitor and ics-harden assess on the bundled examples](docs/screenshots/cli.svg)

For your own plant, start with an empty answers file:

```bash
ics-harden assess --init answers.yml     # lists every control with its check sentence
ics-harden assess --answers answers.yml --fail-under 60
```

`--fail-under` sets the exit status, which makes the assessment usable as a gate in a pipeline.

To describe your own zones and conduits, copy `examples/zones.example.yml` and pass it with `--zones`. The plan is reviewed before rules are written: overlapping subnets, conduits that bypass the DMZ and fieldbus protocols crossing it are reported.

To scan, name the range and confirm that you are authorised:

```bash
ics-scan --target 10.100.60.0/24 --type quick
ics-harden assets --cidr 10.100.60.0/24 --protocols modbus --output inventory.json
```

## Dashboard

The dashboard is a static page with no server side and no external requests, fonts included, so it can be copied to an isolated network.

```bash
python -m http.server --directory gui 8080
```

It opens on sample data for a fictional plant, labelled as such. **Load a report** replaces the sample with the JSON written by `assess`, `assets` or `ics-monitor`. You can also review a pcap or pcapng capture directly on the Incidents page: the file is read in the browser and never uploaded. Answers and settings stay in the browser.

| Section | Contents |
|---|---|
| Overview | Incidents by priority, a plant map of devices and allowed conduits by Purdue level, assessment score and the largest gaps |
| Assessment | All 61 controls with live scoring, export for the command line, work list as Markdown |
| Compliance | The assessment regrouped under other publications |
| Network | Zone plan you can edit, a review of the plan as you change it, firewall rules identical to the command line output, zones file export |
| Protocols | Reference for 12 industrial protocols |
| Incidents | Capture review in the browser, sample timeline, or the findings from `ics-monitor` |
| Assets | Sample inventory, or your own, with CSV export |
| Discovery, Scanner | Sample runs, and the exact command to run on your network |
| SNMP | Version and community string checks against your policy |
| Settings | Display, scan defaults, SNMP policy, alert thresholds |

The colours follow the practice of good operator screens. Normal is grey, colour is kept for what needs attention, and each priority has a shape of its own for those who do not see the colour. There is a dark theme for the night shift.

| Assessment | Network |
|---|---|
| ![Assessment](docs/screenshots/assessment.png) | ![Network zones and firewall rules](docs/screenshots/network.png) |

| Incidents | Night shift |
|---|---|
| ![Incidents](docs/screenshots/incidents.png) | ![Overview in the night shift theme](docs/screenshots/overview-night.png) |

<p align="center">
  <img src="docs/screenshots/phone-overview.png" alt="Overview on a phone" width="260">
  &nbsp;&nbsp;
  <img src="docs/screenshots/phone-assessment.png" alt="Assessment on a phone" width="260">
</p>

### About the demo data and the sign-in

Every metric, device, finding and incident shown before you load a report is a hardcoded sample that only shows how the tool works. The plant is fictional, and the picture on the sign-in page is an illustration, not a photograph of a real site. The sign-in demonstrates the admin and read-only roles on a static page. It is not access control, so do not rely on it to protect anything.

## What the assessment is and is not

Requirement identifiers and titles follow IEC 62443-3-3. The check sentences and the weights from 1 to 3 are editorial, written for self-assessment. Security levels and requirement enhancements are not reproduced, so use the licensed standard for those. Ten operational practices (incident response and physical security) are added as a separate group because 62443-3-3 does not cover them.

The views under other publications are family-level cross-references. They show where to look in NIST SP 800-82, NERC CIP, CIS Controls and ATT&CK for ICS. They are not a clause-by-clause mapping and not a statement of compliance. No cross-reference for the CBK Cyber and Operational Resilience Framework is bundled.

A score here is an aid to planning. It is not a certification or an audit opinion.

## Repository layout

```
src/ics_hardening/                          Python package: assess, firewall, discover, traffic, report, cli
src/ics_hardening/data/                     Control catalogue and protocol reference (JSON)
gui/                                        Dashboard, served by GitHub Pages from the main branch under /gui/
examples/                                   Sample answers, zones file and synthetic capture
tests/                                      Test suite, including Python and JavaScript parity checks
scripts/, monitor/, tools/asset-discovery/  Earlier standalone scripts
templates/                                  Outlines for policies and procedures, and how to write the firewall rules
docs/                                       Implementation guides, Kuwait and GCC references
```

The standalone scripts under `scripts/` are older than the package and have their own dependencies (`pip install -e ".[scripts]"`). They are kept for reference and are not covered by the test suite. Read a script before running it. The Windows and Linux hardening scripts change system settings.

## Tests

```bash
pytest
```

The suite starts local Modbus and EtherNet/IP responders to test the identity probes, builds captures packet by packet to test the traffic review, checks the nftables output with the real `nft` parser when it is installed, and runs the dashboard's JavaScript under Node to confirm it produces the same scores, firewall rules, plan review, work list and capture findings as the Python.

## Regional references

- [Kuwait](docs/kuwait.md)
- [GCC](docs/gcc.md)
- [International frameworks](docs/framework.md)

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Useful additions: identity probes for more protocols with a test responder for each, further crosswalks checked against the source publication, and vendor-specific hardening notes.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="gui/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

The exercise on zones and conduits in my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), is solved on the made-up plant that comes with the tool, in the chapter on operational technology. In the chapter on security operations, the same capture teaches an analyst what to watch for.

ICS/IoT/OT Hardening Framework is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
قس منشأتك على IEC 62443 وخذ قواعد جدار الحماية لمناطقها.

**[افتحها](https://siteq8.github.io/ics-iot-ot-hardening/gui/)** | [شرحها](https://siteq8.github.io/ics-iot-ot-hardening/gui/about/ar/)
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="gui/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

تمرين المناطق والقنوات في فصل الأنظمة الصناعية من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) يحل على المصنع المتخيل المرفق بالأداة، ومن الملف الملتقط نفسه يتعلم المحلل في فصل العمليات الأمنية ما يراقبه.

&rlm;ICS/IoT/OT Hardening Framework من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT. See [LICENSE](LICENSE). The bundled typefaces are under the SIL Open Font License, see `gui/fonts/LICENSE.txt`.

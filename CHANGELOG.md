# Changelog

## [Unreleased]

### Added
- A page about the tools with a film of the dashboard at work. The seven zones of the sample plant are drawn on it with the ten rules between them, and the packets of the sample capture are held against those rules. A note on the first visit and a short tour of the dashboard.

### Changed
- In the dark theme a critical condition is a full red with white text, as in the light one.
- `templates/` listed policies, procedures and firewall files that were never in the repository. The three pages are now outlines that stand on their own, and the firewall page gives the commands that write the rules.
- `docs/framework.md` points to version 2.0 of the NIST Cybersecurity Framework and to the 2018 edition of the OWASP IoT list. `docs/gcc.md` lists the control system standard of Qatar.
- `scripts/setup.sh` no longer mentions files that do not exist.
- The sample runs of Discovery and Scanner answer only for the range and the ports you typed, and a device that is offline stays silent. They used to list the whole plant.
- The time limit and the number of hosts in Settings go into the commands that the dashboard writes. Two settings that did nothing are gone.
- The terminal and the HTML report round a score as the dashboard does. 62.5 was 62 in one and 63 in the other.
- `docs/kuwait.md` lists the Cyber and Operational Resilience Framework of the Central Bank of Kuwait, which took the place of the framework of 2020.
- On a phone the inventory shows the whole finding.
- In a window narrower than 1080 pixels the Network page shows the whole base network and the whole name of the rule format. Both used to be cut.

## [3.1.0] - 2026-12-20

### Added
- Capture review in the dashboard: choose a pcap or pcapng file on the Incidents page and it is analysed in the browser against your zone plan. Nothing is uploaded.
- Editable zone plan on the Network page: add and remove conduits, see the plan reviewed as you change it, and export a zones file for `ics-harden network --zones`.
- Work list download on the Assessment page, the same Markdown that `ics-harden harden` writes.
- A picture and handwritten notes on the sign-in page. The picture is an illustration, not a real site.
- Tests that hold the browser's capture review, plan review, zones file and work list to the Python output.

### Changed
- Python 3.10 or later. CI runs on 3.11, 3.12 and 3.13, because the runner no longer offers 3.9.
- `docs/kuwait.md` now lists the National Basic Cybersecurity Controls.

### Removed
- The separate Pages deployment workflow. The site is served from the main branch, and the second deployment published the dashboard at a different path whenever it finished last.

## [3.0.0] - 2026-12-20

The command line tools now do the work they describe, and the dashboard was rebuilt around them.

### Added
- `ics-harden assess`: weighted self-assessment against the 51 system requirements of IEC 62443-3-3 plus 10 operational practices. `--init` writes an answers file, `--fail-under` sets the exit status.
- `ics-harden network`: zone plan review and firewall rules for iptables, nftables and Cisco ASA, from the default Purdue plan or a zones file.
- `ics-harden assets` and `ics-scan`: read-only identification with Modbus device identification, EtherNet/IP ListIdentity and an ISO transport check. Scans ask for confirmation and refuse public ranges by default.
- `ics-monitor`: review of pcap files or a live interface for Modbus, S7comm and DNP3 control operations, plain-text protocols and zone violations.
- `ics-comply`: the assessment viewed under NIST SP 800-53 families, NERC CIP standards, CIS Controls and ATT&CK for ICS tactics.
- `ics-harden report`, `harden` and `protocols`.
- Example answers, zones file and a synthetic capture under `examples/`.
- Dashboard: live assessment scoring, firewall rules identical to the command line output, loading of assessment, inventory and traffic review files, CSV export, settings that persist, a read-only analyst role, a night shift theme and a phone layout.
- Plant map on the overview and the sign-in page: devices by Purdue level, the allowed conduits with traffic moving along them, and an attempt from the enterprise network shown dropped at the DMZ.
- Largest gaps panel on the overview, taken from the assessment.
- New emblem and visual identity. Typefaces are bundled, so the dashboard makes no external requests.
- Tests for every module, including parity checks between the Python and the dashboard JavaScript.

### Changed
- Core dependencies are now click, pyyaml and rich. The libraries needed by the standalone scripts moved to the `scripts` extra.
- Screenshots in the README are captures of the running dashboard and of real command output.
- Sample devices carry configuration findings instead of CVE identifiers.
- `assess` takes `--answers` instead of `--target` and `--level`. `harden` writes a plan and no longer takes `--network`, `--arch` or `--dry-run`. `ics-scan` drops the `firmware` type.

### Removed
- Invented control counts and scores in the command line output and the dashboard.
- Install instructions for a PyPI package that was never published.

## [2.0.0] - 2026-03-10

### Added
- Login screen with demo credentials (admin / ICS@Secure2025)
- Analyst role with read-only access (analyst / OT@View2025)
- User badge in header with logout functionality
- Asset Inventory tab: 15 demo ICS assets with:
  - PLCs (Siemens S7-1500, Allen-Bradley, Schneider M580)
  - RTUs (GE D400, ABB RTU560)
  - HMIs (Wonderware, Ignition)
  - Engineering Workstation, SCADA Server, Historian
  - OT Firewall, Industrial Switch, BMS, SIS, VFD
  - Vendor, firmware, IP, protocol, Purdue level, vulnerability status
- Incidents Timeline tab: 12 realistic ICS security incidents:
  - Unauthorized Modbus writes, S7comm auth bypass, SMBv1 detection
  - Port scans from IT to OT, BACnet discovery, firmware upload attempts
  - DNP3 DoS storms, expired TLS, unauthorized VPN, NTP drift
  - Color-coded severity (critical/high/medium/low)
- Dashboard expanded to 8 tabs (was 6)
- Author attribution throughout

### Changed
- Footer updated with full author name (Ali AlEnezi)
- Navigation supports 8 tabs

## [1.0.0] - 2025

### Initial Release
- 6-tab interactive GUI dashboard
- 1,247 security controls
- Security posture metrics
- Interactive Purdue Model
- Network topology visualization
- Firewall rule generator for ICS protocols
- Multi-standard compliance engine
- ICS vulnerability scanner (demo)
- 12 ICS protocol security reference
- CLI toolkit and Python scripts
- Docker deployment support

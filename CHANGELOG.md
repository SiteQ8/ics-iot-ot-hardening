# Changelog

## [3.0.0] - 2026-12-20

The command line tools now do the work they describe, and the dashboard was rebuilt around them.

### Added
- `ics-harden assess`: weighted self assessment against the 51 system requirements of IEC 62443-3-3 plus 10 operational practices. `--init` writes an answers file, `--fail-under` sets the exit status.
- `ics-harden network`: zone plan review and firewall rules for iptables, nftables and Cisco ASA, from the default Purdue plan or a zones file.
- `ics-harden assets` and `ics-scan`: read only identification with Modbus device identification, EtherNet/IP ListIdentity and an ISO transport check. Scans ask for confirmation and refuse public ranges by default.
- `ics-monitor`: review of pcap files or a live interface for Modbus, S7comm and DNP3 control operations, plain text protocols and zone violations.
- `ics-comply`: the assessment viewed under NIST SP 800-53 families, NERC CIP standards, CIS Controls and ATT&CK for ICS tactics.
- `ics-harden report`, `harden` and `protocols`.
- Example answers, zones file and a synthetic capture under `examples/`.
- Dashboard: live assessment scoring, firewall rules identical to the command line output, loading of assessment, inventory and traffic review files, CSV export, settings that persist, a read only analyst role, a night shift theme and a phone layout.
- Plant map on the overview and the sign in page: devices by Purdue level, the allowed conduits with traffic moving along them, and an attempt from the enterprise network shown dropped at the DMZ.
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

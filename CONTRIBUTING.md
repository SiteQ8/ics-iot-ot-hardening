# Contributing

Thank you for considering a contribution. This project is small, so the process is light.

## Before you start

Open an issue for anything larger than a fix, so the approach can be agreed before you spend time on it. For a security problem in the tools themselves, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## Setup

```bash
git clone https://github.com/SiteQ8/ics-iot-ot-hardening.git
cd ics-iot-ot-hardening
pip install -e ".[dev]"
pytest
```

Node 18 or later is needed for the tests that run the dashboard's JavaScript. Without it those tests are skipped.

## What a change needs

- Tests. A new probe comes with a local responder in `tests/conftest.py`. A new traffic rule comes with a packet built in the test.
- `black src tests` and `flake8 src tests` pass.
- If you touch scoring or firewall output, change `src/ics_hardening/` and `gui/js/core.js` together. `tests/test_dashboard.py` fails when they differ.
- If you edit the catalogue in `src/ics_hardening/data/`, copy it to `gui/data/`. A test compares the two byte for byte.
- The dashboard loads nothing from other hosts. Keep it that way so it works on isolated networks.

## Safety rules for device-facing code

These are not negotiable, because the targets are control systems.

- No request that writes to a device, changes its mode or reads process data.
- Identity queries only where the protocol defines one. Otherwise a TCP connect and close.
- New scan options default to the slower, quieter behaviour.
- Sample data uses fictional sites and documentation address ranges. No real organisations.

## Catalogue and cross-references

Requirement titles follow IEC 62443-3-3. Check sentences are written in our own words and are not copied from the standard. If you add or correct a cross-reference, cite the clause or table of the source publication in the pull request.

## Commits and pull requests

Write the commit subject as a short sentence saying what changed. Keep one topic per pull request and describe how you tested it.

## Licence

By contributing you agree that your work is released under the MIT licence of this repository.

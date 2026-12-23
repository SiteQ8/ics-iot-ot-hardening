"""House rules for the text in this repository."""

import re
import subprocess

from ics_hardening import __version__
from .conftest import ROOT

BINARY = {".png", ".jpg", ".gif", ".webp", ".mp4", ".woff2", ".pcap", ".ico"}


def tracked_text():
    names = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True)
    for name in names.stdout.splitlines():
        path = ROOT / name
        if path.suffix in BINARY or not path.is_file():
            continue
        yield name, path.read_text(encoding="utf-8", errors="replace")


def test_no_typographic_dashes():
    offenders = [name for name, text in tracked_text() if re.search("[\u2013\u2014]", text)]
    assert offenders == []


def test_version_is_the_same_everywhere():
    assert f'version = "{__version__}"' in (ROOT / "pyproject.toml").read_text()
    assert f"var VERSION = '{__version__}'" in (ROOT / "gui" / "js" / "app.js").read_text()
    assert f"## [{__version__}]" in (ROOT / "CHANGELOG.md").read_text()


def test_readme_images_exist():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for target in re.findall(r'(?:\]\(|src="|srcset=")(docs/[^)"]+)', readme):
        assert (ROOT / target).is_file(), target

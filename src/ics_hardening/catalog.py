"""Access to the bundled control catalogue and protocol reference."""

import json
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"


@lru_cache(maxsize=None)
def _load(name):
    with open(DATA_DIR / name, encoding="utf-8") as fh:
        return json.load(fh)


def controls():
    return _load("controls.json")


def protocols():
    return _load("protocols.json")["protocols"]


def all_controls():
    """Flat list of (group, control) pairs in catalogue order."""
    return [(g, c) for g in controls()["groups"] for c in g["controls"]]


def port_index():
    """Map (transport, port) to protocol name. Port 102 is shared by two entries."""
    index = {}
    for proto in protocols():
        for p in proto["ports"]:
            key = (p["transport"], p["port"])
            index[key] = proto["name"] if key not in index else index[key] + " / " + proto["name"]
    return index

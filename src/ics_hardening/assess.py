"""Score a self-assessment against the control catalogue."""

import json
import math
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, catalog

VALID = ("met", "partial", "unmet", "na")
ALIASES = {True: "met", False: "unmet", "yes": "met", "no": "unmet", "n/a": "na", "none": "na"}


class AssessmentError(ValueError):
    pass


def load_answers(path):
    """Read an answers file (JSON or YAML) and return (site, answers)."""
    text = Path(path).read_text(encoding="utf-8")
    if str(path).lower().endswith((".yml", ".yaml")):
        import yaml

        doc = yaml.safe_load(text)
    else:
        doc = json.loads(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("answers"), dict):
        raise AssessmentError("The answers file needs a top level 'answers' mapping of control id to status.")
    return doc.get("site", ""), normalise(doc["answers"])


def normalise(raw):
    known = {c["id"] for _, c in catalog.all_controls()}
    answers = {}
    for key, value in raw.items():
        cid = str(key).strip()
        if cid not in known:
            raise AssessmentError(f"Unknown control id '{cid}'.")
        if isinstance(value, str):
            value = value.strip().lower()
        value = ALIASES.get(value, value)
        if value in (None, ""):
            continue
        if value not in VALID:
            raise AssessmentError(f"{cid}: '{value}' is not one of {', '.join(VALID)}.")
        answers[cid] = value
    return answers


def template(site="Unnamed site"):
    """An empty answers document with every control listed."""
    return {"site": site, "answers": {c["id"]: "" for _, c in catalog.all_controls()}}


def _round1(value):
    # Half up, so the dashboard's JavaScript arrives at the same figure.
    return math.floor(value * 10 + 0.5) / 10


def _ratio(earned, possible):
    return None if not possible else _round1(100 * earned / possible)


def score(answers, site=""):
    """Return the full result document for a set of answers.

    Controls with no answer count as not assessed: they are left out of the
    score and reported separately, so a half finished assessment does not
    look better or worse than it is.
    """
    values = catalog.controls()["answers"]
    groups, gaps = [], []
    total_earned = total_possible = 0.0
    counts = {"met": 0, "partial": 0, "unmet": 0, "na": 0, "not_assessed": 0}
    for group in catalog.controls()["groups"]:
        earned = possible = 0.0
        rows = []
        for control in group["controls"]:
            status = answers.get(control["id"])
            rows.append(
                {
                    "id": control["id"],
                    "title": control["title"],
                    "weight": control["weight"],
                    "status": status or "not_assessed",
                }
            )
            if status is None:
                counts["not_assessed"] += 1
                continue
            counts[status] += 1
            if status == "na":
                continue
            possible += control["weight"]
            earned += control["weight"] * values[status]
            if status != "met":
                gaps.append(
                    {
                        "id": control["id"],
                        "group": group["id"],
                        "title": control["title"],
                        "weight": control["weight"],
                        "status": status,
                        "check": control["check"],
                    }
                )
        total_earned += earned
        total_possible += possible
        groups.append(
            {
                "id": group["id"],
                "name": group["name"],
                "origin": group["origin"],
                "score": _ratio(earned, possible),
                "controls": rows,
            }
        )
    gaps.sort(key=lambda g: (-g["weight"], g["status"] != "unmet", g["id"]))
    return {
        "kind": "ics-hardening/assessment",
        "version": __version__,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "site": site,
        "score": _ratio(total_earned, total_possible),
        "counts": counts,
        "groups": groups,
        "gaps": gaps,
        "answers": answers,
    }


def crosswalk(result, standard):
    """Regroup group scores under the families of another publication."""
    std = catalog.controls()["crosswalk"]["standards"][standard]
    by_group = {g["id"]: g for g in result["groups"]}
    families = {}
    for gid, names in std["map"].items():
        g = by_group.get(gid)
        if g is None or g["score"] is None:
            continue
        for name in names:
            families.setdefault(name, []).append((gid, g["score"]))
    rows = [
        {"family": name, "from": [gid for gid, _ in parts], "score": _round1(sum(s for _, s in parts) / len(parts))}
        for name, parts in families.items()
    ]
    return {"standard": standard, "name": std["name"], "label": std["label"], "rows": rows}

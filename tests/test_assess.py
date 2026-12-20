import pytest

from ics_hardening import assess


def test_weighted_score_and_gap_order():
    result = assess.score({"SR 5.1": "met", "SR 5.2": "unmet", "SR 5.3": "partial", "SR 5.4": "na"})
    fr5 = next(g for g in result["groups"] if g["id"] == "FR 5")
    # weights 3, 3, 2: (3*1 + 3*0 + 2*0.5) / 8
    assert fr5["score"] == 50.0
    assert result["score"] == 50.0
    assert [g["id"] for g in result["gaps"]] == ["SR 5.2", "SR 5.3"]


def test_unanswered_controls_are_not_scored():
    result = assess.score({"SR 1.1": "met"})
    assert result["score"] == 100.0
    assert result["counts"]["not_assessed"] == 60
    assert next(g for g in result["groups"] if g["id"] == "FR 7")["score"] is None


def test_yaml_booleans_and_aliases_are_accepted():
    assert assess.normalise({"SR 1.1": True, "SR 1.2": "No", "SR 1.3": "N/A", "SR 1.4": ""}) == {
        "SR 1.1": "met",
        "SR 1.2": "unmet",
        "SR 1.3": "na",
    }


@pytest.mark.parametrize("bad", [{"SR 9.9": "met"}, {"SR 1.1": "mostly"}])
def test_bad_answers_are_rejected(bad):
    with pytest.raises(assess.AssessmentError):
        assess.normalise(bad)


def test_crosswalk_averages_contributing_groups():
    result = assess.score({"SR 4.1": "met", "SR 5.1": "unmet"})
    view = assess.crosswalk(result, "nist800-82")
    sc = next(r for r in view["rows"] if r["family"].startswith("SC "))
    assert sc["score"] == 50.0 and sc["from"] == ["FR 4", "FR 5"]
    assert assess.crosswalk(result, "cbk-corf")["rows"] == []

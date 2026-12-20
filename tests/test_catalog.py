from ics_hardening import catalog


def test_iec_62443_3_3_has_seven_groups_and_51_requirements():
    groups = [g for g in catalog.controls()["groups"] if g["origin"] == "IEC 62443-3-3"]
    assert [g["id"] for g in groups] == [f"FR {n}" for n in range(1, 8)]
    assert [len(g["controls"]) for g in groups] == [13, 12, 9, 3, 4, 2, 8]


def test_control_ids_are_unique_and_follow_their_group():
    seen = set()
    for group, control in catalog.all_controls():
        assert control["id"] not in seen
        seen.add(control["id"])
        prefix = "SR " + group["id"].split()[1] + "." if group["id"].startswith("FR") else "OP "
        assert control["id"].startswith(prefix)
        assert control["weight"] in (1, 2, 3)
        assert control["check"].endswith(".")


def test_crosswalk_only_refers_to_known_groups():
    known = {g["id"] for g in catalog.controls()["groups"]}
    for std in catalog.controls()["crosswalk"]["standards"].values():
        assert set(std["map"]) <= known


def test_protocol_reference():
    protocols = catalog.protocols()
    assert len(protocols) == 12
    assert len({p["id"] for p in protocols}) == 12
    for p in protocols:
        assert p["risk"] in ("critical", "high", "medium")
        assert p["auth"] in ("none", "optional", "built-in")
        assert len(p["hardening"]) == 3
    assert catalog.port_index()[("tcp", 502)] == "Modbus TCP"

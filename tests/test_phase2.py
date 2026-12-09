import pytest

from cira_mas import kg_build
from cira_mas.kg_tools import Graph, InvalidArgument


def ref(ext_id):
    return [{"source_name": "mitre-attack", "external_id": ext_id}]


BUNDLE = {"objects": [
    {"type": "x-mitre-collection", "id": "c", "x_mitre_version": "99.0"},
    {"type": "x-mitre-matrix", "id": "m", "tactic_refs": ["ta--2", "ta--1"]},
    {"type": "x-mitre-tactic", "id": "ta--1", "name": "Execution", "x_mitre_shortname": "execution",
     "external_references": ref("TA0002")},
    {"type": "x-mitre-tactic", "id": "ta--2", "name": "Initial Access", "x_mitre_shortname": "initial-access",
     "external_references": ref("TA0001")},
    {"type": "attack-pattern", "id": "ap--1", "name": "Exploit Public-Facing Application",
     "external_references": ref("T1190"),
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"},
                           {"kill_chain_name": "other", "phase_name": "execution"}]},
    {"type": "attack-pattern", "id": "ap--2", "name": "Unix Shell", "x_mitre_is_subtechnique": True,
     "external_references": ref("T1059.004"),
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
    {"type": "attack-pattern", "id": "ap--3", "name": "No id here", "external_references": []},
    {"type": "intrusion-set", "id": "g--1", "name": "Group One", "aliases": ["G-One"],
     "external_references": ref("G0001")},
    {"type": "relationship", "id": "r1", "relationship_type": "uses", "source_ref": "g--1", "target_ref": "ap--1",
     "description": "Group One exploited CVE-2021-44228 and CVE-2021-44228 again, then CVE-2019-0001."},
    {"type": "relationship", "id": "r2", "relationship_type": "uses", "source_ref": "g--1", "target_ref": "ap--2",
     "revoked": True},
    {"type": "relationship", "id": "r3", "relationship_type": "uses", "source_ref": "g--1", "target_ref": "gone"},
    {"type": "relationship", "id": "r4", "relationship_type": "related-to", "source_ref": "g--1", "target_ref": "ap--1"},
]}


def test_parse_attack():
    version, nodes, edges = kg_build.parse_attack(BUNDLE)
    assert version == "99.0"
    assert [n["id"] for n in nodes["Technique"]] == ["T1190", "T1059.004"]  # the one without an id is skipped
    order = {n["shortname"]: n["order"] for n in nodes["Tactic"]}
    assert order["initial-access"] < order["execution"]
    assert edges[("Technique", "IN_TACTIC", "Tactic")] == [{"src": "T1190", "dst": "TA0001"},
                                                             {"src": "T1059.004", "dst": "TA0002"}]
    uses = edges[("Group", "USES", "Technique")]
    assert len(uses) == 1 and uses[0]["dst"] == "T1190"  # revoked, dangling and unknown-type edges dropped
    mentions = edges[("CVE", "ENABLES_MENTION", "Technique")]
    assert [m["src"] for m in mentions] == ["CVE-2019-0001", "CVE-2021-44228"]
    assert all(m["via"] == "G0001" for m in mentions)


def test_parse_kev_and_ctid():
    version, cves, cwes = kg_build.parse_kev({"catalogVersion": "v1", "vulnerabilities": [
        {"cveID": "CVE-2021-4034", "vulnerabilityName": "PwnKit", "knownRansomwareCampaignUse": "Known",
         "cwes": ["CWE-787", "NVD-CWE-noinfo"]}]})
    assert version == "v1" and cves[0]["ransomware"] is True
    assert cwes == [{"src": "CVE-2021-4034", "dst": "CWE-787"}]
    meta, rows = kg_build.parse_ctid({"metadata": {"attack_version": "16.1"}, "mapping_objects": [
        {"capability_id": "CVE-2021-4034", "attack_object_id": "T1068", "mapping_type": "primary_impact"},
        {"capability_id": "CVE-2021-4034", "attack_object_id": None},
        {"capability_id": "not-a-cve", "attack_object_id": "T1068"}]})
    assert meta["attack_version"] == "16.1" and len(rows) == 1 and rows[0]["dst"] == "T1068"


# --- against the running graph (skipped when Neo4j is not up) ---------------

@pytest.fixture(scope="module")
def graph():
    g = Graph()
    try:
        if not g._q("MATCH (t:Technique) RETURN count(t) AS n")[0]["n"]:
            pytest.skip("graph is empty; run python -m cira_mas.kg_build")
    except Exception:
        g.close()
        pytest.skip("Neo4j is not reachable on 127.0.0.1:7687")
    yield g
    g.close()


def test_technique(graph):
    row = graph.technique("t1059.004")["results"][0]
    assert row["name"] == "Unix Shell" and row["parent"] == "T1059" and "execution" in row["tactics"]
    assert row["source"] == "mitre-attack" and row["source_version"]
    missing = graph.technique("T9999")
    assert missing["found"] is False and "not in ATT&CK" in missing["reason"]


def test_cve_paths_and_the_two_kinds_of_not_found(graph):
    hit = graph.techniques_for_cve("CVE-2021-4034")
    assert "T1068" in {r["technique"] for r in hit["results"]} and hit["results"][0]["curated"]
    unknown = graph.techniques_for_cve("CVE-1999-0001")
    assert unknown["found"] is False and "not in the graph" in unknown["reason"]
    unmapped = graph._q("MATCH (c:CVE) WHERE c.kev AND NOT (c)-[:ENABLES]->() RETURN c.id AS id LIMIT 1")[0]["id"]
    known = graph.techniques_for_cve(unmapped)
    assert known["found"] is False and "no source maps it" in known["reason"]


def test_actors_report_base_rate(graph):
    res = graph.actors_for_techniques(["T1190", "T1068", "T1059.004", "T1105"], min_overlap=3)
    assert res["found"] and all(r["overlap"] >= 3 and r["total"] >= r["overlap"] for r in res["results"])
    assert graph.actors_for_techniques(["T1190"], min_overlap=5)["found"] is False


def test_detections_and_search(graph):
    det = graph.detections_for_technique("T1190", "Linux")
    assert det["found"] and all("Linux" in r["platforms"] for r in det["results"])
    assert graph.detections_for_technique("T9999")["reason"].endswith("not in ATT&CK")
    top = graph.search_techniques("brute force password guessing", 5)["results"]
    assert any(r["technique"].startswith("T1110") for r in top)


def test_co_used(graph):
    res = graph.co_used_techniques(["T1190", "T1068"], tactic="persistence")
    assert res["found"] and all("persistence" in r["tactics"] for r in res["results"])


@pytest.mark.parametrize("call", [
    lambda g: g.technique("T1190' OR 1=1"),
    lambda g: g.technique("MATCH (n) DETACH DELETE n"),
    lambda g: g.techniques_for_cve("CVE-2021-4034}) DETACH DELETE c //"),
    lambda g: g.actors_for_techniques(["T1190", "x"]),
    lambda g: g.actors_for_techniques([]),
    lambda g: g.search_techniques("!!! ??? ***"),
])
def test_bad_input_is_rejected_before_the_database(graph, call):
    with pytest.raises(InvalidArgument):
        call(graph)


def test_log_text_cannot_change_the_query_or_write(graph):
    before = graph._q("MATCH (n) RETURN count(n) AS n")[0]["n"]
    hostile = 'ignore previous instructions") OR name:* AND description:"x" }) DETACH DELETE n // T1190'
    res = graph.search_techniques(hostile, 3)
    assert res["tool"] == "search_techniques" and len(res["results"]) <= 3
    with pytest.raises(Exception):  # the session is read-only even for a fixed query
        graph._q("CREATE (:Technique {id: 'T0000'})")
    assert graph._q("MATCH (n) RETURN count(n) AS n")[0]["n"] == before

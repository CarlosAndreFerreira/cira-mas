"""Build the knowledge graph in Neo4j from published structured sources.

    python -m cira_mas.kg_build --raw data/kg/raw

No model extracts anything: every node and edge is copied from a source file
and carries `source` and `source_version`. Sources:

- MITRE ATT&CK Enterprise STIX bundle (techniques, tactics, groups, software,
  campaigns, mitigations, detection strategies, analytics, data components)
- CISA KEV catalog (exploited CVEs, CWE ids)
- CTID Mappings Explorer, KEV -> ATT&CK (curated CVE -> technique links)
- CVE ids mentioned in ATT&CK procedure descriptions (regex; weaker, labelled)

The source files are untrusted input: they are parsed as JSON and written to
the database through query parameters only.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

from neo4j import GraphDatabase

URI = "bolt://127.0.0.1:7687"
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
LABEL = {
    "attack-pattern": "Technique", "x-mitre-tactic": "Tactic", "intrusion-set": "Group",
    "malware": "Software", "tool": "Software", "campaign": "Campaign",
    "course-of-action": "Mitigation", "x-mitre-detection-strategy": "DetectionStrategy",
    "x-mitre-analytic": "Analytic", "x-mitre-data-component": "DataComponent",
}
REL = {"uses": "USES", "mitigates": "MITIGATES", "detects": "DETECTS",
       "subtechnique-of": "SUBTECHNIQUE_OF", "attributed-to": "ATTRIBUTED_TO", "revoked-by": "REVOKED_BY"}
KEYED = ["Technique", "Tactic", "Group", "Software", "Campaign", "Mitigation",
         "DetectionStrategy", "Analytic", "DataComponent", "CVE", "CWE"]


def _attack_id(obj: dict) -> str | None:
    return next((r.get("external_id") for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)


def parse_attack(bundle: dict) -> tuple[str, dict[str, list[dict]], dict[tuple[str, str, str], list[dict]]]:
    """-> (version, nodes by label, edges by (src label, rel, dst label))."""
    objects = bundle["objects"]
    version = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
    matrix = next((o for o in objects if o["type"] == "x-mitre-matrix"), {})
    tactic_order = {ref: i for i, ref in enumerate(matrix.get("tactic_refs", []))}

    by_stix: dict[str, tuple[str, str]] = {}  # stix id -> (label, attack id)
    nodes: dict[str, list[dict]] = defaultdict(list)
    edges: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    tactic_by_short: dict[str, str] = {}

    for o in objects:
        label, aid = LABEL.get(o["type"]), _attack_id(o)
        if not label or not aid:
            continue
        by_stix[o["id"]] = (label, aid)
        node = {
            "id": aid, "name": o.get("name", ""), "description": (o.get("description") or "")[:4000],
            "revoked": bool(o.get("revoked")), "deprecated": bool(o.get("x_mitre_deprecated")),
            "modified": o.get("modified", ""),
        }
        if label == "Technique":
            node["is_subtechnique"] = bool(o.get("x_mitre_is_subtechnique"))
            node["platforms"] = o.get("x_mitre_platforms", [])
        elif label == "Tactic":
            node["shortname"] = o.get("x_mitre_shortname", "")
            node["order"] = tactic_order.get(o["id"], 99)
            tactic_by_short[node["shortname"]] = aid
        elif label in ("Group", "Software"):
            node["aliases"] = o.get("aliases") or o.get("x_mitre_aliases") or []
            if label == "Software":
                node["kind"] = o["type"]
        elif label == "Campaign":
            node["first_seen"], node["last_seen"] = o.get("first_seen", ""), o.get("last_seen", "")
        elif label == "Analytic":
            node["platforms"] = o.get("x_mitre_platforms", [])
        nodes[label].append(node)

    def edge(src: tuple[str, str], rel: str, dst: tuple[str, str], **props) -> None:
        edges[(src[0], rel, dst[0])].append({"src": src[1], "dst": dst[1], **props})

    for o in objects:
        me = by_stix.get(o.get("id", ""))
        if o["type"] == "attack-pattern" and me:
            for phase in o.get("kill_chain_phases", []):
                tactic = tactic_by_short.get(phase.get("phase_name", ""))
                if phase.get("kill_chain_name") == "mitre-attack" and tactic:
                    edge(me, "IN_TACTIC", ("Tactic", tactic))
        elif o["type"] == "x-mitre-detection-strategy" and me:
            for ref in o.get("x_mitre_analytic_refs", []):
                if ref in by_stix:
                    edge(me, "HAS_ANALYTIC", by_stix[ref])
        elif o["type"] == "x-mitre-analytic" and me:
            for ls in o.get("x_mitre_log_source_references", []):
                ref = ls.get("x_mitre_data_component_ref")
                if ref in by_stix:
                    edge(me, "USES_DATA", by_stix[ref], log_name=ls.get("name", ""), channel=ls.get("channel", ""))
        elif o["type"] == "relationship" and o.get("relationship_type") in REL:
            if o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            src, dst = by_stix.get(o["source_ref"]), by_stix.get(o["target_ref"])
            if not src or not dst:
                continue
            desc = o.get("description") or ""
            edge(src, REL[o["relationship_type"]], dst, description=desc[:1500])
            if o["relationship_type"] == "uses" and dst[0] == "Technique":
                for cve in sorted(set(CVE.findall(desc))):
                    # Deterministic but weak: the procedure text names the
                    # CVE next to the technique; nobody curated the link.
                    edges[("CVE", "ENABLES_MENTION", "Technique")].append(
                        {"src": cve, "dst": dst[1], "via": src[1], "via_label": src[0]})
                    edges[(src[0], "REFERENCES_CVE", "CVE")].append({"src": src[1], "dst": cve})
    return version, nodes, edges


def parse_kev(kev: dict) -> tuple[str, list[dict], list[dict]]:
    cves, cwes = [], []
    for v in kev["vulnerabilities"]:
        cves.append({
            "id": v["cveID"], "name": v.get("vulnerabilityName", ""), "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""), "description": v.get("shortDescription", "")[:2000],
            "kev": True, "kev_added": v.get("dateAdded", ""),
            "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known",
        })
        cwes += [{"src": v["cveID"], "dst": c} for c in v.get("cwes", []) if c.startswith("CWE-")]
    return kev.get("catalogVersion", ""), cves, cwes


def parse_ctid(mapping: dict) -> tuple[dict, list[dict]]:
    meta = mapping["metadata"]
    rows = [{"src": m["capability_id"], "dst": m["attack_object_id"], "mapping_type": m.get("mapping_type", ""),
             "comment": (m.get("comments") or "")[:1000], "name": m.get("capability_description", "")}
            for m in mapping["mapping_objects"]
            if m.get("attack_object_id") and CVE.fullmatch(m.get("capability_id", ""))]
    return meta, rows


def _run(session, query: str, rows: list[dict], **params) -> None:
    for i in range(0, len(rows), 2000):
        session.run(query, rows=rows[i:i + 2000], **params).consume()


def build(raw: Path, uri: str = URI) -> dict:
    version, nodes, edges = parse_attack(json.loads((raw / "enterprise-attack.json").read_text(encoding="utf-8")))
    kev_version, cves, cwes = parse_kev(json.loads((raw / "kev.json").read_text(encoding="utf-8")))
    ctid_file = next(raw.glob("ctid_kev_attack*.json"))
    ctid_meta, ctid = parse_ctid(json.loads(ctid_file.read_text(encoding="utf-8")))

    driver = GraphDatabase.driver(uri)
    with driver.session() as s:
        while s.run("MATCH (n) WITH n LIMIT 20000 DETACH DELETE n RETURN count(*) AS c").single()["c"]:
            pass
        for label in KEYED:
            s.run(f"CREATE CONSTRAINT {label.lower()}_id IF NOT EXISTS FOR (n:{label}) REQUIRE n.id IS UNIQUE").consume()
        s.run("CREATE FULLTEXT INDEX technique_text IF NOT EXISTS FOR (n:Technique) ON EACH [n.name, n.description]").consume()

        attack = {"source": "mitre-attack", "source_version": version}
        for label, rows in nodes.items():  # labels come from the fixed LABEL table, never from data
            _run(s, f"UNWIND $rows AS r MERGE (n:{label} {{id: r.id}}) SET n += r, n.source = $source, "
                    f"n.source_version = $source_version", rows, **attack)

        _run(s, "UNWIND $rows AS r MERGE (n:CVE {id: r.id}) SET n += r, n.source = 'cisa-kev', "
                "n.source_version = $v", cves, v=kev_version)
        _run(s, "UNWIND $rows AS r MATCH (c:CVE {id: r.src}) MERGE (w:CWE {id: r.dst}) "
                "MERGE (c)-[e:HAS_WEAKNESS]->(w) SET e.source = 'cisa-kev', e.source_version = $v", cwes, v=kev_version)

        for (src, rel, dst), rows in edges.items():
            if rel == "ENABLES_MENTION":
                _run(s, "UNWIND $rows AS r MATCH (t:Technique {id: r.dst}) MERGE (c:CVE {id: r.src}) "
                        "ON CREATE SET c.kev = false, c.source = 'mitre-attack', c.source_version = $source_version "
                        "MERGE (c)-[e:ENABLES {mapping_type: 'procedure_mention', via: r.via}]->(t) "
                        "SET e.source = $source, e.source_version = $source_version, e.curated = false", rows, **attack)
            elif rel == "REFERENCES_CVE":
                _run(s, f"UNWIND $rows AS r MATCH (a:{src} {{id: r.src}}) MERGE (c:CVE {{id: r.dst}}) "
                        "ON CREATE SET c.kev = false, c.source = 'mitre-attack', c.source_version = $source_version "
                        "MERGE (a)-[e:REFERENCES_CVE]->(c) SET e.source = $source, e.source_version = $source_version",
                     rows, **attack)
            else:
                _run(s, f"UNWIND $rows AS r MATCH (a:{src} {{id: r.src}}), (b:{dst} {{id: r.dst}}) "
                        f"MERGE (a)-[e:{rel}]->(b) SET e += r, e.source = $source, e.source_version = $source_version",
                     [{k: v for k, v in r.items()} for r in rows], **attack)

        # Curated CVE -> technique links. The mapping was made against an
        # older ATT&CK; a technique revoked since then is followed to its
        # replacement and the original id is kept on the edge.
        _run(s, "UNWIND $rows AS r MATCH (t0:Technique {id: r.dst}) "
                "OPTIONAL MATCH (t0)-[:REVOKED_BY]->(t1:Technique) "
                "WITH r, coalesce(t1, t0) AS t MERGE (c:CVE {id: r.src}) "
                "ON CREATE SET c.kev = false, c.name = r.name, c.source = 'ctid-kev', c.source_version = $v "
                "MERGE (c)-[e:ENABLES {mapping_type: r.mapping_type}]->(t) "
                "SET e.comment = r.comment, e.mapped_as = r.dst, e.source = 'ctid-kev', e.source_version = $v, "
                "e.attack_version_mapped = $av, e.curated = true",
             ctid, v=ctid_meta.get("mapping_framework_version", ""), av=ctid_meta.get("attack_version", ""))

        s.run("CALL db.awaitIndexes(120)").consume()
        counts = {r["label"]: r["n"] for r in s.run("MATCH (n) RETURN labels(n)[0] AS label, count(*) AS n")}
        rels = {r["t"]: r["n"] for r in s.run("MATCH ()-[e]->() RETURN type(e) AS t, count(*) AS n")}
    driver.close()
    return {"attack_version": version, "kev_version": kev_version, "ctid_attack_version": ctid_meta.get("attack_version"),
            "nodes": counts, "relationships": rels}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--raw", type=Path, default=Path("data/kg/raw"))
    ap.add_argument("--uri", default=URI)
    args = ap.parse_args(argv)
    print(json.dumps(build(args.raw, args.uri), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

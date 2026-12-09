"""Read-only, parameterised graph tools.

These are the only way a later stage reaches the graph. The Cypher is fixed;
callers supply validated ids and plain text, never query fragments, so text
taken from a log cannot change what is asked.

Every tool returns the same envelope:

    {"tool", "found": bool, "results": [...], "reason": str | None}

`found: False` always comes with a reason that separates "this id does not
exist" from "it exists but the graph has no such link". A missing path is an
answer, not an error, and must be passed on as such.
"""
from __future__ import annotations

import re
from typing import Any

from neo4j import READ_ACCESS, GraphDatabase

from .kg_build import URI

TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{1,}")
STOP = frozenset("the and for from with that this are was not you all any can has have same multiple alert "
                 "event attempt possible detected".split())


class InvalidArgument(ValueError):
    pass


def _technique(value: str) -> str:
    value = str(value).strip().upper()
    if not TECHNIQUE.match(value):
        raise InvalidArgument(f"not an ATT&CK technique id: {value!r}")
    return value


def _envelope(tool: str, results: list[dict], reason: str | None = None) -> dict:
    return {"tool": tool, "found": bool(results), "results": results, "reason": None if results else reason}


class Graph:
    def __init__(self, uri: str = URI):
        self._driver = GraphDatabase.driver(uri)

    def close(self) -> None:
        self._driver.close()

    def __enter__(self) -> "Graph":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _q(self, query: str, **params: Any) -> list[dict]:
        with self._driver.session(default_access_mode=READ_ACCESS) as s:
            return [r.data() for r in s.run(query, **params)]

    def _exists(self, label_query: str, ident: str) -> bool:
        return bool(self._q(label_query, id=ident))

    # 1 ----------------------------------------------------------------
    def technique(self, technique_id: str) -> dict:
        """Name, tactics, parent and status of one technique. A revoked id
        is reported with its replacement instead of being silently followed."""
        tid = _technique(technique_id)
        rows = self._q(
            "MATCH (t:Technique {id: $id}) "
            "OPTIONAL MATCH (t)-[:IN_TACTIC]->(ta:Tactic) "
            "WITH t, ta ORDER BY ta.order "
            "WITH t, collect(ta.shortname) AS tactics "
            "OPTIONAL MATCH (t)-[:SUBTECHNIQUE_OF]->(p:Technique) "
            "OPTIONAL MATCH (t)-[:REVOKED_BY]->(r:Technique) "
            "RETURN t.id AS id, t.name AS name, tactics, p.id AS parent, t.platforms AS platforms, "
            "t.revoked AS revoked, t.deprecated AS deprecated, r.id AS replaced_by, "
            "left(t.description, 600) AS description, t.source AS source, t.source_version AS source_version",
            id=tid)
        return _envelope("technique", rows, f"technique {tid} is not in ATT&CK")

    # 2 ----------------------------------------------------------------
    def techniques_for_cve(self, cve_id: str) -> dict:
        """Techniques a CVE enables. Curated links (CTID) come first;
        links inferred from ATT&CK procedure text are marked curated=false."""
        cve = str(cve_id).strip().upper()
        if not CVE.match(cve):
            raise InvalidArgument(f"not a CVE id: {cve_id!r}")
        rows = self._q(
            "MATCH (c:CVE {id: $id})-[e:ENABLES]->(t:Technique) "
            "RETURN t.id AS technique, t.name AS name, e.mapping_type AS mapping_type, e.curated AS curated, "
            "e.comment AS comment, e.via AS via, e.source AS source, e.source_version AS source_version, "
            "e.attack_version_mapped AS attack_version_mapped, c.kev AS kev "
            "ORDER BY e.curated DESC, e.mapping_type, t.id", id=cve)
        if rows:
            return _envelope("techniques_for_cve", rows)
        known = self._q("MATCH (c:CVE {id: $id}) RETURN c.kev AS kev, c.name AS name", id=cve)
        if known:
            return _envelope("techniques_for_cve", [],
                             f"{cve} is in the graph (kev={known[0]['kev']}) but no source maps it to a technique")
        return _envelope("techniques_for_cve", [],
                         f"{cve} is not in the graph: not in CISA KEV, the CTID mapping or ATT&CK procedure text")

    # 3 ----------------------------------------------------------------
    def actors_for_techniques(self, technique_ids: list[str], min_overlap: int = 2, limit: int = 10) -> dict:
        """Groups, campaigns and software that use several of the given
        techniques. `total` is how many techniques the actor uses overall:
        an actor with 150 techniques overlaps with almost anything, so read
        `overlap` against `total`. This is similarity, never attribution."""
        ids = sorted({_technique(t) for t in technique_ids})
        if not ids:
            raise InvalidArgument("give at least one technique id")
        rows = self._q(
            "MATCH (a)-[:USES]->(t:Technique) WHERE t.id IN $ids AND (a:Group OR a:Campaign OR a:Software) "
            "WITH a, collect(DISTINCT t.id) AS matched WHERE size(matched) >= $k "
            "MATCH (a)-[:USES]->(all:Technique) "
            "WITH a, matched, count(DISTINCT all) AS total "
            "RETURN labels(a)[0] AS kind, a.id AS id, a.name AS name, size(matched) AS overlap, total, "
            "round(toFloat(size(matched)) / (total + $n - size(matched)), 3) AS jaccard, matched, "
            "a.source AS source, a.source_version AS source_version "
            "ORDER BY jaccard DESC, overlap DESC, id LIMIT $limit",
            ids=ids, k=int(min_overlap), n=len(ids), limit=int(limit))
        return _envelope("actors_for_techniques", rows,
                         f"no group, campaign or software uses {min_overlap} or more of {ids}")

    # 4 ----------------------------------------------------------------
    def detections_for_technique(self, technique_id: str, platform: str | None = None, limit: int = 10) -> dict:
        """Detection strategies, analytics and the log sources they need."""
        tid = _technique(technique_id)
        rows = self._q(
            "MATCH (d:DetectionStrategy)-[:DETECTS]->(t:Technique {id: $id}) "
            "MATCH (d)-[:HAS_ANALYTIC]->(a:Analytic) "
            "WHERE $platform IS NULL OR any(p IN a.platforms WHERE toLower(p) = toLower($platform)) "
            "OPTIONAL MATCH (a)-[u:USES_DATA]->(dc:DataComponent) "
            "WITH d, a, collect(DISTINCT {component: dc.name, log: u.log_name, channel: u.channel}) AS data "
            "RETURN d.id AS strategy, d.name AS strategy_name, a.id AS analytic, a.platforms AS platforms, "
            "left(a.description, 400) AS description, data, d.source AS source, d.source_version AS source_version "
            "ORDER BY d.id, a.id LIMIT $limit", id=tid, platform=platform, limit=int(limit))
        if rows:
            return _envelope("detections_for_technique", rows)
        if not self._exists("MATCH (t:Technique {id: $id}) RETURN 1 AS x", tid):
            return _envelope("detections_for_technique", [], f"technique {tid} is not in ATT&CK")
        where = f" for platform {platform!r}" if platform else ""
        return _envelope("detections_for_technique", [], f"ATT&CK has no detection strategy for {tid}{where}")

    # 5 ----------------------------------------------------------------
    def search_techniques(self, text: str, limit: int = 5) -> dict:
        """Full-text search over technique names and descriptions. Lexical
        only: it finds shared words, not meaning."""
        terms = [w for w in dict.fromkeys(m.lower() for m in WORD.findall(str(text)[:500])) if w not in STOP][:24]
        if not terms:
            raise InvalidArgument("no searchable words in the text")
        # Terms are quoted so Lucene operators inside log text stay literal.
        query = " OR ".join('"' + t.replace('"', "") + '"' for t in terms)
        rows = self._q(
            "CALL db.index.fulltext.queryNodes('technique_text', $q) YIELD node, score "
            "WHERE NOT node.revoked AND NOT node.deprecated "
            "RETURN node.id AS technique, node.name AS name, round(score, 2) AS score, "
            "node.source AS source, node.source_version AS source_version LIMIT $limit",
            q=query, limit=int(limit))
        return _envelope("search_techniques", rows, "no technique text shares a word with the query")

    # 6 ----------------------------------------------------------------
    def co_used_techniques(self, technique_ids: list[str], tactic: str | None = None, limit: int = 10) -> dict:
        """Techniques used by the same actors as the given ones, optionally
        limited to one tactic. A lead for where to look next. ATT&CK records
        what actors use, not the order they use it in, so this says nothing
        about sequence."""
        ids = sorted({_technique(t) for t in technique_ids})
        if not ids:
            raise InvalidArgument("give at least one technique id")
        rows = self._q(
            "MATCH (a)-[:USES]->(t:Technique) WHERE t.id IN $ids AND (a:Group OR a:Campaign OR a:Software) "
            "WITH a, count(DISTINCT t) AS shared WHERE shared >= $k "
            "MATCH (a)-[:USES]->(o:Technique)-[:IN_TACTIC]->(ta:Tactic) "
            "WHERE NOT o.id IN $ids AND NOT o.revoked AND ($tactic IS NULL OR ta.shortname = $tactic) "
            "WITH o, collect(DISTINCT ta.shortname) AS tactics, count(DISTINCT a) AS actors "
            "RETURN o.id AS technique, o.name AS name, tactics, actors, "
            "o.source AS source, o.source_version AS source_version "
            "ORDER BY actors DESC, technique LIMIT $limit",
            ids=ids, k=min(2, len(ids)), tactic=tactic, limit=int(limit))
        return _envelope("co_used_techniques", rows, f"no actor uses {min(2, len(ids))} or more of {ids}")


TOOLS = ("technique", "techniques_for_cve", "actors_for_techniques",
         "detections_for_technique", "search_techniques", "co_used_techniques")

"""Heterogeneous Knowledge-Graph ETL -> GraphML, GEXF, CSV, RDF JSONL & SQLite FTS5 Index."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional
from xml.sax.saxutils import escape as xml_escape

_ILLEGAL_XML10_RE = re.compile(r"[\x00-\x08\x0e-\x1f\ufffe\uffff]")


def _clean_text(val: Any, default: str = "") -> str:
    if val is None:
        return default
    if isinstance(val, bool) or isinstance(val, (dict, list)):
        raise ValueError(f"Expected string/scalar text field, got {type(val).__name__}")
    txt = str(val).replace("\x0b", " ").replace("\x0c", " ")
    txt = _ILLEGAL_XML10_RE.sub("", txt).strip()
    return txt if txt else default


def _xml_attr(val: Any) -> str:
    return xml_escape(_clean_text(val, ""), {'"': "&quot;", "'": "&apos;"})


def _detect_communities_lpa(node_ids: List[str], edges: List[Dict[str, Any]], max_iters: int = 12) -> Dict[str, int]:
    """Deterministic Label-Propagation community detection (sorted tie-breaking)."""
    adj: Dict[str, List[str]] = defaultdict(list)
    for e in edges:
        u, v = e["source"], e["target"]
        if u != v:
            adj[u].append(v)
            adj[v].append(u)
    labels: Dict[str, str] = {nid: nid for nid in node_ids}
    for _ in range(max_iters):
        changed = False
        for nid in node_ids:
            nbrs = adj.get(nid)
            if not nbrs:
                continue
            counts = Counter(labels[nb] for nb in nbrs)
            best_label = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            if best_label != labels[nid]:
                labels[nid] = best_label
                changed = True
        if not changed:
            break
    unique_roots = {root: idx for idx, root in enumerate(sorted(set(labels.values())))}
    return {nid: unique_roots[labels[nid]] for nid in node_ids}


def build_heterogeneous_knowledge_graph(
    nodes: Iterable[Mapping[str, Any]],
    edges: Iterable[Mapping[str, Any]],
    *,
    out_dir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    norm_nodes: Dict[str, Dict[str, Any]] = {}
    for raw_n in nodes:
        if not isinstance(raw_n, Mapping):
            raise ValueError("Every node entry must be a mapping/object")
        nid = _clean_text(raw_n.get("id"), "")
        if not nid:
            raise ValueError("Every node must have a non-empty 'id'")
        if nid in norm_nodes:
            raise ValueError(f"Duplicate node id: {nid!r}")
        raw_type = raw_n.get("type") if raw_n.get("type") is not None else raw_n.get("entity_type")
        norm_nodes[nid] = {
            "id": nid,
            "label": _clean_text(raw_n.get("label"), nid),
            "entity_type": _clean_text(raw_type, "Entity"),
            "description": _clean_text(raw_n.get("description"), ""),
        }

    if not norm_nodes:
        raise ValueError("At least one node is required to build a knowledge graph")

    resolved_edges: List[Dict[str, Any]] = []
    unresolved_refs: List[Dict[str, str]] = []
    degree: Counter[str] = Counter()

    for idx, raw_e in enumerate(edges):
        if not isinstance(raw_e, Mapping):
            raise ValueError(f"Edge #{idx} must be a mapping/object")
        src = _clean_text(raw_e.get("source"), "")
        dst = _clean_text(raw_e.get("target"), "")
        raw_rel = raw_e.get("relation") if raw_e.get("relation") is not None else raw_e.get("predicate")
        rel = _clean_text(raw_rel, "RELATED_TO")
        if not src or not dst:
            raise ValueError(f"Edge #{idx} missing 'source' or 'target'")
        w_raw = 1.0 if raw_e.get("weight") is None else raw_e.get("weight")
        if isinstance(w_raw, bool) or not isinstance(w_raw, (int, float)) or not math.isfinite(float(w_raw)) or float(w_raw) < 0.0:
            raise ValueError(f"Edge #{idx} weight must be finite and >= 0 (got {w_raw!r})")
        if src not in norm_nodes or dst not in norm_nodes:
            unresolved_refs.append(
                {
                    "edge_index": str(idx),
                    "source": src,
                    "target": dst,
                    "relation": rel,
                    "missing_endpoint": src if src not in norm_nodes else dst,
                }
            )
            continue
        resolved_edges.append(
            {
                "id": f"e{len(resolved_edges)}",
                "source": src,
                "target": dst,
                "relation": rel,
                "weight": round(float(w_raw), 6),
            }
        )
        degree[src] += 1
        degree[dst] += 1

    sorted_ids = sorted(norm_nodes)
    communities = _detect_communities_lpa(sorted_ids, resolved_edges)
    for nid in sorted_ids:
        norm_nodes[nid]["community"] = communities[nid]
        norm_nodes[nid]["degree"] = degree[nid]

    # Render GraphML
    gml_lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
        '  <key id="d0" for="node" attr.name="label" attr.type="string"/>',
        '  <key id="d1" for="node" attr.name="entity_type" attr.type="string"/>',
        '  <key id="d2" for="node" attr.name="community" attr.type="int"/>',
        '  <key id="e0" for="edge" attr.name="relation" attr.type="string"/>',
        '  <key id="e1" for="edge" attr.name="weight" attr.type="double"/>',
        '  <graph id="ZeroPxKG" edgedefault="directed">',
    ]
    for nid in sorted_ids:
        n = norm_nodes[nid]
        gml_lines.append(
            f'    <node id="{_xml_attr(nid)}"><data key="d0">{xml_escape(n["label"])}</data>'
            f'<data key="d1">{xml_escape(n["entity_type"])}</data>'
            f'<data key="d2">{n["community"]}</data></node>'
        )
    for e in resolved_edges:
        gml_lines.append(
            f'    <edge id="{_xml_attr(e["id"])}" source="{_xml_attr(e["source"])}" target="{_xml_attr(e["target"])}">'
            f'<data key="e0">{xml_escape(e["relation"])}</data>'
            f'<data key="e1">{e["weight"]}</data></edge>'
        )
    gml_lines.append("  </graph>\n</graphml>\n")
    graphml_str = "\n".join(gml_lines)

    # Render GEXF 1.3
    gexf_lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<gexf xmlns="http://gexf.net/1.3" version="1.3">',
        '  <graph mode="static" defaultedgetype="directed">',
        "    <nodes>",
    ]
    for nid in sorted_ids:
        n = norm_nodes[nid]
        gexf_lines.append(f'      <node id="{_xml_attr(nid)}" label="{_xml_attr(n["label"])}"/>')
    gexf_lines.append("    </nodes>\n    <edges>")
    for e in resolved_edges:
        gexf_lines.append(
            f'      <edge id="{_xml_attr(e["id"])}" source="{_xml_attr(e["source"])}" '
            f'target="{_xml_attr(e["target"])}" label="{_xml_attr(e["relation"])}" weight="{e["weight"]}"/>'
        )
    gexf_lines.append("    </edges>\n  </graph>\n</gexf>\n")
    gexf_str = "\n".join(gexf_lines)

    triples = [
        {
            "subject": e["source"],
            "predicate": e["relation"],
            "object": e["target"],
            "weight": e["weight"],
        }
        for e in resolved_edges
    ]

    metrics: Dict[str, Any] = {
        "ok": True,
        "node_count": len(norm_nodes),
        "edge_count": len(resolved_edges),
        "unresolved_reference_count": len(unresolved_refs),
        "community_count": len(set(communities.values())),
        "unresolved_references": unresolved_refs,
    }

    written_files: Dict[str, str] = {}
    if out_dir is not None:
        od = Path(out_dir).resolve()
        od.mkdir(parents=True, exist_ok=True)
        gml_p = od / "knowledge_graph.graphml"
        gexf_p = od / "knowledge_graph.gexf"
        ncsv_p = od / "nodes.csv"
        ecsv_p = od / "edges.csv"
        rdf_p = od / "ontology_triples.jsonl"
        sql_p = od / "graph_index.sqlite3"
        met_p = od / "graph_metrics.json"

        gml_p.write_text(graphml_str, encoding="utf-8")
        gexf_p.write_text(gexf_str, encoding="utf-8")

        nbuf = io.StringIO()
        nw = csv.DictWriter(nbuf, fieldnames=["id", "label", "entity_type", "community", "degree", "description"])
        nw.writeheader()
        for nid in sorted_ids:
            nw.writerow(norm_nodes[nid])
        ncsv_p.write_text(nbuf.getvalue(), encoding="utf-8")

        ebuf = io.StringIO()
        ew = csv.DictWriter(ebuf, fieldnames=["id", "source", "target", "relation", "weight"])
        ew.writeheader()
        for e in resolved_edges:
            ew.writerow(e)
        ecsv_p.write_text(ebuf.getvalue(), encoding="utf-8")

        rdf_p.write_text("\n".join(json.dumps(t, ensure_ascii=False) for t in triples) + ("\n" if triples else ""), encoding="utf-8")

        if sql_p.exists():
            sql_p.unlink()
        with closing(sqlite3.connect(str(sql_p))) as con, con:
            con.execute("CREATE TABLE nodes (id TEXT PRIMARY KEY, label TEXT, entity_type TEXT, community INTEGER, degree INTEGER, description TEXT)")
            con.execute("CREATE TABLE edges (id TEXT PRIMARY KEY, source TEXT, target TEXT, relation TEXT, weight REAL)")
            con.execute("CREATE VIRTUAL TABLE kg_fts USING fts5(node_id UNINDEXED, label, entity_type, description, relations)")
            rel_by_node: Dict[str, List[str]] = defaultdict(list)
            for e in resolved_edges:
                rel_by_node[e["source"]].append(f"{e['relation']} -> {e['target']}")
                rel_by_node[e["target"]].append(f"{e['source']} -> {e['relation']}")
            for nid in sorted_ids:
                n = norm_nodes[nid]
                con.execute(
                    "INSERT INTO nodes VALUES (?,?,?,?,?,?)",
                    (n["id"], n["label"], n["entity_type"], n["community"], n["degree"], n["description"]),
                )
                con.execute(
                    "INSERT INTO kg_fts VALUES (?,?,?,?,?)",
                    (n["id"], n["label"], n["entity_type"], n["description"], "; ".join(rel_by_node[nid])),
                )
            for e in resolved_edges:
                con.execute("INSERT INTO edges VALUES (?,?,?,?,?)", (e["id"], e["source"], e["target"], e["relation"], e["weight"]))

        met_p.write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
        written_files = {
            "graphml": str(gml_p),
            "gexf": str(gexf_p),
            "nodes_csv": str(ncsv_p),
            "edges_csv": str(ecsv_p),
            "rdf_triples_jsonl": str(rdf_p),
            "sqlite_fts5": str(sql_p),
            "metrics_json": str(met_p),
        }

    digest = hashlib.sha256(
        (graphml_str + "\n" + json.dumps(metrics, sort_keys=True)).encode("utf-8")
    ).hexdigest()
    return {
        "ok": True,
        "metrics": metrics,
        "files": written_files,
        "graphml_preview_bytes": len(graphml_str.encode("utf-8")),
        "receipt_sha256": digest,
    }


def query_knowledge_graph_fts5(sqlite_path: str | Path, query: str, *, limit: int = 10) -> Dict[str, Any]:
    db_p = Path(sqlite_path)
    if not db_p.is_file():
        raise FileNotFoundError(f"Knowledge graph SQLite index not found: {db_p}")
    q = str(query or "").strip()
    if not q:
        raise ValueError("Search query must be non-empty")
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
        raise ValueError("limit must be an integer in [1, 100]")

    tokens = [ "".join(ch for ch in tok if ch.isalnum() or ch == "_") for tok in q.split() ]
    tokens = [t for t in tokens if t]
    if not tokens:
        raise ValueError("Query must contain at least one alphanumeric token")
    fts_expr = " OR ".join(f'"{t}"' for t in tokens)

    with closing(sqlite3.connect(f"file:{db_p.as_posix()}?mode=ro", uri=True)) as con:
        rows = con.execute(
            "SELECT node_id, label, entity_type, description, relations, bm25(kg_fts) AS score "
            "FROM kg_fts WHERE kg_fts MATCH ? ORDER BY score LIMIT ?",
            (fts_expr, limit),
        ).fetchall()
    hits = [
        {
            "node_id": r[0],
            "label": r[1],
            "entity_type": r[2],
            "description": r[3],
            "relations": r[4],
            "bm25_score": round(float(r[5]), 6),
        }
        for r in rows
    ]
    return {"ok": True, "query": q, "count": len(hits), "results": hits}

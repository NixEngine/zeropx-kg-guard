"""CLI entry point for zeropx-kg-guard."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from .kg_etl import build_heterogeneous_knowledge_graph, query_knowledge_graph_fts5
from .release_guard import build_detached_release_contract, verify_detached_release_contract


def run_self_test() -> Dict[str, Any]:
    tmp = Path(tempfile.mkdtemp(prefix="zpx_kgguard_st_"))
    try:
        kg_dir = tmp / "kg"
        nodes = [
            {"id": "n1", "label": "ZeroPx Guardrail MCP", "type": "Product", "description": "C++26 Dual-Hash WORM MCP"},
            {"id": "n2", "label": "PIX BACEN EMV", "type": "Rail", "description": "CRC16-CCITT 0x1021 settlement"},
        ]
        edges = [
            {"source": "n1", "target": "n2", "relation": "SETTLED_VIA", "weight": 1.0},
            {"source": "n1", "target": "ghost_node", "relation": "DANGLING_REF", "weight": 0.5},
        ]
        kg = build_heterogeneous_knowledge_graph(nodes, edges, out_dir=kg_dir)
        assert kg["metrics"]["node_count"] == 2
        assert kg["metrics"]["edge_count"] == 1
        assert kg["metrics"]["unresolved_reference_count"] == 1
        hits = query_knowledge_graph_fts5(kg["files"]["sqlite_fts5"], "CRC16")
        assert hits["count"] == 1

        rel_dir = tmp / "release_cand"
        rel_dir.mkdir()
        doc_bytes = b"ZeroPx Release Contract Anchor v1.2\n"
        (rel_dir / "SPEC.md").write_bytes(doc_bytes)
        frag = b"Release Contract Anchor"
        off = doc_bytes.index(frag)
        claims = [
            {
                "claim_id": "CLM-01",
                "source_relpath": "SPEC.md",
                "relation": "DIRECT_SUPPORT",
                "locator": {
                    "type": "byte_range",
                    "offset": off,
                    "length": len(frag),
                    "fragment_sha256": hashlib.sha256(frag).hexdigest(),
                    "exact_text": frag.decode("utf-8"),
                    "encoding": "utf-8",
                    "occurrence": 1,
                },
            }
        ]
        contract = build_detached_release_contract(rel_dir, evidence_claims=claims)
        ver_ok = verify_detached_release_contract(
            contract, expected_contract_sha256=contract["contract_sha256"], candidate_root=rel_dir
        )
        assert ver_ok["ok"] is True

        # Mutate 1 byte -> must fail closed!
        (rel_dir / "SPEC.md").write_bytes(doc_bytes.replace(b"Anchor", b"Tamper"))
        ver_bad = verify_detached_release_contract(
            contract, expected_contract_sha256=contract["contract_sha256"], candidate_root=rel_dir
        )
        assert ver_bad["ok"] is False
        assert "SPEC.md" in ver_bad["modified_files"]
        return {
            "ok": True,
            "self_test": "PASSED",
            "kg_receipt": kg["receipt_sha256"],
            "clean_release_receipt": ver_ok["receipt_sha256"],
            "tamper_detected": not ver_bad["ok"],
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ZeroPx Heterogeneous KG ETL & Detached Release Guard")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--audit-dir", type=str, default="", help="Build detached SHA-256 release contract for directory")
    args = ap.parse_args(argv)

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2))
        return 0
    if args.audit_dir:
        print(json.dumps(build_detached_release_contract(args.audit_dir), indent=2))
        return 0
    print(json.dumps(run_self_test(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

import hashlib
from pathlib import Path
import pytest
from zeropx_kg_guard.cli import main as cli_main
from zeropx_kg_guard.kg_etl import build_heterogeneous_knowledge_graph, query_knowledge_graph_fts5
from zeropx_kg_guard.release_guard import (
    ReleaseGuardError,
    build_detached_release_contract,
    verify_detached_release_contract,
)


def test_kg_etl_and_fts5_search(tmp_path: Path) -> None:
    nodes = [
        {"id": "pkg1", "label": "Poseidon2 Goldilocks", "type": "Crate", "description": "Plonky2 Merkle primitive"},
        {"id": "pkg2", "label": "Receipt Chain", "type": "Crate", "description": "Offline SHA-256 JSONL ledger"},
    ]
    edges = [
        {"source": "pkg2", "target": "pkg1", "relation": "COMMITS_VIA", "weight": 1.0},
        {"source": "pkg2", "target": "missing", "relation": "DANGLING", "weight": 0.5},
    ]
    kg = build_heterogeneous_knowledge_graph(nodes, edges, out_dir=tmp_path / "kg")
    assert kg["metrics"]["node_count"] == 2
    assert kg["metrics"]["unresolved_reference_count"] == 1
    hits = query_knowledge_graph_fts5(kg["files"]["sqlite_fts5"], "Plonky2")
    assert hits["count"] == 1


def test_release_guard_tamper_and_bounds_rejection(tmp_path: Path) -> None:
    rel = tmp_path / "rel"
    rel.mkdir()
    raw = b"Supply-chain contract anchor v1.2\n"
    (rel / "SPEC.md").write_bytes(raw)
    frag = b"contract anchor"
    claims = [{
        "claim_id": "C1",
        "source_relpath": "SPEC.md",
        "relation": "DIRECT_SUPPORT",
        "locator": {
            "type": "byte_range",
            "offset": raw.index(frag),
            "length": len(frag),
            "fragment_sha256": hashlib.sha256(frag).hexdigest(),
            "exact_text": frag.decode("utf-8"),
            "encoding": "utf-8",
            "occurrence": 1,
        },
    }]
    contract = build_detached_release_contract(rel, evidence_claims=claims)
    ok = verify_detached_release_contract(
        contract, expected_contract_sha256=contract["contract_sha256"], candidate_root=rel
    )
    assert ok["ok"] is True
    (rel / "UNAPPROVED.txt").write_text("injected", encoding="utf-8")
    bad = verify_detached_release_contract(
        contract, expected_contract_sha256=contract["contract_sha256"], candidate_root=rel
    )
    assert bad["ok"] is False
    bad_claims = [dict(claims[0], locator=dict(claims[0]["locator"], offset=9999))]
    with pytest.raises(ReleaseGuardError):
        build_detached_release_contract(rel, evidence_claims=bad_claims)
    assert cli_main(["--self-test"]) == 0

# `zeropx-kg-guard` v1.2.0 — Heterogeneous Knowledge-Graph ETL & Detached Supply-Chain Release Guard

Zero-dependency data engineering & software release verification suite.

## Capabilities
1. **Heterogeneous Knowledge-Graph ETL (`kg_etl`)**:
   - Normalizes arbitrary JSON / JSONL / CSV entity-relation records into Gephi/Cytoscape **GraphML**, **GEXF**, **CSV**, **RDF-like `ontology_triples.jsonl`**, and a full-text searchable **SQLite FTS5 knowledge index**.
   - Performs deterministic label-propagation community detection and flags unresolved/dangling edge references.
2. **Detached Supply-Chain Release Guard (`release_guard`)**:
   - Builds out-of-band SHA-256 release contracts with byte-resolvable evidence locators (`whole_snapshot` and `byte_range` with exact `offset`, `length`, `fragment_sha256`, `exact_text`, and 1-based `occurrence`).
   - Fail-closed verifier rejects altered contract digests, modified bytes, deleted files, and unapproved injected files.

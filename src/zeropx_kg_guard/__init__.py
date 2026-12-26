"""Heterogeneous Knowledge-Graph ETL & Detached Supply-Chain Release Guard."""

from .kg_etl import build_heterogeneous_knowledge_graph, query_knowledge_graph_fts5
from .release_guard import (
    ReleaseGuardError,
    build_detached_release_contract,
    verify_detached_release_contract,
)

__version__ = "1.2.0"

__all__ = [
    "__version__",
    "ReleaseGuardError",
    "build_detached_release_contract",
    "build_heterogeneous_knowledge_graph",
    "query_knowledge_graph_fts5",
    "verify_detached_release_contract",
]

"""Detached Hash-Bound Supply-Chain Release Contract Builder & Byte-Range Evidence Verifier."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_RELATIONS = {"DIRECT_SUPPORT", "CONTEXT", "BOUNDARY", "NEGATIVE_CONTROL"}


class ReleaseGuardError(ValueError):
    """Raised when a release candidate or evidence locator violates the detached contract."""


def _canonical_sha256(obj: Mapping[str, Any]) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _verify_locator_against_bytes(raw_bytes: bytes, locator: Mapping[str, Any]) -> None:
    ltype = locator.get("type")
    if ltype == "whole_snapshot":
        if set(locator.keys()) != {"type", "fragment_sha256"}:
            raise ReleaseGuardError(f"Invalid whole_snapshot locator keys: {sorted(locator.keys())}")
        frag_sha = str(locator["fragment_sha256"]).lower()
        if not _SHA256_RE.match(frag_sha):
            raise ReleaseGuardError("Invalid whole_snapshot fragment_sha256 format")
        actual = hashlib.sha256(raw_bytes).hexdigest()
        if frag_sha != actual:
            raise ReleaseGuardError(f"whole_snapshot SHA-256 mismatch: expected {frag_sha}, got {actual}")
        return

    if ltype == "byte_range":
        req_keys = {"type", "offset", "length", "fragment_sha256", "exact_text", "encoding", "occurrence"}
        if set(locator.keys()) != req_keys:
            raise ReleaseGuardError(f"Invalid byte_range locator keys: {sorted(locator.keys())}")
        if locator.get("encoding") != "utf-8":
            raise ReleaseGuardError("byte_range encoding must be 'utf-8'")
        off = locator["offset"]
        ln = locator["length"]
        occ = locator["occurrence"]
        if any(isinstance(v, bool) or not isinstance(v, int) for v in (off, ln, occ)) or off < 0 or ln <= 0 or occ < 1:
            raise ReleaseGuardError("Invalid byte_range offset/length/occurrence")
        if off + ln > len(raw_bytes):
            raise ReleaseGuardError("byte_range exceeds source file byte length")
        frag_sha_exp = str(locator["fragment_sha256"]).lower()
        if not _SHA256_RE.match(frag_sha_exp):
            raise ReleaseGuardError("Invalid byte_range fragment_sha256 format")
        frag = raw_bytes[off : off + ln]
        actual_sha = hashlib.sha256(frag).hexdigest()
        if actual_sha != frag_sha_exp:
            raise ReleaseGuardError("byte_range fragment_sha256 mismatch")
        if not isinstance(locator["exact_text"], str):
            raise ReleaseGuardError("byte_range exact_text must be a string")
        exact_txt = locator["exact_text"]
        try:
            decoded_frag = frag.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ReleaseGuardError(f"byte_range slice is not valid UTF-8: {exc}") from exc
        if decoded_frag != exact_txt:
            raise ReleaseGuardError("byte_range exact_text mismatch")
        # Verify 1-based occurrence count in full UTF-8 source
        needle = exact_txt.encode("utf-8")
        found_offsets: List[int] = []
        pos = 0
        while True:
            idx = raw_bytes.find(needle, pos)
            if idx == -1:
                break
            found_offsets.append(idx)
            pos = idx + 1
        if len(found_offsets) < occ or found_offsets[occ - 1] != off:
            raise ReleaseGuardError(f"byte_range occurrence #{occ} does not resolve to offset {off}")
        return

    raise ReleaseGuardError(f"Unsupported evidence locator type: {ltype!r}")


def build_detached_release_contract(
    candidate_root: str | Path,
    *,
    policy_id: str = "zeropx.release-guard/v1.2",
    evidence_claims: Optional[Sequence[Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    root = Path(candidate_root).resolve()
    if not root.is_dir():
        raise ReleaseGuardError(f"Candidate root directory does not exist: {root}")
    if not policy_id or not str(policy_id).strip():
        raise ReleaseGuardError("policy_id must be non-empty")

    files_manifest: Dict[str, Dict[str, Any]] = {}
    raw_cache: Dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            target = p.resolve()
            if not target.is_relative_to(root):
                raise ReleaseGuardError(f"Symlink escapes candidate root: {p}")
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if any(part == "__pycache__" or part.startswith(".git") for part in p.relative_to(root).parts):
            continue
        data = p.read_bytes()
        raw_cache[rel] = data
        files_manifest[rel] = {
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    if not files_manifest:
        raise ReleaseGuardError(f"Candidate root contains zero files: {root}")

    validated_claims: List[Dict[str, Any]] = []
    seen_claim_ids = set()
    for c_idx, claim in enumerate(evidence_claims or ()):
        cid = str(claim.get("claim_id", "")).strip() if claim.get("claim_id") is not None else ""
        src_rel = str(claim.get("source_relpath", "")).strip() if claim.get("source_relpath") is not None else ""
        rel_kind = str(claim.get("relation", "")).strip() if claim.get("relation") is not None else ""
        loc = claim.get("locator")
        if not cid or not src_rel or rel_kind not in ALLOWED_RELATIONS or not isinstance(loc, Mapping):
            raise ReleaseGuardError(f"Invalid evidence claim #{c_idx}")
        if cid in seen_claim_ids:
            raise ReleaseGuardError(f"Duplicate evidence claim_id: {cid!r}")
        seen_claim_ids.add(cid)
        if src_rel not in raw_cache:
            raise ReleaseGuardError(f"Claim {cid!r} references missing source_relpath {src_rel!r}")
        _verify_locator_against_bytes(raw_cache[src_rel], loc)
        validated_claims.append(
            {
                "claim_id": cid,
                "source_relpath": src_rel,
                "relation": rel_kind,
                "locator": dict(loc),
            }
        )

    contract: Dict[str, Any] = {
        "schema": "zeropx.detached-release-contract/v1.2",
        "policy_id": str(policy_id).strip(),
        "file_count": len(files_manifest),
        "files": files_manifest,
        "evidence_claims": validated_claims,
    }
    contract["contract_sha256"] = _canonical_sha256(contract)
    return contract


def verify_detached_release_contract(
    contract: Mapping[str, Any],
    *,
    expected_contract_sha256: str,
    candidate_root: str | Path,
) -> Dict[str, Any]:
    exp = str(expected_contract_sha256 or "").strip().lower()
    if not _SHA256_RE.match(exp):
        raise ReleaseGuardError("expected_contract_sha256 must be a valid 64-char lowercase hex SHA-256")

    body = dict(contract)
    claimed = str(body.pop("contract_sha256", "")).strip().lower()
    computed = _canonical_sha256(body)
    if computed != exp or claimed != exp:
        return {
            "ok": False,
            "reason": "detached_contract_sha256_mismatch",
            "expected_contract_sha256": exp,
            "computed_contract_sha256": computed,
        }

    root = Path(candidate_root).resolve()
    if not root.is_dir():
        return {"ok": False, "reason": "candidate_root_missing"}

    expected_files: Dict[str, Dict[str, Any]] = dict(body.get("files") or {})
    observed_files: Dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            target = p.resolve()
            if not target.is_relative_to(root):
                return {"ok": False, "reason": f"escaping_symlink:{p.name}"}
        if not p.is_file():
            continue
        if any(part == "__pycache__" or part.startswith(".git") for part in p.relative_to(root).parts):
            continue
        rel = p.relative_to(root).as_posix()
        observed_files[rel] = p.read_bytes()

    missing = sorted(set(expected_files) - set(observed_files))
    unexpected = sorted(set(observed_files) - set(expected_files))
    modified: List[str] = []
    for rel in sorted(set(expected_files) & set(observed_files)):
        if hashlib.sha256(observed_files[rel]).hexdigest() != expected_files[rel]["sha256"]:
            modified.append(rel)

    locator_errors: List[str] = []
    for claim in body.get("evidence_claims") or ():
        src_rel = claim.get("source_relpath", "")
        if src_rel not in observed_files:
            locator_errors.append(f"{claim.get('claim_id')}:missing_source")
            continue
        try:
            _verify_locator_against_bytes(observed_files[src_rel], claim["locator"])
        except ReleaseGuardError as exc:
            locator_errors.append(f"{claim.get('claim_id')}:{exc}")

    ok = not (missing or unexpected or modified or locator_errors)
    receipt: Dict[str, Any] = {
        "ok": ok,
        "contract_sha256": exp,
        "files_checked": len(expected_files),
        "missing_files": missing,
        "unexpected_files": unexpected,
        "modified_files": modified,
        "locator_errors": locator_errors,
    }
    receipt["receipt_sha256"] = _canonical_sha256(receipt)
    return receipt

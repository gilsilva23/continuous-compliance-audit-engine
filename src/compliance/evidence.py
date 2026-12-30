"""Timestamped, hash-verified evidence snapshots.

A snapshot binds the evidence, the control results, and the collection time
to a SHA-256 hash of their canonical JSON. Anyone can re-hash the payload
and confirm nothing was edited after collection.
"""
from __future__ import annotations
import hashlib
import json
from datetime import datetime, timezone


def canonical_json(payload) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(payload) -> str:
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def make_snapshot(evidence, results, collected_at=None) -> dict:
    collected_at = collected_at or datetime.now(timezone.utc)
    payload = {
        "collected_at": collected_at.astimezone(timezone.utc).isoformat(),
        "evidence": evidence,
        "results": [
            {"id": r["id"], "title": r["title"], "status": r["status"],
             "evidence": r["evidence"], "failures": r["failures"]}
            for r in results
        ],
    }
    return {"payload": payload, "sha256": sha256_hex(payload),
            "algorithm": "SHA-256 over canonical JSON (sorted keys)"}


def verify_snapshot(snapshot) -> bool:
    return snapshot.get("sha256") == sha256_hex(snapshot.get("payload"))

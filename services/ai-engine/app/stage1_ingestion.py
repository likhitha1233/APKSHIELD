"""
Stage 1 — APK Ingestion and Pre-Processing.

Computes SHA256, checks it against the local (bulk-synced, never live-queried)
hash database, and returns baseline metadata. Continues to Stage 2 regardless
of hash result -- a hash miss means "zero-day candidate", never "safe".
"""

from __future__ import annotations
import hashlib
from dataclasses import dataclass

from app.threat_intel.hash_db import HashDB


@dataclass
class Stage1Result:
    apk_sha256: str
    hash_known: bool
    known_malware_family: str | None  # populated only if hash_known and tagged


def _sha256_of(apk_path: str) -> str:
    h = hashlib.sha256()
    with open(apk_path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_stage1(apk_path: str, hash_db: HashDB) -> Stage1Result:
    apk_sha256 = _sha256_of(apk_path)
    known, family = hash_db.lookup(apk_sha256)
    return Stage1Result(apk_sha256=apk_sha256, hash_known=known, known_malware_family=family)

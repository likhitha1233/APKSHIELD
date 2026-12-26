"""
Local, bulk-synced malware-hash database. Replaces a live per-APK VirusTotal
/ MalwareBazaar query entirely -- this file is populated on a schedule by
sync.py and looked up locally, with zero per-APK external network calls.
"""
from __future__ import annotations
import sqlite3
from pathlib import Path
from typing import Optional, Tuple


class HashDB:
    def __init__(self, db_path: str):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS known_hashes (
                    sha256 TEXT PRIMARY KEY,
                    malware_family TEXT,
                    source TEXT,
                    synced_at TEXT
                )
            """)
            conn.commit()

    def lookup(self, sha256: str) -> Tuple[bool, Optional[str]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT malware_family FROM known_hashes WHERE sha256 = ?", (sha256.lower(),)
            ).fetchone()
        if row is None:
            return False, None
        return True, row[0]

    def bulk_upsert(self, records: list[tuple[str, Optional[str], str, str]]) -> int:
        """records: list of (sha256, malware_family, source, synced_at)."""
        with self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO known_hashes (sha256, malware_family, source, synced_at) VALUES (?, ?, ?, ?)",
                records,
            )
            conn.commit()
        return len(records)

    def count(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM known_hashes").fetchone()[0]

"""
Local, bulk-synced IP/C2 reputation database (Feodo Tracker + SSL Blacklist).
Same zero-per-APK-external-call design as hash_db.py.
"""
from __future__ import annotations
import sqlite3
from pathlib import Path
from typing import Optional


class IPC2DB:
    def __init__(self, db_path: str):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS known_bad_ips (
                    ip TEXT PRIMARY KEY,
                    malware_family TEXT,
                    source TEXT,
                    synced_at TEXT
                )
            """)
            conn.commit()

    def lookup(self, ip: str) -> tuple[bool, Optional[str]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT malware_family FROM known_bad_ips WHERE ip = ?", (ip,)
            ).fetchone()
        return (True, row[0]) if row else (False, None)

    def lookup_many(self, ips: set[str]) -> dict[str, Optional[str]]:
        """Batch lookup -- Stage 2 hands this the whole extracted-IP set at once."""
        if not ips:
            return {}
        with self._connect() as conn:
            placeholders = ",".join("?" for _ in ips)
            rows = conn.execute(
                f"SELECT ip, malware_family FROM known_bad_ips WHERE ip IN ({placeholders})",
                list(ips),
            ).fetchall()
        return {ip: family for ip, family in rows}

    def bulk_upsert(self, records: list[tuple[str, Optional[str], str, str]]) -> int:
        with self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO known_bad_ips (ip, malware_family, source, synced_at) VALUES (?, ?, ?, ?)",
                records,
            )
            conn.commit()
        return len(records)

    def count(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM known_bad_ips").fetchone()[0]

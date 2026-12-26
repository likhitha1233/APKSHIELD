"""
Scheduled, one-directional, outbound-only sync of public threat-intel feeds
into the local hash DB and IP/C2 reputation DB. This is the ONLY network
activity in the AI Engine that isn't a Claude API call -- and it is fully
decoupled from per-APK analysis (it runs on a schedule, never triggered by
an incoming analysis request).

*** MANUAL STEP REQUIRED ***
This script could not be executed or live-tested inside the build sandbox
used to scaffold this service, because that sandbox's network egress allowlist
does not include abuse.ch. Run this on a machine with normal internet access
(your dev laptop, or the eventual deployment host) before relying on
hash_known / IP-reputation lookups for anything beyond zero-day handling.

Endpoints (verify current paths/params against abuse.ch's own docs before
each run -- these are community-run feeds and can change):
- MalwareBazaar bulk hash export: https://bazaar.abuse.ch/export/
  Requires a free Auth-Key (register at bazaar.abuse.ch). Full dumps refresh
  hourly; do not poll more often than that or you risk a temporary ban.
- Feodo Tracker botnet C2 IP blocklist: https://feodotracker.abuse.ch/blocklist/
- SSL Blacklist (malicious cert / C2 SSL fingerprints): https://sslbl.abuse.ch/blacklist/
"""
from __future__ import annotations
import csv
import io
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import httpx

from app.threat_intel.hash_db import HashDB
from app.threat_intel.ipc2_db import IPC2DB

MALWAREBAZAAR_AUTH_KEY = os.environ.get("MALWAREBAZAAR_AUTH_KEY", "")
_THREAT_INTEL_DIR = Path(tempfile.gettempdir()) / "apkshield" / "threat-intel"
HASH_DB_PATH = os.environ.get("LOCAL_HASH_DB_PATH", str(_THREAT_INTEL_DIR / "hashes.db"))
IPC2_DB_PATH = os.environ.get("LOCAL_IPC2_DB_PATH", str(_THREAT_INTEL_DIR / "ipc2.db"))


def sync_malwarebazaar(hash_db: HashDB) -> int:
    if not MALWAREBAZAAR_AUTH_KEY:
        print("MALWAREBAZAAR_AUTH_KEY not set -- skipping MalwareBazaar sync. "
              "Register a free key at bazaar.abuse.ch and set the env var.", file=sys.stderr)
        return 0
    # Confirm the exact current export endpoint/params at bazaar.abuse.ch/export/
    # before relying on this path -- community feeds occasionally change shape.
    url = "https://mb-api.abuse.ch/api/v1/"
    resp = httpx.post(url, data={"query": "get_recent", "selector": "time"},
                       headers={"Auth-Key": MALWAREBAZAAR_AUTH_KEY}, timeout=60)
    resp.raise_for_status()
    data = resp.json()
    records = []
    now = datetime.now(timezone.utc).isoformat()
    for entry in data.get("data", []):
        sha256 = entry.get("sha256_hash")
        family = entry.get("signature") or entry.get("file_type_mime")
        if sha256:
            records.append((sha256.lower(), family, "MalwareBazaar", now))
    return hash_db.bulk_upsert(records) if records else 0


def sync_feodo_tracker(ipc2_db: IPC2DB) -> int:
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
    resp = httpx.get(url, timeout=60)
    resp.raise_for_status()
    now = datetime.now(timezone.utc).isoformat()
    records = []
    reader = csv.reader(io.StringIO(resp.text))
    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        # Feodo Tracker CSV columns: first_seen, dst_ip, dst_port, c2_status, last_online, malware
        if len(row) >= 6:
            ip, malware = row[1].strip(), row[5].strip()
            records.append((ip, malware, "FeodoTracker", now))
    return ipc2_db.bulk_upsert(records) if records else 0


def sync_ssl_blacklist(ipc2_db: IPC2DB) -> int:
    url = "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv"
    resp = httpx.get(url, timeout=60)
    resp.raise_for_status()
    now = datetime.now(timezone.utc).isoformat()
    records = []
    reader = csv.reader(io.StringIO(resp.text))
    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        if len(row) >= 2:
            records.append((row[0].strip(), "SSL_blacklisted_C2", "SSLBlacklist", now))
    return ipc2_db.bulk_upsert(records) if records else 0


def run_full_sync() -> None:
    hash_db = HashDB(HASH_DB_PATH)
    ipc2_db = IPC2DB(IPC2_DB_PATH)

    n_hashes = sync_malwarebazaar(hash_db)
    print(f"MalwareBazaar: upserted {n_hashes} hash records (DB total: {hash_db.count()})")

    n_feodo = sync_feodo_tracker(ipc2_db)
    print(f"Feodo Tracker: upserted {n_feodo} IP records")

    n_sslbl = sync_ssl_blacklist(ipc2_db)
    print(f"SSL Blacklist: upserted {n_sslbl} IP records (DB total: {ipc2_db.count()})")


if __name__ == "__main__":
    run_full_sync()

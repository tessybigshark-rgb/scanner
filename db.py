#!/usr/bin/env python3
"""
Local event database for the lab scanner.
- SQLite storage, no network calls unless opt-in sync is enabled
- Compression of evidence fields (gzip)
- Retention policy (auto-prune old scans)
- Archive rotation (move old scans to .db.gz)
- Opt-in sync to a self-hosted endpoint (explicit consent required)
"""

import sqlite3
import json
import gzip
import os
import sys
import time
import shutil
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlparse
import requests

DB_PATH = Path.home() / ".lab-scanner" / "events.db"
ARCHIVE_DIR = Path.home() / ".lab-scanner" / "archive"
DEFAULT_RETENTION_DAYS = 30
DEFAULT_MAX_DB_MB = 200
CONSENT_FILE = Path.home() / ".lab-scanner" / "sync_consent"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    target      TEXT NOT NULL,
    root        TEXT,
    args_json   TEXT
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL,
    ts          TEXT NOT NULL,
    severity    TEXT NOT NULL,
    category    TEXT NOT NULL,
    title       TEXT NOT NULL,
    detail      TEXT,
    evidence    TEXT,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS ports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL,
    port        INTEGER NOT NULL,
    state       TEXT NOT NULL,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_scan ON events(scan_id);
CREATE INDEX IF NOT EXISTS idx_events_sev  ON events(severity);
CREATE INDEX IF NOT EXISTS idx_ports_scan  ON ports(scan_id);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at);
"""


# ---------------- connection ----------------
def connect(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


# ---------------- compress helpers ----------------
def _gz(text: str) -> bytes:
    if text is None:
        return None
    return gzip.compress(text.encode("utf-8", errors="ignore"))

def _ungz(blob):
    if blob is None:
        return ""
    if isinstance(blob, str):
        return blob
    try:
        return gzip.decompress(blob).decode("utf-8", errors="ignore")
    except Exception:
        return "<unparseable>"


# ---------------- scan lifecycle ----------------
def start_scan(conn, target, root, args_dict) -> int:
    cur = conn.execute(
        "INSERT INTO scans (started_at, target, root, args_json) VALUES (?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(), target, root,
         json.dumps(args_dict, default=str)),
    )
    conn.commit()
    return cur.lastrowid


def finish_scan(conn, scan_id):
    conn.execute(
        "UPDATE scans SET finished_at=? WHERE id=?",
        (datetime.now(timezone.utc).isoformat(), scan_id),
    )
    conn.commit()


# ---------------- event logging ----------------
def log_event(conn, scan_id, severity, category, title, detail="", evidence=""):
    # evidence compressed as gzip blob to save space
    ev_blob = _gz(evidence) if evidence else None
    conn.execute(
        "INSERT INTO events (scan_id, ts, severity, category, title, detail, evidence) "
        "VALUES (?,?,?,?,?,?,?)",
        (scan_id, datetime.now(timezone.utc).isoformat(),
         severity, category, title, detail, ev_blob),
    )
    conn.commit()


def log_port(conn, scan_id, port, state):
    conn.execute(
        "INSERT INTO ports (scan_id, port, state) VALUES (?,?,?)",
        (scan_id, port, state),
    )
    conn.commit()


# ---------------- retention / pruning ----------------
def prune_old_scans(conn, days: int = DEFAULT_RETENTION_DAYS,
                    archive_dir: Path = ARCHIVE_DIR):
    """Move scans older than `days` to archive folder, delete from DB."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    old = conn.execute(
        "SELECT id, started_at, target FROM scans WHERE started_at < ?",
        (cutoff,)
    ).fetchall()
    if not old:
        print(f"[retention] no scans older than {days} days")
        return 0

    archive_dir.mkdir(parents=True, exist_ok=True)
    moved = 0
    for s in old:
        path = archive_dir / f"scan_{s['id']}_{s['started_at'][:10]}.json.gz"
        export_scan(conn, s["id"], str(path), gz=True)
        conn.execute("DELETE FROM events WHERE scan_id=?", (s["id"],))
        conn.execute("DELETE FROM ports  WHERE scan_id=?", (s["id"],))
        conn.execute("DELETE FROM scans  WHERE id=?", (s["id"],))
        moved += 1
    conn.commit()
    print(f"[retention] pruned {moved} scan(s) older than {days} days -> {archive_dir}")
    return moved


# ---------------- size cap ----------------
def db_size_mb(db_path: Path = DB_PATH) -> float:
    if not db_path.exists():
        return 0.0
    return db_path.stat().st_size / (1024 * 1024)

def enforce_size_cap(conn, max_mb: int = DEFAULT_MAX_DB_MB,
                     archive_dir: Path = ARCHIVE_DIR):
    """If DB exceeds max_mb, archive oldest scans until under the cap."""
    size = db_size_mb()
    if size <= max_mb:
        return
    print(f"[size-cap] DB is {size:.1f} MB > {max_mb} MB — archiving oldest scans")
    archive_dir.mkdir(parents=True, exist_ok=True)
    # archive in batches until under cap
    while db_size_mb() > max_mb:
        oldest = conn.execute(
            "SELECT id, started_at FROM scans ORDER BY started_at ASC LIMIT 1"
        ).fetchone()
        if not oldest:
            break
        path = archive_dir / f"scan_{oldest['id']}_{oldest['started_at'][:10]}.json.gz"
        export_scan(conn, oldest["id"], str(path), gz=True)
        conn.execute("DELETE FROM events WHERE scan_id=?", (oldest["id"],))
        conn.execute("DELETE FROM ports  WHERE scan_id=?", (oldest["id"],))
        conn.execute("DELETE FROM scans  WHERE id=?", (oldest["id"],))
        conn.commit()
        # VACUUM to reclaim space
        conn.execute("VACUUM")
    print(f"[size-cap] now {db_size_mb():.1f} MB")


# ---------------- export / archive ----------------
def export_scan(conn, scan_id, out_path, gz=False):
    scan = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not scan:
        print(f"scan #{scan_id} not found")
        return None
    evs = []
    for r in conn.execute(
        "SELECT severity, category, title, detail, evidence, ts "
        "FROM events WHERE scan_id=? ORDER BY id", (scan_id,)
    ):
        d = dict(r)
        d["evidence"] = _ungz(d["evidence"])
        evs.append(d)
    ports = [dict(r) for r in conn.execute(
        "SELECT port, state FROM ports WHERE scan_id=? ORDER BY port", (scan_id,)
    )]
    data = {"scan": dict(scan), "events": evs, "ports": ports}
    raw = json.dumps(data, indent=2).encode("utf-8")
    if gz:
        out_path = out_path if out_path.endswith(".gz") else out_path + ".gz"
        with gzip.open(out_path, "wb") as fp:
            fp.write(raw)
    else:
        with open(out_path, "wb") as fp:
            fp.write(raw)
    print(f"exported scan #{scan_id} -> {out_path}")
    return out_path


# ---------------- list / show / stats ----------------
def list_scans(conn, limit=20):
    rows = conn.execute(
        "SELECT id, started_at, finished_at, target, root "
        "FROM scans ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    for r in rows:
        print(f"#{r['id']:4}  {r['started_at']}  {r['target']}  "
              f"{'✓' if r['finished_at'] else '…'}")


def show_scan(conn, scan_id):
    scan = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not scan:
        print(f"scan #{scan_id} not found"); return
    print(f"\nScan #{scan['id']}  {scan['target']}")
    print(f"  started : {scan['started_at']}")
    print(f"  finished: {scan['finished_at'] or 'in progress'}")
    print(f"  root    : {scan['root']}")
    print("\nEvents:")
    for e in conn.execute(
        "SELECT severity, category, title, detail FROM events "
        "WHERE scan_id=? ORDER BY id", (scan_id,)
    ):
        print(f"  [{e['severity']:6}] {e['category']:18} {e['title']}")
    print("\nPorts:")
    for p in conn.execute(
        "SELECT port, state FROM ports WHERE scan_id=? ORDER BY port",
        (scan_id,)
    ):
        print(f"  {p['port']:5}/tcp  {p['state']}")


def stats(conn):
    print("── scan stats ──")
    for row in conn.execute(
        "SELECT severity, COUNT(*) c FROM events GROUP BY severity ORDER BY c DESC"
    ):
        print(f"  {row['severity']:6} : {row['c']}")
    total = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
    print(f"  total scans : {total}")
    print(f"  db size     : {db_size_mb():.2f} MB")
    if ARCHIVE_DIR.exists():
        n = len(list(ARCHIVE_DIR.glob("*.gz")))
        print(f"  archive     : {n} file(s)")


# ---------------- OPT-IN SYNC ----------------
def sync_consent_granted() -> bool:
    return CONSENT_FILE.exists() and CONSENT_FILE.read_text().strip() == "yes"

def grant_sync_consent():
    CONSENT_FILE.parent.mkdir(parents=True, exist_ok=True)
    CONSENT_FILE.write_text("yes\n")
    print(f"[sync] consent granted — stored in {CONSENT_FILE}")

def revoke_sync_consent():
    if CONSENT_FILE.exists():
        CONSENT_FILE.unlink()
        print("[sync] consent revoked")

def sync_scan(conn, scan_id, endpoint: str):
    """
    Explicit opt-in sync. Only runs if:
      - user passed --sync-endpoint
      - user passed --i-consent   (or consent file already exists)
    """
    if not sync_consent_granted():
        print("[sync] BLOCKED — consent not granted.")
        print("       run: python db.py --grant-consent")
        print("       then re-run with --i-consent to confirm.")
        return False

    scan = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not scan:
        print(f"scan #{scan_id} not found"); return False

    evs = []
    for r in conn.execute(
        "SELECT severity, category, title, detail, evidence, ts "
        "FROM events WHERE scan_id=? ORDER BY id", (scan_id,)
    ):
        d = dict(r)
        d["evidence"] = _ungz(d["evidence"])
        evs.append(d)
    ports = [dict(r) for r in conn.execute(
        "SELECT port, state FROM ports WHERE scan_id=? ORDER BY port", (scan_id,)
    )]
    payload = {
        "scan": dict(scan),
        "events": evs,
        "ports": ports,
        "sender_version": "db.py/1.0",
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    try:
        r = requests.post(endpoint, json=payload, timeout=15,
                          headers={"User-Agent": "LabScannerSync/1.0"})
        print(f"[sync] POST {endpoint} -> HTTP {r.status_code}")
        return r.status_code < 400
    except Exception as e:
        print(f"[sync] failed: {e}")
        return False


# ---------------- CLI ----------------
def main():
    import argparse
    ap = argparse.ArgumentParser(description="Lab scanner DB / archive / sync")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--show", type=int)
    ap.add_argument("--export", type=int)
    ap.add_argument("--out", default="scan_export.json")
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--prune", type=int, metavar="DAYS",
                    help="archive + delete scans older than DAYS")
    ap.add_argument("--size-cap", type=int, metavar="MB",
                    help="archive oldest scans if DB > MB")
    ap.add_argument("--grant-consent", action="store_true",
                    help="create consent file for opt-in sync")
    ap.add_argument("--revoke-consent", action="store_true")
    ap.add_argument("--sync", type=int, metavar="SCAN_ID")
    ap.add_argument("--sync-endpoint", metavar="URL",
                    help="self-hosted endpoint for opt-in sync")
    ap.add_argument("--i-consent", action="store_true",
                    help="explicit per-run consent (required with --sync)")
    args = ap.parse_args()

    conn = connect()

    if args.grant_consent:
        grant_sync_consent()
    if args.revoke_consent:
        revoke_sync_consent()
    if args.list:
        list_scans(conn)
    if args.show:
        show_scan(conn, args.show)
    if args.export:
        export_scan(conn, args.export, args.out)
    if args.stats:
        stats(conn)
    if args.prune is not None:
        prune_old_scans(conn, days=args.prune)
    if args.size_cap is not None:
        enforce_size_cap(conn, max_mb=args.size_cap)
    if args.sync:
        if not args.i_consent:
            print("[sync] blocked — pass --i-consent to confirm this run")
            return
        if not args.sync_endpoint:
            print("[sync] blocked — pass --sync-endpoint URL")
            return
        sync_scan(conn, args.sync, args.sync_endpoint)


if __name__ == "__main__":
    main()

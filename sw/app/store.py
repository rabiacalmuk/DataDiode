"""Olay kaydi: SQLite veritabani (tek dosya: diode.db)."""
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT    NOT NULL,   -- port_scan / syn_flood / udp_flood / exfil / unknown
    src_ip      TEXT    NOT NULL,
    dst_ip      TEXT    NOT NULL,   -- en cok hedef alinan adres
    start_us    INTEGER NOT NULL,   -- FPGA zaman damgasi (mikrosaniye)
    end_us      INTEGER NOT NULL,
    packets     INTEGER NOT NULL,
    bytes       INTEGER NOT NULL,
    dst_ports   INTEGER NOT NULL,   -- kac farkli hedef port
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);
"""


def connect(path="diode.db"):
    db = sqlite3.connect(path, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def add_event(db, ev: dict) -> int:
    cur = db.execute(
        "INSERT INTO events (kind, src_ip, dst_ip, start_us, end_us, packets, bytes, dst_ports) "
        "VALUES (:kind, :src_ip, :dst_ip, :start_us, :end_us, :packets, :bytes, :dst_ports)", ev)
    db.commit()
    return cur.lastrowid


def list_events(db, limit=50, kind=None, after_id=0):
    q, args = "SELECT * FROM events WHERE id > ?", [after_id]
    if kind:
        q += " AND kind = ?"
        args.append(kind)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    return [dict(r) for r in db.execute(q, args)]


def get_event(db, event_id):
    r = db.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    return dict(r) if r else None


def stats(db):
    total = db.execute("SELECT COUNT(*), COALESCE(SUM(packets),0) FROM events").fetchone()
    by_kind = {r[0]: r[1] for r in db.execute("SELECT kind, COUNT(*) FROM events GROUP BY kind")}
    return {"events": total[0], "anomalous_packets": total[1], "by_kind": by_kind}

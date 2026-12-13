"""SQLite incident store: every alert is saved with severity + explanation."""
import os
import sqlite3
from datetime import datetime, timezone

DB_PATH = os.environ.get(
    "AEGIS_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "aegis.db"),
)


def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            source TEXT NOT NULL,
            probability REAL NOT NULL,
            severity TEXT NOT NULL,
            explanation TEXT DEFAULT '',
            status TEXT DEFAULT 'open')"""
    )
    return conn


def severity_for(probability):
    if probability >= 0.95:
        return "critical"
    if probability >= 0.80:
        return "high"
    if probability >= 0.50:
        return "medium"
    return "low"


def save_incident(source, probability, explanation=""):
    conn = _conn()
    cur = conn.execute(
        "INSERT INTO incidents (created_at, source, probability, severity, explanation)"
        " VALUES (?, ?, ?, ?, ?)",
        (datetime.now(timezone.utc).isoformat(), source, float(probability),
         severity_for(probability), explanation),
    )
    conn.commit()
    incident_id = cur.lastrowid
    conn.close()
    return incident_id


def list_incidents(limit=50):
    conn = _conn()
    rows = conn.execute(
        "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

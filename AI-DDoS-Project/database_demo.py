import sqlite3
from datetime import datetime, timezone
conn = sqlite3.connect("aegis.db")
conn.execute("""CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT, source TEXT, probability REAL,
    severity TEXT, explanation TEXT, status TEXT DEFAULT 'open')""")
conn.execute("INSERT INTO incidents (created_at, source, probability, severity, explanation) VALUES (?, ?, ?, ?, ?)",
    (datetime.now(timezone.utc).isoformat(), "sample.pcap", 0.9999, "critical", "Bwd Packets/s high"))
conn.commit()
for row in conn.execute("SELECT id, source, probability, severity, status FROM incidents"):
    print(row)
conn.close()

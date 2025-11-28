# test_insert_alert.py
import time
from sqlalchemy import create_engine, text

engine = create_engine("sqlite:///alerts.db", echo=False)

with engine.connect() as conn:
    ts = time.time()
    query = text("""
        INSERT INTO alerts (ts, src_ip, type, severity, description)
        VALUES (:ts, :src, :type, :sev, :desc)
    """)
    conn.execute(query, {
        "ts": ts,
        "src": "192.168.1.100",
        "type": "manual_test",
        "sev": "low",
        "desc": "This is a manual test alert"
    })
    conn.commit()

print("Inserted test alert!")

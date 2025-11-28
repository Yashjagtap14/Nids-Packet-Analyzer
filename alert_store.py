# alert_store.py
import os
import time
from sqlalchemy import create_engine, Column, Integer, String, Float, MetaData, Table

# ALWAYS use the root project DB path
DB_PATH = r"E:\nids-project\alerts.db"

engine = create_engine(f"sqlite:///{DB_PATH}", echo=False)
metadata = MetaData()

alerts = Table(
    "alerts",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", Float),
    Column("src_ip", String),
    Column("type", String),
    Column("severity", String),
    Column("description", String)
)

metadata.create_all(engine)


class AlertStore:
    def create_alert(self, src_ip, alert_type, severity, description):
        ts = time.time()
        with engine.connect() as conn:
            conn.execute(alerts.insert().values(
                ts=ts,
                src_ip=src_ip,
                type=alert_type,
                severity=severity,
                description=description
            ))
        print(f"[ALERT] {alert_type} from {src_ip} -> {description}")

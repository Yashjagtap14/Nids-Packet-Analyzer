# detector.py
# Signature-based checks + flows aggregation for simple rules

import time
from collections import defaultdict, deque
from alert_store import AlertStore
from anomaly import AnomalyDetector

alert_store = AlertStore('alerts.db')
anomaly = AnomalyDetector()

# Track recent connections per src IP for basic heuristics
recent_conns = defaultdict(lambda: deque(maxlen=200))
last_alert_time = defaultdict(float)

PORT_SCAN_THRESHOLD = 20  # distinct ports within window
PORT_SCAN_WINDOW = 10     # seconds

def _is_suspicious_payload(payload: bytes):
    try:
        s = payload.decode('utf-8', errors='ignore').lower()
        if any(x in s for x in ['union select', 'or 1=1', 'select * from', '<script>']):
            return True, 'possible-sqli/xss'
        if 'curl' in s or 'wget' in s:
            return True, 'possible-downloader'
    except:
        pass
    return False, None

def process_packet(pkt):
    ts = pkt['ts']
    src = pkt['src']
    dport = pkt['dport']
    proto = pkt['proto']
    payload = pkt['payload']

    # store minimal flow record
    recent_conns[src].append((ts, dport))

    # Port scan detection: many distinct dports in short window
    distinct_ports = {p for t, p in recent_conns[src] if (ts - t) <= PORT_SCAN_WINDOW and p is not None}
    if len(distinct_ports) >= PORT_SCAN_THRESHOLD:
        if ts - last_alert_time.get((src,'portscan'), 0) > 15:  # rate limit alerts
            alert_store.create_alert(
                src_ip=src,
                alert_type='port_scan',
                severity='high',
                description=f'Detected possible port scan: {len(distinct_ports)} ports in {PORT_SCAN_WINDOW}s'
            )
            last_alert_time[(src,'portscan')] = ts

    # Suspicious payload signatures
    suspicious, tag = _is_suspicious_payload(payload)
    if suspicious:
        alert_store.create_alert(
            src_ip=src,
            alert_type='suspicious_payload',
            severity='medium',
            description=f'Payload matched pattern: {tag}'
        )

    # Feed features to anomaly detector
    features = {
        'ts': ts,
        'src': src,
        'len': pkt['len'],
        'dport': dport or 0,
        'proto': proto
    }
    if anomaly.predict_and_maybe_alert(features):
        alert_store.create_alert(
            src_ip=src,
            alert_type='anomaly',
            severity='medium',
            description='AnomalyDetector flagged unusual behaviour'
        )

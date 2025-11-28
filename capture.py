# capture.py
# Run as root (or with sudo). Captures packets and sends parsed flows to detector via simple queue.

import time
import threading
from scapy.all import sniff, IP, TCP, UDP
from queue import Queue
from detector import process_packet

PACKET_QUEUE = Queue()

def packet_handler(pkt):
    try:
        if IP in pkt:
            ip = pkt[IP]
            src = ip.src
            dst = ip.dst
            proto = ip.proto
            sport = pkt.sport if hasattr(pkt, 'sport') else None
            dport = pkt.dport if hasattr(pkt, 'dport') else None
            payload = bytes(pkt.payload)[:200]  # first 200 bytes
            data = {
                'ts': time.time(),
                'src': src,
                'dst': dst,
                'proto': proto,
                'sport': sport,
                'dport': dport,
                'len': len(pkt),
                'payload': payload
            }
            PACKET_QUEUE.put(data)
    except Exception as e:
        print("packet_handler error:", e)

def queue_worker():
    while True:
        pkt = PACKET_QUEUE.get()
        if pkt is None:
            break
        process_packet(pkt)

def start_capture(interface="eth0", filter_expr=None):
    t = threading.Thread(target=queue_worker, daemon=True)
    t.start()
    sniff(iface=interface, prn=packet_handler, store=False, filter=filter_expr)

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", default="eth0")
    parser.add_argument("--filter", default=None)
    args = parser.parse_args()
    print(f"[+] Starting capture on {args.iface}")
    start_capture(interface=args.iface, filter_expr=args.filter)

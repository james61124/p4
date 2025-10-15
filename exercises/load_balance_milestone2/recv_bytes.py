#!/usr/bin/env python3
from scapy.all import sniff, IP
import time

total = 0
t_end = time.time() + 20  # 收 20 秒

def handle(pkt):
    global total
    total += len(bytes(pkt))

sniff(store=False, prn=handle, stop_filter=lambda p: time.time() > t_end)
print(f"[Receiver] total_bytes_received(L2 approx)={total}")

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Reason-GPL: import-scapy
import os
import sys
from scapy.all import get_if_list, sniff

count = 0

def get_if():
    for i in get_if_list():
        if "eth0" in i:
            return i
    print("Cannot find eth0 interface")
    sys.exit(1)

def handle_pkt(pkt):
    global count
    count += 1
    # pkt.show2()   # 如需詳解可打開
    if count % 20 == 0:
        print(f"received {count} TCP packets")

def main():
    iface = get_if()
    print(f"sniffing on {iface}")
    sys.stdout.flush()
    sniff(filter="tcp", iface=iface, prn=handle_pkt)

if __name__ == '__main__':
    main()

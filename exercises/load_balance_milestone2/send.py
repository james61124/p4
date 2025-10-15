#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Reason-GPL: import-scapy
import argparse
import random
import socket
import sys
import time

from scapy.all import IP, TCP, Ether, get_if_hwaddr, get_if_list, sendp

def get_if():
    iface = None
    for i in get_if_list():
        if "eth0" in i:
            iface = i
            break
    if not iface:
        print("Cannot find eth0 interface")
        sys.exit(1)
    return iface

def main():
    p = argparse.ArgumentParser(description="Send TCP packets (many flows) for ECMP test")
    p.add_argument("destination", help="IPv4 destination (e.g., 10.0.2.2)")
    p.add_argument("message", help="payload string, e.g., 'P4 is cool'")
    p.add_argument("--count", type=int, default=1, help="number of packets to send (default: 1)")
    p.add_argument("--rand-sport", action="store_true", help="randomize TCP source port per packet")
    p.add_argument("--sport-start", type=int, default=49152, help="start of source port range (default: 49152)")
    p.add_argument("--dport", type=int, default=1234, help="TCP destination port (default: 1234)")
    p.add_argument("--dst-mac", default="ff:ff:ff:ff:ff:ff", help="Ethernet dst MAC (use S1 MAC e.g. 08:00:00:00:01:00)")
    p.add_argument("--pps", type=float, default=0, help="rate limit (packets per second); 0 = no delay")
    args = p.parse_args()

    addr = socket.gethostbyname(args.destination)
    iface = get_if()
    src_mac = get_if_hwaddr(iface)

    print(f"sending on {iface} to {addr}, dst-mac={args.dst_mac}, count={args.count}")
    gap = (1.0/args.pps) if args.pps and args.pps > 0 else 0.0

    # choose an initial sport if not randomizing
    next_sport = args.sport-start if not args.rand_sport else None

    for i in range(args.count):
        sport = random.randint(49152, 65535) if args.rand_sport else (args.sport_start + i) % 65535
        if sport < 1024:  # avoid reserved ports
            sport = 49152 + (sport % (65535 - 49152))

        pkt = Ether(src=src_mac, dst=args.dst_mac) / IP(dst=addr) / TCP(dport=args.dport, sport=sport) / args.message
        # pkt.show2()  # uncomment to inspect first packets
        sendp(pkt, iface=iface, verbose=False)

        if gap > 0:
            time.sleep(gap)

    print("done.")

if __name__ == '__main__':
    main()


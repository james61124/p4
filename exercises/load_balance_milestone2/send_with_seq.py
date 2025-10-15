#!/usr/bin/env python3
import argparse, os, random, socket, struct, sys, time
from collections import defaultdict
from scapy.all import Ether, IP, TCP, UDP, Raw, sendp, get_if_list, get_if_hwaddr

def pick_iface():
    for i in get_if_list():
        if "eth0" in i: return i
    raise SystemExit("no eth0-like iface")

def main():
    ap = argparse.ArgumentParser(description="Task3 sender: per-flow seq in payload[0:4]")
    ap.add_argument("--dst-ip", required=True)
    ap.add_argument("--dst-mac", required=True)   # MAC of S1 facing h1
    ap.add_argument("--flows", type=int, default=1)
    ap.add_argument("--pkts-per-flow", type=int, default=5000)
    ap.add_argument("--pps", type=float, default=0)
    ap.add_argument("--sizes", default="256", help="payload sizes (comma, first 4 bytes used for seq)")
    ap.add_argument("--proto", choices=["tcp","udp","mix"], default="tcp")
    ap.add_argument("--sport-base", type=int, default=49152)
    ap.add_argument("--dport-base", type=int, default=1234)
    args = ap.parse_args()

    iface = pick_iface()
    src_mac = get_if_hwaddr(iface)
    dst_ip = socket.gethostbyname(args.dst_ip)
    sizes = [max(4, int(x)) for x in args.sizes.split(",") if x.strip()]
    gap = (1.0/args.pps) if args.pps and args.pps > 0 else 0.0

    # 每個 flow 的序號
    next_seq = defaultdict(int)

    def pick_proto():
        if args.proto == "tcp": return TCP
        if args.proto == "udp": return UDP
        return TCP if random.random() < 0.5 else UDP

    flows = []
    for f in range(args.flows):
        sport = args.sport_base + f
        dport = args.dport_base + (f % 1000)
        L4 = pick_proto()
        flows.append((sport, dport, L4))

    total_pkts = total_bytes = 0
    for (sport, dport, L4) in flows:
        for _ in range(args.pkts_per_flow):
            seq = next_seq[(sport, dport, L4.__name__)]
            next_seq[(sport, dport, L4.__name__)] += 1

            payload_len = random.choice(sizes)
            payload = struct.pack("!I", seq) + os.urandom(max(0, payload_len - 4))
            l4 = L4(sport=sport, dport=dport)
            if L4 is TCP: l4.flags = "PA"
            pkt = Ether(src=src_mac, dst=args.dst_mac) / IP(dst=dst_ip) / l4 / Raw(payload)
            sendp(pkt, iface=iface, verbose=False)
            total_pkts += 1
            total_bytes += len(bytes(pkt))
            if gap > 0: time.sleep(gap)

    print(f"[sender] done. flows={args.flows} pkts/flow={args.pkts-per_flow if hasattr(args,'pkts-per-flow') else 'N/A'}")
    print(f"[sender] total_pkts={total_pkts}, total_bytes(L2)={total_bytes}")

if __name__ == "__main__":
    main()

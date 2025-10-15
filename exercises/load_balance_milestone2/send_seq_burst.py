#!/usr/bin/env python3
# send_flowlets.py — Task3/Flowlet sender (Scapy)
import argparse, os, random, socket, struct, sys, time
from collections import defaultdict
from scapy.all import Ether, IP, TCP, UDP, Raw, sendp, get_if_list, get_if_hwaddr

def pick_iface():
    for i in get_if_list():
        if "eth0" in i: return i
    raise SystemExit("no eth0-like iface")

def main():
    ap = argparse.ArgumentParser(description="Flowlet sender: payload[0:4]=per-flow seq")
    ap.add_argument("--dst-ip", required=True)
    ap.add_argument("--dst-mac", required=True)   # MAC of S1 facing h1
    ap.add_argument("--flows", type=int, default=1)
    ap.add_argument("--burst-size", type=int, default=2000, help="#pkts per flowlet")
    ap.add_argument("--bursts", type=int, default=5, help="#flowlets per flow")
    ap.add_argument("--gap-ms", type=float, default=25.0, help="sleep between flowlets")
    ap.add_argument("--pps", type=float, default=0, help="rate limit inside a burst (0=unlimited)")
    ap.add_argument("--sizes", default="256", help="payload sizes (comma, first 4 bytes used for seq)")
    ap.add_argument("--proto", choices=["tcp","udp","mix"], default="udp")
    ap.add_argument("--sport-base", type=int, default=49152)
    ap.add_argument("--dport-base", type=int, default=1234)
    args = ap.parse_args()

    iface = pick_iface()
    src_mac = get_if_hwaddr(iface)
    dst_ip = socket.gethostbyname(args.dst_ip)
    sizes = [max(4, int(x)) for x in args.sizes.split(",") if x.strip()]
    gap_pkt = (1.0/args.pps) if args.pps and args.pps > 0 else 0.0
    gap_flowlet = max(0.0, args.gap_ms/1000.0)

    # 每個 flow 的序號
    next_seq = defaultdict(int)

    def pick_proto():
        if args.proto == "tcp": return TCP
        if args.proto == "udp": return UDP
        return TCP if random.random() < 0.5 else UDP

    # 準備 flow 五元組
    flows = []
    for f in range(args.flows):
        sport = args.sport_base + f
        dport = args.dport_base + (f % 1000)
        L4 = pick_proto()
        flows.append((sport, dport, L4))

    total_pkts = total_bytes = 0
    print(f"[sender] flows={args.flows}, bursts={args.bursts}, burst_size={args.burst_size}, gap_ms={args.gap_ms}")
    for (sport, dport, L4) in flows:
        for b in range(args.bursts):
            for _ in range(args.burst_size):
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
                if gap_pkt > 0: time.sleep(gap_pkt)
            if b != args.bursts - 1 and gap_flowlet > 0:
                time.sleep(gap_flowlet)  # ★ 製造 flowlet 間隔（Note 6）

    print(f"[sender] done. total_pkts={total_pkts}, total_bytes(L2)={total_bytes}")

if __name__ == "__main__":
    main()

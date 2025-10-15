#!/usr/bin/env python3
# Milestone 2 / Task 1: baseline -> send -> after -> report
import argparse, os, random, socket, struct, sys, time
from scapy.all import (
    Ether, IP, TCP, UDP, Raw, AsyncSniffer, sendp,
    get_if_list, get_if_hwaddr
)

ET_QUERY = 0x88B5

def pick_iface():
    for i in get_if_list():
        if "eth0" in i:
            return i
    raise SystemExit("Cannot find eth0-like interface")

def query_port_bytes(dst_mac: str, port: int, timeout: float = 1.0) -> int | None:
    iface = pick_iface()
    src = get_if_hwaddr(iface)
    bpf = f"(ether dst {src}) and not (ether src {src}) and ether proto 0x88b5"
    sn = AsyncSniffer(iface=iface, filter=bpf, store=True)
    sn.start(); time.sleep(0.05)
    payload = bytes([port & 0xff, 0, 0, 0]) + (0).to_bytes(8, "big")
    req = Ether(src=src, dst=dst_mac, type=ET_QUERY)/payload
    sendp(req, iface=iface, verbose=False)
    sn.join(timeout=timeout)
    pkts = sn.stop()
    if not pkts: return None
    raw = bytes(pkts[0].payload)
    if len(raw) < 12: return None
    if raw[0] != (port & 0xff): return None
    return struct.unpack(">Q", raw[4:12])[0]

def send_many_flows(dst_ip: str, dst_mac: str, count: int, dport_base: int,
                    rand_sport: bool, rand_dport: bool, pps: float, payload_len: int,
                    proto_mode: str) -> tuple[int,int]:
    iface = pick_iface()
    src_mac = get_if_hwaddr(iface)
    gap = (1.0/pps) if pps and pps > 0 else 0.0
    total_pkts = 0
    total_bytes = 0

    def pick_proto():
        if proto_mode == "tcp": return TCP
        if proto_mode == "udp": return UDP
        return TCP if (random.random() < 0.5) else UDP

    for i in range(count):
        if i % 100 == 0 and i > 0:
            print(f"[send] {i}/{count} pkts...")
        sport = random.randint(49152, 65535) if rand_sport else (49152 + i) % 65535
        if sport < 1024:
            sport = 49152 + (sport % (65535 - 49152))
        dport = (dport_base + (i if rand_dport else 0)) % 65535
        if dport < 1024:
            dport = 10000 + (dport % (65535 - 10000))

        payload = Raw(os.urandom(max(1, payload_len)))
        L4 = pick_proto()
        l4 = L4(sport=sport, dport=dport)
        if L4 is TCP:
            l4.flags = "PA"

        pkt = Ether(src=src_mac, dst=dst_mac) / IP(dst=dst_ip) / l4 / payload
        sendp(pkt, iface=iface, verbose=False)
        total_pkts += 1
        total_bytes += len(bytes(pkt))
        if gap > 0:
            time.sleep(gap)

    return total_pkts, total_bytes

def main():
    ap = argparse.ArgumentParser(description="Milestone 2 / Task 1 one-click script")
    ap.add_argument("--dst-ip", required=True, help="Receiver IP (h2), e.g., 10.0.0.2")
    ap.add_argument("--dst-mac", required=True, help="S1-facing MAC, e.g., 08:00:00:00:01:00")
    ap.add_argument("--upper-port", type=int, default=2, help="S1 egress port for upper path")
    ap.add_argument("--lower-port", type=int, default=3, help="S1 egress port for lower path")
    ap.add_argument("--count", type=int, default=20000, help="#packets to send")
    ap.add_argument("--dport-base", type=int, default=1234, help="base TCP/UDP dest port")
    ap.add_argument("--pps", type=float, default=0, help="rate limit in packets/sec (0 = no delay)")
    ap.add_argument("--payload", type=int, default=200, help="payload bytes per packet")
    ap.add_argument("--no-rand-sport", action="store_true", help="disable random source port")
    ap.add_argument("--rand-dport", action="store_true", help="enable random/varied dest port")
    ap.add_argument("--proto", choices=["tcp","udp","mix"], default="tcp", help="L4 protocol")
    ap.add_argument("--timeout", type=float, default=1.5, help="query reply timeout (sec)")
    args = ap.parse_args()

    try:
        dst_ip = socket.gethostbyname(args.dst_ip)
    except Exception as e:
        print("DNS/parse error for --dst-ip:", e); sys.exit(1)

    print("=== Milestone 2 / Task 1 ===")
    print(f"h1 -> {dst_ip}, S1 dst-mac={args.dst_mac}")
    print(f"upper_port={args.upper_port}, lower_port={args.lower_port}")
    print(f"send: count={args.count}, pps={args.pps}, payload={args.payload}, proto={args.proto}, "
          f"rand_sport={not args.no_rand_sport}, rand_dport={args.rand_dport}")

    up0 = query_port_bytes(args.dst_mac, args.upper_port, args.timeout)
    lo0 = query_port_bytes(args.dst_mac, args.lower_port, args.timeout)
    if up0 is None or lo0 is None:
        print("[!] Failed to read baseline counters. Check query handler or increase --timeout."); sys.exit(2)
    print(f"[baseline] upper={up0} bytes, lower={lo0} bytes")

    t0 = time.time()
    pkts, sent_bytes = send_many_flows(
        dst_ip=dst_ip,
        dst_mac=args.dst_mac,
        count=args.count,
        dport_base=args.dport_base,
        rand_sport=(not args.no_rand_sport),
        rand_dport=args.rand_dport,
        pps=args.pps,
        payload_len=args.payload,
        proto_mode=args.proto
    )
    dur = time.time() - t0
    print(f"[sender] done: total_pkts={pkts}, total_bytes(L2)={sent_bytes}, duration={dur:.3f}s")

    up1 = query_port_bytes(args.dst_mac, args.upper_port, args.timeout)
    lo1 = query_port_bytes(args.dst_mac, args.lower_port, args.timeout)
    if up1 is None or lo1 is None:
        print("[!] Failed to read after counters."); sys.exit(3)
    print(f"[after]    upper={up1} bytes, lower={lo1} bytes")

    upper = max(0, up1 - up0)
    lower = max(0, lo1 - lo0)
    total_paths = upper + lower
    ru = (upper / total_paths * 100.0) if total_paths else 0.0
    rl = (lower / total_paths * 100.0) if total_paths else 0.0

    print("\n=== Report (Task 1) ===")
    print(f"TotalSentBytes (sender, L2 approx): {sent_bytes}")
    print(f"UpperBytes (delta on port {args.upper_port}): {upper}")
    print(f"LowerBytes (delta on port {args.lower_port}): {lower}")
    print(f"Upper/Lower ratio: {ru:.2f}% / {rl:.2f}%")
    if total_paths and sent_bytes:
        diff = abs(total_paths - sent_bytes)
        pct = diff / sent_bytes * 100.0
        print(f"Sanity: |(Upper+Lower) - TotalSent| = {diff} bytes (~{pct:.2f}%)")
    print("========================")

if __name__ == "__main__":
    main()

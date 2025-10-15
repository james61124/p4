#!/usr/bin/env python3
# Run Task1/Task2: baseline -> send -> after -> report
import argparse, os, random, socket, struct, subprocess, sys, time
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

# ---------- simple_switch_CLI helpers (run from host only!) ----------
def run_cli(thrift_port: int, lines: list[str]) -> str:
    cmd = ["simple_switch_CLI", "--thrift-port", str(thrift_port)]
    proc = subprocess.run(
        cmd, input="\n".join(lines + [""]), text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    if proc.returncode != 0:
        print(proc.stdout)
        raise SystemExit("simple_switch_CLI failed")
    return proc.stdout

def switch_mode(thrift_port: int, mode: str, dst_prefix: str, ecmp_base: int, ecmp_count: int):
    action = "set_ecmp_select" if mode == "per-flow" else "set_ecmp_select_pp"
    out = run_cli(thrift_port, [
        "table_clear ecmp_group",
        f"table_add ecmp_group {action} {dst_prefix} => {ecmp_base} {ecmp_count}",
        "table_dump ecmp_group"
    ])
    print("[ecmp_group configured]\n" + out)

# -------------------- query S1 (data-plane packet) -------------------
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
    if len(raw) < 12 or raw[0] != (port & 0xff): return None
    return struct.unpack(">Q", raw[4:12])[0]

# ----------------------------- sender -------------------------------
def send_many(dst_ip: str, dst_mac: str, count: int, dport_base: int,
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
        return TCP if random.random() < 0.5 else UDP

    for i in range(count):
        if i and (i % 100 == 0):
            print(f"[send] {i}/{count} pkts...")
        sport = random.randint(49152, 65535) if rand_sport else 49152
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

# ------------------------------- main -------------------------------
def main():
    ap = argparse.ArgumentParser(description="ECMP experiment runner (Task1/Task2)")
    ap.add_argument("--mode", choices=["per-flow","per-packet"], required=True)
    ap.add_argument("--no-cli", action="store_true",
                    help="skip simple_switch_CLI (use this when running INSIDE h1)")
    ap.add_argument("--thrift-port", type=int, default=9090)
    ap.add_argument("--dst-prefix", default="10.0.2.2/32")
    ap.add_argument("--ecmp-base", type=int, default=0)
    ap.add_argument("--ecmp-count", type=int, default=2)

    ap.add_argument("--dst-ip", required=True)
    ap.add_argument("--dst-mac", required=True)
    ap.add_argument("--upper-port", type=int, default=2)
    ap.add_argument("--lower-port", type=int, default=3)

    ap.add_argument("--count", type=int, default=20000)
    ap.add_argument("--dport-base", type=int, default=1234)
    ap.add_argument("--pps", type=float, default=0)
    ap.add_argument("--payload", type=int, default=200)
    ap.add_argument("--proto", choices=["tcp","udp","mix"], default="tcp")
    ap.add_argument("--no-rand-sport", action="store_true")
    ap.add_argument("--rand-dport", action="store_true")
    ap.add_argument("--timeout", type=float, default=1.5)

    args = ap.parse_args()

    # 1) (optional) switch mode via CLI
    if not args.no_cli:
        print(f"[*] Switching ECMP mode to: {args.mode}")
        switch_mode(args.thrift_port, args.mode, args.dst_prefix, args.ecmp_base, args.ecmp_count)
    else:
        print(f"[*] Skipping CLI (mode should already be set to {args.mode})")

    # 2) resolve dst
    try:
        dst_ip = socket.gethostbyname(args.dst_ip)
    except Exception as e:
        print("DNS/parse error for --dst-ip:", e); sys.exit(1)

    print("=== Experiment params ===")
    print(f"dst_ip={dst_ip}, s1-mac={args.dst_mac}")
    print(f"upper_port={args.upper_port}, lower_port={args.lower_port}")
    print(f"send: count={args.count}, pps={args.pps}, payload={args.payload}, "
          f"proto={args.proto}, rand_sport={not args.no_rand_sport}, rand_dport={args.rand_dport}")
    print("=========================")

    # 3) baseline
    up0 = query_port_bytes(args.dst_mac, args.upper_port, args.timeout)
    lo0 = query_port_bytes(args.dst_mac, args.lower_port, args.timeout)
    if up0 is None or lo0 is None:
        print("[!] Failed to read baseline counters."); sys.exit(2)
    print(f"[baseline] upper={up0} bytes, lower={lo0} bytes")

    # 4) send
    t0 = time.time()
    pkts, sent_bytes = send_many(
        dst_ip=dst_ip, dst_mac=args.dst_mac, count=args.count,
        dport_base=args.dport_base, rand_sport=(not args.no_rand_sport),
        rand_dport=args.rand_dport, pps=args.pps, payload_len=args.payload,
        proto_mode=args.proto
    )
    dur = time.time() - t0
    print(f"[sender] done: total_pkts={pkts}, total_bytes(L2)={sent_bytes}, duration={dur:.3f}s")

    # 5) after
    up1 = query_port_bytes(args.dst_mac, args.upper_port, args.timeout)
    lo1 = query_port_bytes(args.dst_mac, args.lower_port, args.timeout)
    if up1 is None or lo1 is None:
        print("[!] Failed to read after counters."); sys.exit(3)
    print(f"[after]    upper={up1} bytes, lower={lo1} bytes")

    # 6) report
    upper = max(0, up1 - up0)
    lower = max(0, lo1 - lo0)
    total_paths = upper + lower
    ru = (upper / total_paths * 100.0) if total_paths else 0.0
    rl = (lower / total_paths * 100.0) if total_paths else 0.0

    print("\n=== Report ===")
    print(f"Mode: {args.mode}")
    print(f"TotalSentBytes (sender, L2 approx): {sent_bytes}")
    print(f"UpperBytes (delta on port {args.upper_port}): {upper}")
    print(f"LowerBytes (delta on port {args.lower_port}): {lower}")
    print(f"Upper/Lower ratio: {ru:.2f}% / {rl:.2f}%")
    if total_paths and sent_bytes:
        diff = abs(total_paths - sent_bytes)
        pct = diff / sent_bytes * 100.0
        print(f"Sanity: |(Upper+Lower) - TotalSent| = {diff} bytes (~{pct:.2f}%)")
    print("==============")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
from scapy.all import Ether, sendp, sniff, get_if_list, get_if_hwaddr, AsyncSniffer
import argparse, struct, time
ET_QUERY = 0x88B5

def get_if():
    if "eth0" in get_if_list():
        return "eth0"
    candidates = [i for i in get_if_list() if i.endswith("eth0")]
    if candidates:
        return candidates[0]
    raise SystemExit(f"no usable eth0-like interface; found: {get_if_list()}")

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, required=True)
ap.add_argument("--dst-mac", required=True)  # switch-facing MAC
ap.add_argument("--timeout", type=float, default=1.0)
args = ap.parse_args()

iface = get_if()
src   = get_if_hwaddr(iface)

BPF = (
    f"(ether dst {src}) and not (ether src {src}) and "
    "((ether proto 0x88b5) or (vlan and ether proto 0x88b5))"
)
sniffer = AsyncSniffer(iface=iface, filter=BPF, store=True)
sniffer.start()
time.sleep(0.05)

payload = bytes([args.port & 0xff, 0, 0, 0]) + (0).to_bytes(8, "big")
req = Ether(src=src, dst=args.dst_mac, type=ET_QUERY)/payload
sendp(req, iface=iface, verbose=False)

def is_reply(pkt):
    if not pkt.haslayer(Ether):

        return False
    et = pkt[Dot1Q].type if pkt.haslayer(Dot1Q) else pkt[Ether].type
    return et == ET_QUERY

sniffer.join(timeout=args.timeout)
pkts = sniffer.stop()

if not pkts:
    print("no reply captured (try increasing --timeout)")
else:
    raw = bytes(pkts[0].payload)
    if len(raw) >= 12:
        value = struct.unpack(">Q", raw[4:12])[0]
        port_id = raw[0]
        print(f"port {port_id} = {value} bytes")
    else:
        print("reply too short:", raw.hex())
#!/usr/bin/env python3
# recv_inversions.py — Task3 receiver (per-flow inversions)
from scapy.all import sniff, IP, TCP, UDP, Raw, get_if_list
from collections import defaultdict
import argparse, struct, time

def pick_iface():
    for i in get_if_list():
        if "eth0" in i: return i
    raise SystemExit("no eth0-like iface")

def inv_count(arr):
    # merge sort counting inversions
    def ms(a):
        n=len(a)
        if n<=1: return a,0
        m=n//2
        L,iL=ms(a[:m]); R,iR=ms(a[m:])
        i=j=0; merged=[]; inv=iL+iR
        while i<len(L) and j<len(R):
            if L[i] <= R[j]:
                merged.append(L[i]); i+=1
            else:
                merged.append(R[j]); j+=1
                inv += len(L)-i
        merged.extend(L[i:]); merged.extend(R[j:])
        return merged,inv
    return ms(arr)[1]

def main():
    ap = argparse.ArgumentParser(description="Receive and compute per-flow inversions")
    ap.add_argument("--duration", type=int, default=25, help="sniff seconds")
    args = ap.parse_args()

    iface = pick_iface()
    flows = defaultdict(list)
    bytes_total = 0

    def key(pkt):
        ip = pkt[IP]
        if TCP in pkt:
            l4 = pkt[TCP]; proto=6
        elif UDP in pkt:
            l4 = pkt[UDP]; proto=17
        else:
            return None
        return (ip.src, ip.dst, l4.sport, l4.dport, proto)

    def handle(pkt):
        nonlocal bytes_total
        if IP not in pkt: return
        k = key(pkt)
        if not k: return
        if Raw in pkt and len(pkt[Raw].load) >= 4:
            seq = struct.unpack("!I", bytes(pkt[Raw].load)[:4])[0]
            flows[k].append(seq)
        bytes_total += len(bytes(pkt))

    print(f"[receiver] sniffing on {iface} for {args.duration}s ...")
    sniff(iface=iface, store=False, prn=handle, timeout=args.duration)
    print("[receiver] done.")

    print("\n=== Out-of-order per flow ===")
    for k, seqs in flows.items():
        inv = inv_count(seqs)
        n = len(seqs)
        max_inv = n*(n-1)//2
        ratio = (inv / max_inv * 100.0) if max_inv else 0.0
        print(f"flow {k}: packets={n}, inversions={inv}, inversions/max={ratio:.3f}%")
    print(f"\nTotal bytes received (L2≈): {bytes_total}")

if __name__ == "__main__":
    main()

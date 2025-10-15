#!/usr/bin/env python3
from scapy.all import sniff, IP, TCP, UDP, Raw
from collections import defaultdict
import argparse, struct, time

def flow_key(pkt):
    if IP not in pkt: return None
    ip = pkt[IP]
    if TCP in pkt:
        l4 = pkt[TCP]; proto = 6
    elif UDP in pkt:
        l4 = pkt[UDP]; proto = 17
    else:
        return None
    return (ip.src, ip.dst, l4.sport, l4.dport, proto)

def inversions(arr):
    # O(n log n) merge-sort
    def ms(a):
        n=len(a)
        if n<=1: return a,0
        m=n//2
        L,iL = ms(a[:m]); R,iR = ms(a[m:])
        i=j=0; merged=[]; inv=iL+iR
        while i < len(L) and j < len(R):
            if L[i] <= R[j]:
                merged.append(L[i]); i+=1
            else:
                merged.append(R[j]); j+=1
                inv += len(L)-i
        merged.extend(L[i:]); merged.extend(R[j:])
        return merged, inv
    return ms(arr)[1]

def ooo_count(arr):
    # 次數：有多少位置 ai < prefix max（經驗上更直覺）
    mx = -1; c = 0
    for x in arr:
        if x < mx: c += 1
        if x > mx: mx = x
    return c

def main():
    ap = argparse.ArgumentParser(description="Task3 receiver: collect seq & compute reordering")
    ap.add_argument("--duration", type=float, default=15.0, help="sniff seconds")
    args = ap.parse_args()

    flows = defaultdict(list)
    byte_count = 0

    def handle(pkt):
        nonlocal byte_count
        k = flow_key(pkt)
        if not k: return
        byte_count += len(bytes(pkt))
        if Raw in pkt and len(pkt[Raw].load) >= 4:
            seq = struct.unpack("!I", pkt[Raw].load[:4])[0]
            flows[k].append(seq)

    print(f"[recv] sniffing for {args.duration}s ...")
    sniff(store=False, prn=handle, timeout=args.duration)

    print("\n=== Task3 Report (per flow) ===")
    for k, seqs in flows.items():
        n = len(seqs)
        inv = inversions(seqs)
        inv_max = n*(n-1)//2 if n>1 else 1
        inv_pct = (inv / inv_max * 100.0) if inv_max>0 else 0.0
        ooo = ooo_count(seqs)
        ooo_pct = (ooo / n * 100.0) if n>0 else 0.0
        print(f"flow {k}: packets={n}, inversions={inv} ({inv_pct:.2f}%), "
              f"out_of_order_pkts={ooo} ({ooo_pct:.2f}%)")
    print(f"total_bytes_received ~ {byte_count}")
    print("===============================")

if __name__ == "__main__":
    main()

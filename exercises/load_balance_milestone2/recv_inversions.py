#!/usr/bin/env python3
# recv_inversions.py — Capture on h2, compute per-flow reordering (inversions)
import argparse, time, struct, socket, collections, sys
from scapy.all import sniff, IP, TCP, UDP, Raw

def count_inversions(arr):
    # O(n log n) via merge sort
    def merge_count(a):
        n = len(a)
        if n < 2: return a[:], 0
        mid = n // 2
        L, cL = merge_count(a[:mid])
        R, cR = merge_count(a[mid:])
        i = j = inv = 0
        merged = []
        while i < len(L) and j < len(R):
            if L[i] <= R[j]:
                merged.append(L[i]); i += 1
            else:
                merged.append(R[j]); j += 1
                inv += (len(L) - i)
        merged.extend(L[i:]); merged.extend(R[j:])
        return merged, inv + cL + cR
    _, inv = merge_count(arr)
    return inv

def main():
    ap = argparse.ArgumentParser(description="Compute per-flow out-of-order via inversions")
    ap.add_argument("--duration", type=int, default=20, help="sniff seconds")
    ap.add_argument("--out-prefix", default="m2_task3", help="output filename prefix")
    ap.add_argument("--bpf", default="ip", help="BPF filter (optional)")
    ap.add_argument("--min-pkts", type=int, default=50, help="min packets per-flow to report")
    args = ap.parse_args()

    flows = collections.defaultdict(list)   # key -> list of seq
    total_pkts = 0

    def key_of(pkt):
        if not pkt.haslayer(IP): return None
        ip = pkt[IP]
        l4 = TCP if pkt.haslayer(TCP) else (UDP if pkt.haslayer(UDP) else None)
        if not l4 or not pkt.haslayer(l4): return None
        t = pkt[l4]
        return (ip.src, ip.dst, ip.proto, t.sport, t.dport)

    def on_pkt(pkt):
        nonlocal total_pkts
        k = key_of(pkt)
        if not k: return
        # 讀 payload 前 4 bytes 當序號
        if not pkt.haslayer(Raw): return
        raw = bytes(pkt[Raw].load)
        if len(raw) < 4: return
        seq = struct.unpack("!I", raw[:4])[0]
        flows[k].append(seq)
        total_pkts += 1

    print(f"[recv] sniffing {args.duration}s ...")
    sniff(store=False, prn=on_pkt, stop_filter=lambda p: False, timeout=args.duration, filter=args.bpf)
    print(f"[recv] done. captured={total_pkts} packets, flows={len(flows)}")

    rows = []
    for k, seqs in flows.items():
        n = len(seqs)
        if n < args.min_pkts: continue
        inv = count_inversions(seqs)
        # 也計算比較直觀的「到達時序低於 max_so_far 的包數」
        ooo = 0
        m = -1
        for s in seqs:
            if s < m: ooo += 1
            else: m = s
        inv_norm = inv / (n*(n-1)/2) if n > 1 else 0.0
        ooo_rate = ooo / n
        rows.append((k, n, inv, inv_norm, ooo, ooo_rate))

    # 排序：依 inversions 多到少
    rows.sort(key=lambda r: r[2], reverse=True)

    # 輸出 CSV
    csv_path = f"{args.out_prefix}_inversions.csv"
    with open(csv_path, "w") as f:
        f.write("src,dst,proto,sport,dport,packets,inversions,inv_norm,ooo_packets,ooo_rate\n")
        for (src,dst,proto,sport,dport), n, inv, inv_norm, ooo, ooo_rate in rows:
            f.write(f"{src},{dst},{proto},{sport},{dport},{n},{inv},{inv_norm:.6f},{ooo},{ooo_rate:.6f}\n")
    print("[WRITE]", csv_path)

    # 簡易 SVG 表（免 matplotlib）
    svg_path = f"{args.out_prefix}_inversions_table.svg"
    def svg_table(rows):
        head = ["Flow (src:sp → dst:dp)", "pkts", "inversions", "inv_norm", "ooo_pkts", "ooo_rate"]
        col_w = [300, 60, 100, 100, 90, 90]; row_h = 24; margin = 16
        W = sum(col_w)+margin*2; H = (len(rows)+1)*row_h + margin*2
        def cx(c): return margin + sum(col_w[:c])
        def cy(r): return margin + r*row_h
        out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}">']
        out.append(f'<rect x="0" y="0" width="{W}" height="{H}" fill="white"/>')
        # header
        for c, t in enumerate(head):
            x, y = cx(c), cy(0)
            out += [f'<rect x="{x}" y="{y}" width="{col_w[c]}" height="{row_h}" fill="#f2f2f2" stroke="#ddd"/>',
                    f'<text x="{x+6}" y="{y+16}" font-family="monospace" font-size="11">{t}</text>']
        # rows (cap at 30 for image)
        for r, row in enumerate(rows[:30], start=1):
            (src,dst,proto,sport,dport), n, inv, inv_norm, ooo, ooo_rate = row
            vals = [f"{src}:{sport} → {dst}:{dport}", str(n), str(inv),
                    f"{inv_norm:.4f}", str(ooo), f"{ooo_rate:.4f}"]
            for c, t in enumerate(vals):
                x, y = cx(c), cy(r); fill = "#fff" if r%2 else "#fbfbfb"
                out += [f'<rect x="{x}" y="{y}" width="{col_w[c]}" height="{row_h}" fill="{fill}" stroke="#eee"/>',
                        f'<text x="{x+6}" y="{y+16}" font-family="monospace" font-size="11">{t}</text>']
        out.append("</svg>")
        return "\n".join(out)
    with open(svg_path, "w") as f:
        f.write(svg_table(rows))
    print("[WRITE]", svg_path)

if __name__ == "__main__":
    main()

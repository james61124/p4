#!/usr/bin/env python3

import argparse, subprocess, sys, re, statistics, json
from datetime import datetime
from shutil import which

# ---------- parse helpers ----------
LINE_UPPER = re.compile(r"UpperBytes .*?:\s*(\d+)")
LINE_LOWER = re.compile(r"LowerBytes .*?:\s*(\d+)")
LINE_SENT  = re.compile(r"TotalSentBytes .*?:\s*(\d+)")
LINE_MODE  = re.compile(r"Mode:\s*(.+)")

def run_once(run_exp, common_args):
    cmd = [sys.executable, run_exp] + common_args
    print("[RUN]", " ".join(cmd))
    out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if out.returncode != 0:
        print(out.stdout)
        raise SystemExit("run_experiment.py failed")
    txt = out.stdout
    sent  = int(LINE_SENT.search(txt).group(1))
    upper = int(LINE_UPPER.search(txt).group(1))
    lower = int(LINE_LOWER.search(txt).group(1))
    mode_m = LINE_MODE.search(txt)
    mode = mode_m.group(1).strip() if mode_m else "unknown"
    return {"sent": sent, "upper": upper, "lower": lower, "mode": mode, "raw": txt}

def percent(u, l):
    tot = u + l
    return (0.0, 0.0) if tot == 0 else (100.0*u/tot, 100.0*l/tot)

def mean_std(vals):
    if not vals: return (0.0, 0.0)
    if len(vals) == 1: return (vals[0], 0.0)
    return (statistics.mean(vals), statistics.pstdev(vals))

# ---------- plotting (auto-detect matplotlib, else SVG fallback) ----------
def _save_svg(svg_str: str, out_path: str):
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(svg_str)

def plot_table_svg(rows, out_path):
    cols = ["Scenario","Payload","Count","Repeats","Upper% (avg±sd)","Lower% (avg±sd)"]
    col_w = [190, 90, 90, 90, 190, 190]
    row_h = 28
    margin = 18
    W = sum(col_w) + margin*2
    H = (len(rows)+1)*row_h + margin*2

    def cell_x(c): return margin + sum(col_w[:c])
    def cell_y(r): return margin + r*row_h

    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}">']
    svg.append(f'<rect x="0" y="0" width="{W}" height="{H}" fill="white"/>')

    # header
    for c, text in enumerate(cols):
        x = cell_x(c); y = cell_y(0)
        svg.append(f'<rect x="{x}" y="{y}" width="{col_w[c]}" height="{row_h}" fill="#f2f2f2" stroke="#cccccc"/>')
        svg.append(f'<text x="{x+6}" y="{y+18}" font-family="monospace" font-size="12" fill="#333">{text}</text>')

    # rows
    for r, row in enumerate(rows, start=1):
        for c, text in enumerate(row):
            x = cell_x(c); y = cell_y(r)
            fill = "#ffffff" if r % 2 else "#fbfbfb"
            svg.append(f'<rect x="{x}" y="{y}" width="{col_w[c]}" height="{row_h}" fill="{fill}" stroke="#eeeeee"/>')
            svg.append(f'<text x="{x+6}" y="{y+18}" font-family="monospace" font-size="12" fill="#222">{text}</text>')

    svg.append('</svg>')
    if not out_path.endswith(".svg"):
        out_path = out_path.rsplit(".", 1)[0] + ".svg"
    _save_svg("\n".join(svg), out_path)
    print("[WRITE]", out_path)

def plot_outputs(rows, items, out_prefix):
    # Try matplotlib
    try:
        import matplotlib.pyplot as plt
        # Table
        fig, ax = plt.subplots(figsize=(10.5, 0.65*len(rows)+1))
        ax.axis('off')
        collabels = ["Scenario","Payload","Count","Repeats","Upper% (avg±sd)","Lower% (avg±sd)"]
        table = ax.table(cellText=rows, colLabels=collabels, loc='center')
        table.auto_set_font_size(False)
        table.set_fontsize(10)
        table.scale(1, 1.4)
        plt.tight_layout()
        tab_path = f"{out_prefix}_summary_table.png"
        fig.savefig(tab_path, dpi=160)
        plt.close(fig)
        print("[WRITE]", tab_path)

        # Stacked percent bar
        labels = [it["label"] for it in items]
        upper  = [it["upper_avg"] for it in items]
        lower  = [it["lower_avg"] for it in items]
        x = range(len(labels))
        fig, ax = plt.subplots(figsize=(11.5, 4.6))
        ax.bar(x, upper, 0.6, label='Upper %')
        ax.bar(x, lower, 0.6, bottom=upper, label='Lower %')
        ax.set_ylabel('Percentage of bytes')
        ax.set_title('M2 Task1 — Upper/Lower byte split (per-flow ECMP)')
        ax.set_xticks(list(x))
        ax.set_xticklabels(labels, rotation=18)
        ax.set_ylim(0, 100)
        ax.legend(loc='upper right')
        plt.tight_layout()
        bar_path = f"{out_prefix}_bar_percent.png"
        fig.savefig(bar_path, dpi=160)
        plt.close(fig)
        print("[WRITE]", bar_path)
    except Exception as _:
        # Fallback SVG
        tab_path = f"{out_prefix}_summary_table.svg"
        plot_table_svg(rows, tab_path)

# ---------- main suite ----------
def main():
    ap = argparse.ArgumentParser(description="Run M2-Task1 suite (with Elephant vs Mice) and export images")
    ap.add_argument("--mode", choices=["per-flow","per-packet"], default="per-packet")
    ap.add_argument("--run-exp", default="run_experiment.py", help="path to run_experiment.py")
    ap.add_argument("--dst-ip", required=True)
    ap.add_argument("--dst-mac", required=True)
    ap.add_argument("--upper-port", type=int, default=2)
    ap.add_argument("--lower-port", type=int, default=3)
    ap.add_argument("--out-prefix", default="m2_task1")
    ap.add_argument("--repeats", type=int, default=3, help="trials per condition")
    args = ap.parse_args()

    base = [
        "--mode", args.mode, "--no-cli",
        "--dst-ip", args.dst_ip,
        "--dst-mac", args.dst_mac,
        "--upper-port", str(args.upper_port),
        "--lower-port", str(args.lower_port),
        "--pps","0","--proto","tcp"
    ]

    suite = [
        {"scenario":"A-many-equal",   "payload":256,  "count":2000, "rand_dport":True,  "single_flow":False},
        {"scenario":"B-few",          "payload":256,  "count":400,  "rand_dport":False, "single_flow":False},
        {"scenario":"C1-elephant-1f", "payload":1200, "count":2000, "rand_dport":False, "single_flow":True},
        {"scenario":"C2-mice-manyf",  "payload":64,   "count":2000, "rand_dport":True,  "single_flow":False},
    ]

    results = []
    for cond in suite:
        upper_pct_runs, lower_pct_runs = [], []
        for r in range(args.repeats):
            common = base + ["--payload", str(cond["payload"]), "--count", str(cond["count"])]
            if cond["rand_dport"]:
                common += ["--rand-dport"]
            if cond["single_flow"]:
                common += ["--no-rand-sport"]

            res = run_once(args.run_exp, common)
            up = res["upper"]; lo = res["lower"]
            up_pct, lo_pct = percent(up, lo)
            upper_pct_runs.append(up_pct); lower_pct_runs.append(lo_pct)
            results.append({
                "scenario": cond["scenario"],
                "payload": cond["payload"],
                "count": cond["count"],
                "repeat": r+1,
                "sent": res["sent"], "upper": up, "lower": lo,
                "upper_pct": up_pct, "lower_pct": lo_pct
            })
            print(f"[{cond['scenario']} r{r+1}] Upper%={up_pct:.2f}, Lower%={lo_pct:.2f}")

        cond["upper_avg"], cond["upper_sd"] = mean_std(upper_pct_runs)
        cond["lower_avg"], cond["lower_sd"] = mean_std(lower_pct_runs)

    csv_path = f"{args.out_prefix}.csv"
    with open(csv_path, "w") as f:
        f.write("scenario,payload,count,repeat,total_sent,upper,lower,upper_pct,lower_pct\n")
        for r in results:
            f.write(f"{r['scenario']},{r['payload']},{r['count']},{r['repeat']},"
                    f"{r['sent']},{r['upper']},{r['lower']},{r['upper_pct']:.3f},{r['lower_pct']:.3f}\n")
    print("[WRITE]", csv_path)

    json_path = f"{args.out_prefix}.json"
    meta = {"dst_ip":args.dst_ip, "dst_mac":args.dst_mac,
            "upper_port":args.upper_port, "lower_port":args.lower_port,
            "timestamp":datetime.now().isoformat()}
    with open(json_path, "w") as f:
        json.dump({"meta":meta, "results":results}, f, indent=2)
    print("[WRITE]", json_path)

    rows = []
    items = []
    order = ["A-many-equal","B-few","C1-elephant-1f","C2-mice-manyf"]
    for cond in suite:
        if cond["scenario"] not in order:
            order.append(cond["scenario"])

    for name in order:
        c = next(x for x in suite if x["scenario"] == name)
        rows.append([
            c["scenario"], f"{c['payload']} B", str(c["count"]), str(args.repeats),
            f"{c['upper_avg']:.2f}±{c['upper_sd']:.2f}",
            f"{c['lower_avg']:.2f}±{c['lower_sd']:.2f}",
        ])
        items.append({
            "label": f"{c['scenario']}({c['payload']})",
            "upper_avg": c["upper_avg"],
            "lower_avg": c["lower_avg"],
        })

    plot_outputs(rows, items, args.out_prefix)
    print("Done.")

if __name__ == "__main__":
    main()

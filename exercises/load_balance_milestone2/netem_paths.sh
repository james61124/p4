#!/usr/bin/env bash
# netem_paths.sh — manage per-path delays on s1 (host namespace)
# Defaults: upper path = s1-eth2, lower path = s1-eth3
set -euo pipefail

DEV_UP=${DEV_UP:-s1-eth2}
DEV_DN=${DEV_DN:-s1-eth3}

need_root() { if [[ $EUID -ne 0 ]]; then echo "[!] run with sudo/root"; exit 1; fi; }

usage() {
  cat <<EOF
Usage:
  $0 preset S0               # equal delay (5ms/5ms)
  $0 preset S1               # 5ms vs 25ms
  $0 preset S2               # 5ms vs 45ms 10ms 30% (jitter on lower)
  $0 set --up "<expr>" --dn "<expr>"
                             # custom, e.g. --up "5ms" --dn "45ms 10ms 30%"
  $0 show                    # show current qdiscs on \$DEV_UP / \$DEV_DN
  $0 clear                   # remove qdiscs on both paths

Notes:
- You can override device names via env: DEV_UP=..., DEV_DN=...
- <expr> follows 'tc netem delay' syntax: "delay [jitter [correlation]]"
  Examples: "5ms", "25ms", "45ms 10ms 30%"
EOF
}

cmd_show() {
  echo "== $DEV_UP =="
  tc -s qdisc show dev "$DEV_UP" || true
  echo "== $DEV_DN =="
  tc -s qdisc show dev "$DEV_DN" || true
}

cmd_clear() {
  need_root
  tc qdisc del dev "$DEV_UP" root 2>/dev/null || true
  tc qdisc del dev "$DEV_DN" root 2>/dev/null || true
  echo "[ok] cleared $DEV_UP and $DEV_DN"
}

apply_pair() {
  local up_expr="$1"; local dn_expr="$2"
  need_root
  tc qdisc replace dev "$DEV_UP" root netem delay $up_expr
  tc qdisc replace dev "$DEV_DN" root netem delay $dn_expr
  echo "[ok] $DEV_UP: delay $up_expr"
  echo "[ok] $DEV_DN: delay $dn_expr"
}

cmd_preset() {
  local which="${1:-}"
  case "$which" in
    S0) apply_pair "5ms" "5ms" ;;
    S1) apply_pair "5ms" "25ms" ;;
    S2) apply_pair "5ms" "45ms 10ms 30%" ;;
    *) echo "[!] unknown preset '$which'"; usage; exit 1 ;;
  esac
  cmd_show
}

cmd_set() {
  local up="" dn=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --up) up="$2"; shift 2 ;;
      --dn|--down) dn="$2"; shift 2 ;;
      *) echo "[!] unknown arg: $1"; usage; exit 1 ;;
    esac
  done
  [[ -z "$up" || -z "$dn" ]] && { echo "[!] --up and --dn are required"; usage; exit 1; }
  apply_pair "$up" "$dn"
  cmd_show
}

main() {
  local sub="${1:-}"; shift || true
  case "$sub" in
    preset) cmd_preset "$@" ;;
    set)    cmd_set "$@" ;;
    show)   cmd_show ;;
    clear)  cmd_clear ;;
    ""|-h|--help) usage ;;
    *) echo "[!] unknown command '$sub'"; usage; exit 1 ;;
  esac
}
main "$@"
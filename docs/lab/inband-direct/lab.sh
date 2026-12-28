#!/bin/bash
# 带内直连（In-band Direct）三节点模拟 NAT 实验
# 拓扑：labnode_a / labnode_b 分别在 labnat_a / labnat_b（cone 或 sym NAT）之后，
#       labnode_r 在 203.0.113.0/24 公网桥 labbr 上，作为中继 + 反射点。
# 用法：lab.sh up [cone|sym] [cone|sym] | start | stop | down | status | ping | watch
set -euo pipefail

ROOT=/root/lab
BIN=${BIN:-/root/talen/target/release/tlm}
BR=labbr
NS_NODES="labnode_a labnode_b labnode_r"
NS_NATS="labnat_a labnat_b"

connect_wan() { # ns ifn hv addr
  local ns=$1 ifn=$2 hv=$3 addr=$4
  ip link add "$hv" type veth peer name "${hv}_p"
  ip link set "${hv}_p" netns "$ns"
  ip -n "$ns" link set "${hv}_p" name "$ifn"
  ip -n "$ns" addr add "$addr" dev "$ifn"
  ip -n "$ns" link set "$ifn" up
  ip link set "$hv" master "$BR"
  ip link set "$hv" up
}

connect_lan() { # natns natif nodens nodeif natip nodeip
  local natns=$1 natif=$2 nodens=$3 nodeif=$4 natip=$5 nodeip=$6
  ip link add "$natif" type veth peer name "$nodeif"
  ip link set "$natif" netns "$natns"
  ip link set "$nodeif" netns "$nodens"
  ip -n "$natns" addr add "$natip/24" dev "$natif"
  ip -n "$natns" link set "$natif" up
  ip -n "$nodens" addr add "$nodeip/24" dev "$nodeif"
  ip -n "$nodens" link set "$nodeif" up
  ip -n "$nodens" route add default via "$natip"
}

setup_nat() { # ns wan lan cidr ext cli mode
  local ns=$1 wan=$2 lan=$3 cidr=$4 ext=$5 cli=$6 mode=$7
  ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$ns" iptables -P FORWARD DROP
  case "$mode" in
    cone)
      # full cone：出向端口保持，入向任意 UDP/TCP 都转给内网节点（port 不变）
      ip netns exec "$ns" iptables -t nat -A POSTROUTING -s "$cidr" -o "$wan" -j SNAT --to-source "$ext"
      ip netns exec "$ns" iptables -t nat -A PREROUTING -i "$wan" -p udp -j DNAT --to-destination "$cli"
      ip netns exec "$ns" iptables -t nat -A PREROUTING -i "$wan" -p tcp -j DNAT --to-destination "$cli"
      ip netns exec "$ns" iptables -A FORWARD -i "$lan" -o "$wan" -j ACCEPT
      ip netns exec "$ns" iptables -A FORWARD -i "$wan" -o "$lan" -j ACCEPT
      ;;
    sym)
      # 对称 NAT：每个目的新建映射并随机端口（UDP/TCP）；仅放行 ESTABLISHED/RELATED 回包
      ip netns exec "$ns" iptables -t nat -A POSTROUTING -p udp -s "$cidr" -o "$wan" \
        -j SNAT --to-source "$ext:40000-49999" --random
      ip netns exec "$ns" iptables -t nat -A POSTROUTING -p tcp -s "$cidr" -o "$wan" \
        -j SNAT --to-source "$ext:40000-49999" --random
      ip netns exec "$ns" iptables -A FORWARD -i "$lan" -o "$wan" -j ACCEPT
      ip netns exec "$ns" iptables -A FORWARD -i "$wan" -o "$lan" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
      ;;
    *)
      echo "unknown nat mode: $mode (use cone|sym)" >&2
      exit 2
      ;;
  esac
}

cleanup_net() {
  for ns in $NS_NODES $NS_NATS; do
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del "$BR" 2>/dev/null || true
}

cmd_up() {
  local mode_a=${1:-cone} mode_b=${2:-cone}
  cmd_stop || true
  cleanup_net
  # Give the kernel a moment to release veth names from torn-down namespaces.
  sleep 0.3
  for ns in $NS_NODES $NS_NATS; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
  done
  ip link add "$BR" type bridge
  ip link set "$BR" up
  connect_wan labnat_a wan_a wa 203.0.113.1/24
  connect_wan labnat_b wan_b wb 203.0.113.2/24
  connect_wan labnode_r wan_r wr 203.0.113.10/24
  connect_lan labnat_a lanA labnode_a ethA 10.10.1.1 10.10.1.2
  connect_lan labnat_b lanB labnode_b ethB 10.10.2.1 10.10.2.2
  setup_nat labnat_a wan_a lanA 10.10.1.0/24 203.0.113.1 10.10.1.2 "$mode_a"
  setup_nat labnat_b wan_b lanB 10.10.2.0/24 203.0.113.2 10.10.2.2 "$mode_b"
  echo "netns ready: nat_a=$mode_a nat_b=$mode_b"
  for node in labnode_a labnode_b; do
    if ip netns exec "$node" ping -c1 -W1 203.0.113.10 >/dev/null 2>&1; then
      echo "$node -> r reachable (icmp)"
    else
      echo "$node -> r icmp unreachable (expected behind sym nat)"
    fi
  done
}

cmd_start() {
  mkdir -p "$ROOT"
  : > "$ROOT/r.log"
  : > "$ROOT/a.log"
  : > "$ROOT/b.log"
  ip netns exec labnode_r nohup "$BIN" --config "$ROOT/r.toml" --pipe labr > "$ROOT/r.log" 2>&1 < /dev/null &
  echo $! > "$ROOT/r.pid"
  sleep 2
  ip netns exec labnode_a nohup "$BIN" --config "$ROOT/a.toml" --pipe laba > "$ROOT/a.log" 2>&1 < /dev/null &
  echo $! > "$ROOT/a.pid"
  ip netns exec labnode_b nohup "$BIN" --config "$ROOT/b.toml" --pipe labb > "$ROOT/b.log" 2>&1 < /dev/null &
  echo $! > "$ROOT/b.pid"
  echo "started: r=$(cat "$ROOT/r.pid") a=$(cat "$ROOT/a.pid") b=$(cat "$ROOT/b.pid")"
}

cmd_stop() {
  for f in r a b; do
    if [ -f "$ROOT/$f.pid" ]; then
      kill "$(cat "$ROOT/$f.pid")" 2>/dev/null || true
      rm -f "$ROOT/$f.pid"
    fi
  done
  pkill -f "$ROOT/[rab]\.toml" 2>/dev/null || true
  sleep 1
}

cmd_down() {
  cmd_stop
  cleanup_net
  echo "netns cleaned"
}

cmd_status() {
  echo "--- a peers ---"
  "$BIN" peers --pipe laba 2>&1 || true
  echo "--- b peers ---"
  "$BIN" peers --pipe labb 2>&1 || true
  echo "--- r peers ---"
  "$BIN" peers --pipe labr 2>&1 || true
}

cmd_watch() {
  local rounds=${1:-20}
  for i in $(seq 1 "$rounds"); do
    local out
    out=$("$BIN" peers --pipe laba 2>/dev/null || true)
    echo "== t=${i}s =="
    echo "$out"
    if echo "$out" | grep -qi "lab-b"; then
      break
    fi
    sleep 1
  done
}

case "${1:-}" in
  up) shift; cmd_up "${1:-cone}" "${2:-cone}" ;;
  start) cmd_start ;;
  stop) cmd_stop ;;
  down) cmd_down ;;
  status) cmd_status ;;
  watch) shift; cmd_watch "${1:-20}" ;;
  *) echo "usage: $0 up [cone|sym] [cone|sym] | start | stop | down | status | watch [n]"; exit 2 ;;
esac

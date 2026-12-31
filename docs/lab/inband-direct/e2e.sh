#!/usr/bin/env bash
# Automated cross-NAT end-to-end check for in-band direct (Phase 2).
#
# Topology (one Linux host, needs root + netns + iptables; TUN for ping):
#
#              203.0.113.1                       203.0.113.10
#   ad_node_a -- ad_nat_a -- ad_br (public L2) -- ad_node_r (relay + reflector)
#   ad_node_b -- ad_nat_b --/
#              203.0.113.2
#
# Cases (UDP in-band direct, [p2p] mode="direct" with the default udp_method):
#   cone-cone : direct expected; must keep working after the relay node is killed
#   cone-sym  : direct expected via peer-reflexive (symmetric NAT picks a fresh port)
#   sym-sym   : direct NOT expected; relay keeps working and direct retries stay bounded
#
# Cases (TCP in-band direct, [p2p] udp_method=false tcp_method=true on A/B; the
# reflector R keeps tcp+udp listeners and serves both observations):
#   tcp-cone-cone : TCP direct expected (tunnel=tcp); must survive killing the relay
#   tcp-cone-sym  : TCP direct expected (the symmetric side dials the cone side's mapping)
#   tcp-sym-sym   : TCP direct NOT expected; relay keeps working and retries stay bounded
#
# Cases (passive accept-only mode):
#   passive-udp       : A is mode="off" + passive=true, B active; UDP direct still succeeds
#   passive-tcp       : A passive with tcp_method=true; TCP direct still succeeds
#   passive-reflector : R is mode="reflector" + passive=true; reflection and direct still work
#
# Usage:
#   sudo BIN=/path/to/tlm bash e2e.sh [cone-cone] [cone-sym] [sym-sym] \
#     [tcp-cone-cone] [tcp-cone-sym] [tcp-sym-sym] \
#     [passive-udp] [passive-tcp] [passive-reflector]
#
# Environment:
#   BIN          tlm binary (default: <repo>/target/release/tlm, then target/debug/tlm)
#   LOG_DIR      node logs and pid files (default: /tmp/inband-direct-e2e)
#   ALLOW_NO_TUN set to 1 to skip ping assertions on hosts without /dev/net/tun;
#                direct control-plane assertions still run.
#
# Exit code is 0 only when every selected case matches its expectation.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
LOG_DIR="${LOG_DIR:-/tmp/inband-direct-e2e}"

# Names owned by this script. Distinct from the manual lab.sh names (`lab*`) so
# both can coexist on a shared test machine.
BR="ad_br"
NS_NODES="ad_node_a ad_node_b ad_node_r"
NS_NATS="ad_nat_a ad_nat_b"

if [ -z "${BIN:-}" ]; then
  if [ -x "$REPO_ROOT/target/release/tlm" ]; then
    BIN="$REPO_ROOT/target/release/tlm"
  elif [ -x "$REPO_ROOT/target/debug/tlm" ]; then
    BIN="$REPO_ROOT/target/debug/tlm"
  else
    echo "e2e: set BIN=/path/to/tlm (or build target/release/tlm first)" >&2
    exit 2
  fi
fi

USE_TUN=1
if [ ! -c /dev/net/tun ]; then
  if [ "${ALLOW_NO_TUN:-0}" = "1" ]; then
    USE_TUN=0
    echo "e2e: /dev/net/tun missing; ALLOW_NO_TUN=1 so ping assertions will be skipped" >&2
  else
    echo "e2e: /dev/net/tun is required for the data-plane assertions (or set ALLOW_NO_TUN=1)" >&2
    exit 2
  fi
fi

require_tools() {
  local missing=0 tool
  for tool in ip iptables python3 ping sed; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      echo "e2e: missing required tool: $tool" >&2
      missing=1
    fi
  done
  [ "$missing" = "0" ] || exit 2
  if [ "$(id -u)" -ne 0 ]; then
    echo "e2e: must run as root (netns, iptables and TUN creation)" >&2
    exit 2
  fi
  [ -x "$BIN" ] || { echo "e2e: BIN is not executable: $BIN" >&2; exit 2; }
  for tag in r a b; do
    [ -f "$SCRIPT_DIR/$tag.toml" ] || { echo "e2e: missing $SCRIPT_DIR/$tag.toml" >&2; exit 2; }
  done
}

fail() {
  echo "e2e: FAIL: $*" >&2
  exit 1
}

# --- topology ---------------------------------------------------------------

connect_wan() { # ns ifn host_veth addr
  local ns=$1 ifn=$2 hv=$3 addr=$4
  ip link add "$hv" type veth peer name "${hv}p"
  ip link set "${hv}p" netns "$ns"
  ip -n "$ns" link set "${hv}p" name "$ifn"
  ip -n "$ns" addr add "$addr" dev "$ifn"
  ip -n "$ns" link set "$ifn" up
  ip link set "$hv" master "$BR"
  ip link set "$hv" up
}

connect_lan() { # nat_ns nat_if node_ns node_if nat_ip node_ip
  local nat_ns=$1 nat_if=$2 node_ns=$3 node_if=$4 nat_ip=$5 node_ip=$6
  ip link add "$nat_if" type veth peer name "$node_if"
  ip link set "$nat_if" netns "$nat_ns"
  ip link set "$node_if" netns "$node_ns"
  ip -n "$nat_ns" addr add "$nat_ip/24" dev "$nat_if"
  ip -n "$nat_ns" link set "$nat_if" up
  ip -n "$node_ns" addr add "$node_ip/24" dev "$node_if"
  ip -n "$node_ns" link set "$node_if" up
  ip -n "$node_ns" route add default via "$nat_ip"
}

setup_nat() { # ns wan lan cidr ext cli mode
  local ns=$1 wan=$2 lan=$3 cidr=$4 ext=$5 cli=$6 mode=$7
  ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$ns" iptables -P FORWARD DROP
  case "$mode" in
    cone)
      # Full-cone-ish: preserve the source port going out, and forward any
      # inbound UDP/TCP on the public address to the node (port unchanged).
      ip netns exec "$ns" iptables -t nat -A POSTROUTING -s "$cidr" -o "$wan" -j SNAT --to-source "$ext"
      ip netns exec "$ns" iptables -t nat -A PREROUTING -i "$wan" -p udp -j DNAT --to-destination "$cli"
      ip netns exec "$ns" iptables -t nat -A PREROUTING -i "$wan" -p tcp -j DNAT --to-destination "$cli"
      ip netns exec "$ns" iptables -A FORWARD -i "$lan" -o "$wan" -j ACCEPT
      ip netns exec "$ns" iptables -A FORWARD -i "$wan" -o "$lan" -j ACCEPT
      ;;
    sym)
      # Symmetric: a fresh random mapping per destination (UDP and TCP); only
      # replies to established flows may re-enter the LAN.
      ip netns exec "$ns" iptables -t nat -A POSTROUTING -p udp -s "$cidr" -o "$wan" \
        -j SNAT --to-source "$ext:40000-49999" --random
      ip netns exec "$ns" iptables -t nat -A POSTROUTING -p tcp -s "$cidr" -o "$wan" \
        -j SNAT --to-source "$ext:40000-49999" --random
      ip netns exec "$ns" iptables -A FORWARD -i "$lan" -o "$wan" -j ACCEPT
      ip netns exec "$ns" iptables -A FORWARD -i "$wan" -o "$lan" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
      ;;
    *)
      fail "unknown NAT mode: $mode (use cone|sym)"
      ;;
  esac
}

cleanup_net() {
  local ns
  for ns in $NS_NODES $NS_NATS; do
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del "$BR" 2>/dev/null || true
}

setup_topology() { # mode_a mode_b
  local mode_a=$1 mode_b=$2 ns
  cleanup_net
  for ns in $NS_NODES $NS_NATS; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
  done
  ip link add "$BR" type bridge
  ip link set "$BR" up
  connect_wan ad_nat_a wan_a ad_wa 203.0.113.1/24
  connect_wan ad_nat_b wan_b ad_wb 203.0.113.2/24
  connect_wan ad_node_r wan_r ad_wr 203.0.113.10/24
  connect_lan ad_nat_a ad_lan_a ad_node_a ad_eth_a 10.10.1.1 10.10.1.2
  connect_lan ad_nat_b ad_lan_b ad_node_b ad_eth_b 10.10.2.1 10.10.2.2
  setup_nat ad_nat_a wan_a ad_lan_a 10.10.1.0/24 203.0.113.1 10.10.1.2 "$mode_a"
  setup_nat ad_nat_b wan_b ad_lan_b 10.10.2.0/24 203.0.113.2 10.10.2.2 "$mode_b"
}

# --- nodes ------------------------------------------------------------------

prepare_configs() { # [udp|tcp]
  local method=${1:-udp} tag
  mkdir -p "$LOG_DIR"
  for tag in r a b; do
    cp "$SCRIPT_DIR/$tag.toml" "$LOG_DIR/$tag.toml"
    if [ "$USE_TUN" != "1" ]; then
      python3 - "$LOG_DIR/$tag.toml" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
text = text.replace("[flags]\n", "[flags]\nno_tun = true\n", 1)
open(path, "w", encoding="utf-8").write(text)
PY
    fi
  done
  if [ "$method" = "tcp" ]; then
    # TCP-only direct on the NAT nodes. R (reflector) keeps both listeners:
    # its tcp:// listener serves the in-band TCP probe observation.
    for tag in a b; do
      python3 - "$LOG_DIR/$tag.toml" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in text else "\n"
old = "[p2p]" + nl + 'mode = "direct"' + nl
if old not in text:
    sys.exit(f"{path}: [p2p] mode = \"direct\" section not found")
text = text.replace(
    old,
    old + "udp_method = false" + nl + "tcp_method = true" + nl,
    1,
)
open(path, "w", encoding="utf-8", newline="").write(text)
PY
    done
  fi
}

set_passive_only() { # tag
  python3 - "$LOG_DIR/$1.toml" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in text else "\n"
old = "[p2p]" + nl + 'mode = "direct"' + nl
if old not in text:
    sys.exit(f'{path}: [p2p] mode = "direct" section not found')
new = "[p2p]" + nl + 'mode = "off"' + nl + "passive = true" + nl
text = text.replace(old, new, 1)
text = text.replace("preconnect = true" + nl, "", 1)
open(path, "w", encoding="utf-8", newline="").write(text)
PY
}

set_reflector_passive() { # tag
  python3 - "$LOG_DIR/$1.toml" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in text else "\n"
old = "[p2p]" + nl + 'mode = "reflector"' + nl
if old not in text:
    sys.exit(f'{path}: [p2p] mode = "reflector" section not found')
text = text.replace(old, old + "passive = true" + nl, 1)
open(path, "w", encoding="utf-8", newline="").write(text)
PY
}

start_node() { # tag ns
  local tag=$1 ns=$2
  : > "$LOG_DIR/$tag.log"
  ip netns exec "$ns" "$BIN" --config "$LOG_DIR/$tag.toml" --pipe "ad_$tag" > "$LOG_DIR/$tag.log" 2>&1 &
  echo $! > "$LOG_DIR/$tag.pid"
}

kill_node() { # tag
  local tag=$1 f="$LOG_DIR/$1.pid" pid
  [ -f "$f" ] || return 0
  pid="$(cat "$f" 2>/dev/null || true)"
  rm -f "$f"
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
}

stop_all_nodes() {
  local tag
  for tag in r a b; do
    kill_node "$tag"
  done
}

reset_env() {
  stop_all_nodes
  cleanup_net
  rm -f /tmp/talen-ad_r.sock /tmp/talen-ad_a.sock /tmp/talen-ad_b.sock
  sleep 0.5
}

node_ready() { # pipe
  "$BIN" status --pipe "$1" >/dev/null 2>&1
}

start_nodes() {
  start_node r ad_node_r
  wait_for 15 "node r serving pipe ad_r" node_ready ad_r
  start_node a ad_node_a
  start_node b ad_node_b
}

# --- assertions -------------------------------------------------------------

peer_field() { # pipe hostname field
  "$BIN" peers --pipe "$1" --json 2>/dev/null | python3 -c '
import json, sys
host, field = sys.argv[1], sys.argv[2]
try:
    rows = json.load(sys.stdin)
except Exception:
    sys.exit(2)
if not isinstance(rows, list):
    # `{"running":false,...}` while the node is still starting.
    sys.exit(3)
matches = [r for r in rows if r.get("hostname") == host]
if not matches:
    sys.exit(3)
value = matches[0].get(field)
if isinstance(value, bool):
    print("true" if value else "false")
elif value is None:
    print("")
else:
    print(value)
' "$2" "$3"
}

peer_connected() { # pipe remote_hostname
  # A relayed peer has a route row with an ipv4 but no peer connection of its
  # own, so `tunnel` is empty; require only that the route is visible.
  local ipv4
  ipv4="$(peer_field "$1" "$2" ipv4 || true)"
  [ -n "$ipv4" ]
}

peer_direct() { # pipe remote_hostname expected(true|false)
  local actual
  actual="$(peer_field "$1" "$2" direct || true)"
  [ "$actual" = "$3" ]
}

wait_for() { # timeout_secs description command...
  local timeout=$1 desc=$2
  shift 2
  local deadline=$((SECONDS + timeout))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if "$@"; then
      return 0
    fi
    sleep 1
  done
  fail "timeout after ${timeout}s waiting for: $desc"
}

assert_ping() { # ns target label
  local ns=$1 target=$2 label=$3
  if [ "$USE_TUN" != "1" ]; then
    echo "  ping skipped (no TUN): $label"
    return 0
  fi
  local attempt out rc
  for attempt in 1 2 3; do
    rc=0
    out="$(ip netns exec "$ns" ping -c 3 -W 2 "$target" 2>&1)" || rc=$?
    if [ "$rc" -eq 0 ] && grep -q "3 received" <<<"$out" && grep -q "0% packet loss" <<<"$out"; then
      echo "  ping ok ($label): $ns -> $target"
      return 0
    fi
    sleep 1
  done
  echo "$out" >&2
  fail "ping failed ($label): $ns -> $target"
}

assert_direct_log() { # tag
  local tag=$1
  if ! grep -aqE "in-band direct check (connected|accepted|admitted)" "$LOG_DIR/$tag.log"; then
    fail "$tag.log has no in-band direct success line"
  fi
}

count_direct_logs() { # tag
  grep -ac "in-band direct" "$LOG_DIR/$1.log" 2>/dev/null || true
}

assert_tcp_direct_log() { # tag
  local tag=$1
  if ! grep -aq "tcp direct check admitted a peer connection" "$LOG_DIR/$tag.log"; then
    fail "$tag.log has no tcp direct admission line"
  fi
  if ! grep -aq "tcp reflect probe observed" "$LOG_DIR/$tag.log"; then
    fail "$tag.log has no tcp reflect observation line"
  fi
}

count_tcp_direct_logs() { # tag
  grep -acE "tcp (hole punch|direct)" "$LOG_DIR/$1.log" 2>/dev/null || true
}

dump_logs() {
  [ -d "$LOG_DIR" ] || return 0
  local tag
  for tag in r a b; do
    [ -f "$LOG_DIR/$tag.log" ] || continue
    echo "----- $tag.log (last 25 lines, truncated) -----" >&2
    tail -n 25 "$LOG_DIR/$tag.log" | cut -c1-240 >&2 || true
    echo "----- $tag.log (in-band lines, truncated) -----" >&2
    grep -a "in-band" "$LOG_DIR/$tag.log" 2>/dev/null | tail -n 25 | cut -c1-240 >&2 || true
  done
}

# --- cases ------------------------------------------------------------------

case_direct() { # name mode_a mode_b [passive_a(0|1)] [passive_r(0|1)]
  local name=$1 mode_a=$2 mode_b=$3 passive_a=${4:-0} passive_r=${5:-0}
  echo "=== case $name: expect DIRECT (nat_a=$mode_a nat_b=$mode_b passive_a=$passive_a passive_r=$passive_r) ==="
  reset_env
  setup_topology "$mode_a" "$mode_b"
  prepare_configs udp
  if [ "$passive_a" = "1" ]; then set_passive_only a; fi
  if [ "$passive_r" = "1" ]; then set_reflector_passive r; fi
  start_nodes

  wait_for 60 "node a sees lab-b over a tunnel" peer_connected ad_a lab-b
  wait_for 60 "node b sees lab-a over a tunnel" peer_connected ad_b lab-a
  wait_for 60 "node a reports a direct route to lab-b" peer_direct ad_a lab-b true
  wait_for 60 "node b reports a direct route to lab-a" peer_direct ad_b lab-a true

  assert_ping ad_node_a 10.144.144.2 "$name a->b direct"
  assert_ping ad_node_b 10.144.144.1 "$name b->a direct"
  assert_direct_log a
  assert_direct_log b

  # The direct tunnel must not depend on the relay/reflector once established.
  kill_node r
  sleep 2
  assert_ping ad_node_a 10.144.144.2 "$name a->b after relay stopped"
  assert_ping ad_node_b 10.144.144.1 "$name b->a after relay stopped"
  [ "$(peer_field ad_a lab-b direct || true)" = "true" ] || fail "$name: a lost its direct route after r stopped"
  [ "$(peer_field ad_b lab-a direct || true)" = "true" ] || fail "$name: b lost its direct route after r stopped"

  echo "PASS: $name"
}

case_sym_sym() {
  echo "=== case sym-sym: expect RELAY (direct must fail cleanly) ==="
  reset_env
  setup_topology sym sym
  prepare_configs udp
  start_nodes

  wait_for 90 "node a sees lab-b over the relay" peer_connected ad_a lab-b
  wait_for 90 "node b sees lab-a over the relay" peer_connected ad_b lab-a

  # Let at least one timeout/backoff window play out; direct must not appear.
  sleep 20
  [ "$(peer_field ad_a lab-b direct || true)" = "false" ] || fail "sym-sym: a unexpectedly reports a direct route"
  [ "$(peer_field ad_b lab-a direct || true)" = "false" ] || fail "sym-sym: b unexpectedly reports a direct route"
  assert_ping ad_node_a 10.144.144.2 "sym-sym a->b via relay"
  assert_ping ad_node_b 10.144.144.1 "sym-sym b->a via relay"

  local tag count
  for tag in a b; do
    count="$(count_direct_logs "$tag")"
    if [ "$count" -lt 1 ] || [ "$count" -gt 60 ]; then
      fail "sym-sym: $tag.log has $count 'in-band direct' lines (expected 1..60, no log storm)"
    fi
  done

  echo "PASS: sym-sym"
}

case_tcp_direct() { # name mode_a mode_b [passive_a(0|1)]
  local name=$1 mode_a=$2 mode_b=$3 passive_a=${4:-0}
  echo "=== case $name: expect TCP DIRECT (nat_a=$mode_a nat_b=$mode_b passive_a=$passive_a) ==="
  reset_env
  setup_topology "$mode_a" "$mode_b"
  prepare_configs tcp
  if [ "$passive_a" = "1" ]; then set_passive_only a; fi
  start_nodes

  wait_for 60 "node a sees lab-b over a tunnel" peer_connected ad_a lab-b
  wait_for 60 "node b sees lab-a over a tunnel" peer_connected ad_b lab-a
  wait_for 60 "node a reports a direct route to lab-b" peer_direct ad_a lab-b true
  wait_for 60 "node b reports a direct route to lab-a" peer_direct ad_b lab-a true
  [ "$(peer_field ad_a lab-b tunnel || true)" = "tcp" ] || fail "$name: a tunnel is not tcp"
  [ "$(peer_field ad_b lab-a tunnel || true)" = "tcp" ] || fail "$name: b tunnel is not tcp"

  assert_ping ad_node_a 10.144.144.2 "$name a->b direct"
  assert_ping ad_node_b 10.144.144.1 "$name b->a direct"
  assert_tcp_direct_log a
  assert_tcp_direct_log b

  # The direct tunnel must not depend on the relay/reflector once established.
  kill_node r
  sleep 2
  assert_ping ad_node_a 10.144.144.2 "$name a->b after relay stopped"
  assert_ping ad_node_b 10.144.144.1 "$name b->a after relay stopped"
  [ "$(peer_field ad_a lab-b direct || true)" = "true" ] || fail "$name: a lost its direct route after r stopped"
  [ "$(peer_field ad_b lab-a direct || true)" = "true" ] || fail "$name: b lost its direct route after r stopped"

  echo "PASS: $name"
}

case_tcp_sym_sym() {
  echo "=== case tcp-sym-sym: expect RELAY (TCP direct must fail cleanly) ==="
  reset_env
  setup_topology sym sym
  prepare_configs tcp
  start_nodes

  wait_for 90 "node a sees lab-b over the relay" peer_connected ad_a lab-b
  wait_for 90 "node b sees lab-a over the relay" peer_connected ad_b lab-a

  sleep 20
  [ "$(peer_field ad_a lab-b direct || true)" = "false" ] || fail "tcp-sym-sym: a unexpectedly reports a direct route"
  [ "$(peer_field ad_b lab-a direct || true)" = "false" ] || fail "tcp-sym-sym: b unexpectedly reports a direct route"
  assert_ping ad_node_a 10.144.144.2 "tcp-sym-sym a->b via relay"
  assert_ping ad_node_b 10.144.144.1 "tcp-sym-sym b->a via relay"

  local tag count
  for tag in a b; do
    if grep -aq "tcp direct check admitted a peer connection" "$LOG_DIR/$tag.log"; then
      fail "tcp-sym-sym: $tag.log shows an admitted TCP direct connection"
    fi
    count="$(count_tcp_direct_logs "$tag")"
    if [ "$count" -lt 1 ] || [ "$count" -gt 120 ]; then
      fail "tcp-sym-sym: $tag.log has $count 'tcp hole punch/direct' lines (expected 1..120, no log storm)"
    fi
  done

  echo "PASS: tcp-sym-sym"
}

cleanup() {
  local rc=$?
  trap - EXIT
  set +e
  if [ "$rc" -ne 0 ]; then
    echo "e2e: FAILED (exit $rc); dumping node logs" >&2
    dump_logs
  fi
  stop_all_nodes
  cleanup_net
  exit "$rc"
}

main() {
  require_tools
  trap cleanup EXIT

  local cases=("$@")
  if [ "${#cases[@]}" -eq 0 ]; then
    cases=(cone-cone cone-sym sym-sym tcp-cone-cone tcp-cone-sym tcp-sym-sym \
      passive-udp passive-tcp passive-reflector)
  fi

  local name
  for name in "${cases[@]}"; do
    case "$name" in
      cone-cone) case_direct cone-cone cone cone ;;
      cone-sym) case_direct cone-sym cone sym ;;
      sym-sym) case_sym_sym ;;
      tcp-cone-cone) case_tcp_direct tcp-cone-cone cone cone ;;
      tcp-cone-sym) case_tcp_direct tcp-cone-sym cone sym ;;
      tcp-sym-sym) case_tcp_sym_sym ;;
      passive-udp) case_direct passive-udp cone cone 1 0 ;;
      passive-tcp) case_tcp_direct passive-tcp cone cone 1 ;;
      passive-reflector) case_direct passive-reflector cone cone 0 1 ;;
      *)
        echo "e2e: unknown case '$name' (valid: cone-cone cone-sym sym-sym tcp-cone-cone tcp-cone-sym tcp-sym-sym passive-udp passive-tcp passive-reflector)" >&2
        exit 2
        ;;
    esac
  done
  echo "e2e: all selected cases passed: ${cases[*]}"
}

main "$@"

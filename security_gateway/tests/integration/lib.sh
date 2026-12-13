#!/bin/bash
# Shared helpers for the integration scenarios, in the style of the kernel's
# tools/testing/selftests/net/netfilter/lib.sh: each scenario builds its own network namespaces
# (cli — gw — srv, sometimes more), runs wnc-gw and Suricata in gw, sends traffic and prints PASS,
# FAIL or SKIP per check. Runs inside the privileged container started by run_docker.sh; nothing
# here touches the host's network namespace.

IT=/it
B=/opt/sg/wnc-gw
WORK=/tmp/it
EVE=/var/log/wnc-gw/suricata/eve.json
ksft_skip=4
ret=0
NAMESPACES=""
GW_PID=""
EXTRA_SETTINGS=""

pass() { echo "  PASS $1"; }
fail() { echo "  FAIL $1"; ret=1; }
skip() { echo "  SKIP $1"; }
# check NAME CONDITION [DETAIL]: CONDITION is evaluated here, so it cannot use $1, $2 ... of the
# caller; put those in locals first.
check() {
	if eval "$2"; then pass "$1"; else fail "$1${3:+ ($3)}"; fi
}

setup_ns() { # setup_ns NAME...: makes one namespace per name and sets $NAME to it
	local name ns
	for name in "$@"; do
		ns="$name-$(mktemp -u XXXXXX)"
		ip netns add "$ns"
		ip -n "$ns" link set lo up
		eval "$name=$ns"
		NAMESPACES="$NAMESPACES $ns"
	done
}

cleanup() {
	gw_stop
	local ns
	for ns in $NAMESPACES; do ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del "$ns"; done
	NAMESPACES=""
}
trap cleanup EXIT

veth() { # veth NS_A NAME_A NS_B NAME_B
	ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
	ip -n "$1" link set "$2" up
	ip -n "$3" link set "$4" up
}

# Routed: cli 10.0.1.2 — lan0 10.0.1.1 [gw] wan0 10.0.2.1 — srv 10.0.2.2. gw's default route points
# at srv (the upstream router); srv routes the LAN back through gw unless NO_RETURN_ROUTE is set
# (a NAT test, where srv must only ever see gw's address).
routed_topology() {
	MODE=routed CLI_IP=10.0.1.2 SRV_IP=10.0.2.2
	setup_ns cli gw srv
	veth "$gw" lan0 "$cli" eth0
	veth "$gw" wan0 "$srv" eth0
	ip -n "$gw" addr add 10.0.1.1/24 dev lan0
	ip -n "$gw" addr add 10.0.2.1/24 dev wan0
	ip -n "$gw" route add default via 10.0.2.2
	ip -n "$cli" addr add 10.0.1.2/24 dev eth0
	ip -n "$cli" route add default via 10.0.1.1
	ip -n "$srv" addr add 10.0.2.2/24 dev eth0
	[ -n "${NO_RETURN_ROUTE:-}" ] || ip -n "$srv" route add 10.0.1.0/24 via 10.0.2.1
	ip netns exec "$gw" sysctl -qw net.ipv4.ip_forward=1 net.netfilter.nf_conntrack_acct=1
}

# A third network on gw that is neither LAN nor WAN: dmz0 10.0.3.1 — dmz 10.0.3.2.
add_dmz() {
	setup_ns dmz
	veth "$gw" dmz0 "$dmz" eth0
	ip -n "$gw" addr add 10.0.3.1/24 dev dmz0
	ip -n "$dmz" addr add 10.0.3.2/24 dev eth0
	ip -n "$dmz" route add default via 10.0.3.1
}

have_br_netfilter() { [ -d /proc/sys/net/bridge ]; }

# Bridged: cli 10.0.1.2 — lan0 [br0 in gw] wan0 — srv 10.0.1.3, one subnet.
bridge_topology() {
	MODE=bridge CLI_IP=10.0.1.2 SRV_IP=10.0.1.3
	setup_ns cli gw srv
	veth "$gw" lan0 "$cli" eth0
	veth "$gw" wan0 "$srv" eth0
	ip -n "$gw" link add br0 type bridge
	ip -n "$gw" link set lan0 master br0
	ip -n "$gw" link set wan0 master br0
	ip -n "$gw" link set br0 up
	ip -n "$cli" addr add 10.0.1.2/24 dev eth0
	ip -n "$srv" addr add 10.0.1.3/24 dev eth0
	ip netns exec "$gw" sysctl -qw net.netfilter.nf_conntrack_acct=1 \
		net.bridge.bridge-nf-call-iptables=1 net.bridge.bridge-nf-call-ip6tables=1
}

# Writes $WORK/setting.toml from MODE, PROTECTION, BACKEND, AUTO, TTL, CHECK_INTERVAL, SURICATA_YAML,
# SURICATA_EXTRA (lines for [suricata]) and EXTRA_SETTINGS (appended at the end).
settings() {
	cat > "$WORK/setting.toml" <<-EOF
	mode = "$MODE"
	protection = "${PROTECTION:-ids}"
	xdp = "off"

	[ports]
	lan = "lan0"
	wan = "wan0"

	[suricata]
	config = "${SURICATA_YAML:-$IT/suricata.yaml}"
	${SURICATA_EXTRA:-}

	[trust]
	backend = "${BACKEND:-tc}"
	auto = ${AUTO:-true}
	$([ "${AUTO:-true}" = true ] && printf 'min_packets = 5\nmin_age = 1\nttl = %s\ncheck_interval = %s\n' "${TTL:-60}" "${CHECK_INTERVAL:-1}")
	$EXTRA_SETTINGS
	EOF
}

gw() { ip netns exec "$gw" "$@"; }

# Starts wnc-gw run in gw and waits until Suricata inspects forwarded traffic. KEEP_DIRS=1 keeps
# /var/log/wnc-gw and /run/wnc-gw as the scenario prepared them.
gw_start() {
	mkdir -p "$WORK"
	[ -n "${KEEP_DIRS:-}" ] || rm -rf /var/log/wnc-gw /run/wnc-gw
	settings
	ip netns exec "$gw" "$B" --log-level debug -c "$WORK/setting.toml" run > /dev/null 2> "$WORK/gw.log" &
	GW_PID=$!
	local i
	for i in $(seq 300); do
		grep -q "forwarded traffic is inspected" "$WORK/gw.log" 2>/dev/null && return 0
		kill -0 "$GW_PID" 2>/dev/null || break
		sleep 0.2
	done
	echo "wnc-gw did not start inspecting; last log lines:"
	tail -20 "$WORK/gw.log"
	return 1
}

gw_stop() {
	[ -n "$GW_PID" ] || return 0
	kill -INT "$GW_PID" 2>/dev/null
	wait "$GW_PID" 2>/dev/null
	GW_PID=""
}

serve_in() { # serve_in NS PROTO PORT [TAIL]: echo server; the report is written when it is stopped
	local flag=-uln i
	[ "$2" = tcp ] && flag=-tln
	ip netns exec "$1" python3 "$IT/traffic.py" serve "$2" "$3" "$WORK/srv-$2-$3.json" ${4:+"$4"} 2> "$WORK/srv-$2-$3.err" &
	eval "SERVER_$2_$3=$!"
	for i in $(seq 50); do
		ip netns exec "$1" ss -H "$flag" "sport = :$3" | grep -q . && return 0
		sleep 0.1
	done
	echo "the $2 server on port $3 did not start: $(cat "$WORK/srv-$2-$3.err")"
}
serve() { serve_in "$srv" "$@"; }

server_report() { # server_report PROTO PORT: stops the server and prints its report
	local pid
	eval "pid=\$SERVER_$1_$2"
	kill -TERM "$pid"
	# Called inside $( ), where the server is not a child and `wait` returns at once.
	while kill -0 "$pid" 2>/dev/null; do sleep 0.05; done
	cat "$WORK/srv-$1-$2.json" 2>/dev/null || echo "no report from the $1 server on port $2: $(cat "$WORK/srv-$1-$2.err")" >&2
}

send_from() { # send_from NS DST PROTO SPORT DPORT COUNT INTERVAL [CANARY_AT CANARY]
	ip netns exec "$1" python3 "$IT/traffic.py" send "$3" "$2" "$5" "$4" "$6" "$7" "${@:8}"
}
send() { send_from "$cli" "$SRV_IP" "$@"; } # send PROTO SPORT DPORT COUNT INTERVAL [CANARY_AT CANARY]

trusted_packets() { # trusted_packets PROTO SRC DST ("ip:port"): packets the core program forwarded each way, "orig reply"
	gw "$B" trust list 2>/dev/null | awk -v p="$1" -v s="$2" -v d="$3" 'tolower($1) == p && $2 == s && $3 == d { print $4, $6 }'
}

was_trusted() { grep -Eq "connection trusted.*:$1 -> " "$WORK/gw.log"; } # was_trusted PORT: the log says a connection from that port was trusted
times_trusted() { grep -Ec "connection trusted.*:$1 -> " "$WORK/gw.log"; }

alerts() { # alerts SID PORT: alerts in EVE for that rule and port
	python3 - "$EVE" "$1" "$2" <<-'EOF'
	import json, sys
	n = 0
	for line in open(sys.argv[1]):
	    e = json.loads(line)
	    if e.get("event_type") == "alert" and e["alert"]["signature_id"] == int(sys.argv[2]) and int(sys.argv[3]) in (e.get("src_port"), e.get("dest_port")):
	        n += 1
	print(n)
	EOF
}

suricata_packets() { # suricata_packets PROTO SPORT DPORT: packets Suricata saw on that flow, "toserver toclient"
	python3 - "$EVE" "$1" "$2" "$3" <<-'EOF'
	import json, sys
	_, eve, proto, sport, dport = sys.argv
	ts = tc = 0
	for line in open(eve):
	    e = json.loads(line)
	    if e.get("event_type") != "flow" or e.get("proto", "").lower() != proto:
	        continue
	    if {e.get("src_port"), e.get("dest_port")} == {int(sport), int(dport)}:
	        forward = e.get("src_port") == int(sport)
	        a, b = e["flow"]["pkts_toserver"], e["flow"]["pkts_toclient"]
	        ts, tc = (ts + a, tc + b) if forward else (ts + b, tc + a)
	print(ts, tc)
	EOF
}

nft_counter() { # nft_counter NS FAMILY TABLE CHAIN: packets of the first counter in that chain
	ip netns exec "$1" nft list chain "$2" "$3" "$4" | awk '/counter packets/ { for (i = 1; i < NF; i++) if ($i == "packets") { print $(i + 1); exit } }'
}

json_field() { python3 -c "import json,sys; d=json.loads(sys.argv[1]); print($1)" "$2"; } # json_field EXPR JSON

suricata_pid() { grep "suricata is ready" "$WORK/gw.log" | tail -1 | sed -E 's/.*pid=([0-9]+).*/\1/'; } # the Suricata wnc-gw started last
echoed() { json_field 'd["echoed_bytes"] // 200' "$1"; } # echoed REPORT: messages a `send` got back, from what it printed

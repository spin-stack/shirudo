#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3121 -- a signed tcx upatch attaches at the head of the chain of every
# device of its classes in its signed direction, drops what it is signed to
# drop, follows devices that come and go, and its program is root's neither
# to take, to move nor to hand to cls_bpf.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
H=./helper/test-tcx
B=/run/shirudo/bpffs/upatches
NAME=shirudo-test-tcx-dscp
SECOND=shirudo-test-tcx-second
INGRESS=shirudo-test-tcx-ingress
MIXED=shirudo-test-tcx-xdp
NS=tcx-test
AWAY=tcx-away
WORK=$(mktemp -d)
[ -x "$H" ] || test_skip_all "tcx helper unavailable"
command -v ip >/dev/null 2>&1 || test_skip_all "ip unavailable"
command -v python3 >/dev/null 2>&1 || test_skip_all "python3 unavailable"
for name in "$NAME" "$SECOND" "$INGRESS" "$MIXED"; do
	[ -s "$FIXTURES/$name.upatch" ] || test_skip_all "tcx fixture unavailable"
done

load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/${1:-$NAME}.upatch" --no-precheck
}

unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/${1:-$NAME}.unload.upatch" \
		--no-precheck
}

# Whether a program of upatch $1 is pinned under a name matching $2.
prog_pinned() {
	for pin in "$B/$1"/$2; do
		[ -e "$pin" ] && return 0
	done
	return 1
}

objget_counter() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["tamper_attempts"]["counters"]["ObjGet"])
'
}

# A host end tcxa in this namespace, its peer in $NS, 198.18.21.1 to .2.
add_pair() {
	ip netns add "$NS" &&
	ip link add tcxa type veth peer name tcxb netns "$NS" &&
	ip addr add 198.18.21.1/30 dev tcxa && ip link set tcxa up &&
	ip -n "$NS" addr add 198.18.21.2/30 dev tcxb &&
	ip -n "$NS" link set tcxb up
}

# Runs a command in the network namespace $1, "-" for this one.
in_ns() {
	ns=$1
	shift
	if [ "$ns" = - ]; then
		"$@"
	else
		ip netns exec "$ns" "$@"
	fi
}

# Whether one UDP datagram with the IPv4 TOS byte $1 goes from the
# namespace $2 to $3 at address $4: by default from here to the peer.
arrives() {
	from=${2:--}
	to=${3:-$NS}
	dst=${4:-198.18.21.2}
	rm -f "$WORK/recv"
	in_ns "$to" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 4021))
s.settimeout(3)
sys.stdout.write("ready\n"); sys.stdout.flush()
try:
	s.recv(16)
except socket.timeout:
	sys.exit(1)
' "$dst" >"$WORK/recv" &
	recv=$!
	while ! grep -q ready "$WORK/recv" 2>/dev/null; do
		kill -0 "$recv" 2>/dev/null || return 1
		sleep 0.1
	done
	in_ns "$from" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, int(sys.argv[1], 0))
s.sendto(b"t3121", (sys.argv[2], 4021))
' "$1" "$dst" && wait "$recv"
}

cleanup() {
	for name in "$NAME" "$SECOND" "$INGRESS" "$MIXED"; do
		unload "$name" >/dev/null 2>&1 || true
	done
	ip link del tcxa >/dev/null 2>&1 || true
	ip link del tcxc >/dev/null 2>&1 || true
	ip netns del "$AWAY" >/dev/null 2>&1 || true
	ip netns del "$NS" >/dev/null 2>&1 || true
}
trap 'cleanup; rm -rf "$WORK"' EXIT

test_tcx_success() {
	cleanup
	test_expect_success "$@"
	cleanup
}

test_tcx_success 'a marked datagram is dropped on egress and others pass' '
	add_pair &&
	arrives 0x54 && arrives 0 &&
	load &&
	[ -e "$B/$NAME/tcx_prog_0" ] && [ -e "$B/$NAME/link_0" ] &&
	[ "$("$H" query tcxa egress | wc -l)" = 1 ] &&
	[ -z "$("$H" query tcxa ingress)" ] &&
	! arrives 0x54 && arrives 0 && arrives 0x50 &&
	"$SHIRUDO_BIN" status | grep "$NAME" | grep -q "tcx/egress/tcxa" &&
	unload &&
	[ -z "$("$H" query tcxa egress)" ] && [ ! -e "$B/$NAME" ] &&
	arrives 0x54
'

test_tcx_success 'the program is root'"'"'s neither to take nor to move' '
	add_pair && load &&
	before=$(objget_counter) && "$H" denied tcxa egress &&
	[ "$(objget_counter)" -gt "$before" ] &&
	! arrives 0x54
'

test_tcx_success 'a device that appears after load is attached by reconcile, once' '
	load &&
	[ -e "$B/$NAME/tcx_prog_0" ] && [ ! -e "$B/$NAME/link_0" ] &&
	"$SHIRUDO_BIN" status | grep "$NAME" | grep -q "tcx (waiting for a device)" &&
	add_pair &&
	"$SHIRUDO_BIN" status | grep -q "XdpCovered *WARN .*$NAME on tcxa (not attached)" &&
	"$SHIRUDO_BIN" upatch reconcile &&
	[ -e "$B/$NAME/link_0" ] && ! arrives 0x54 &&
	! "$SHIRUDO_BIN" status | grep -q "XdpCovered *WARN" &&
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	"$SHIRUDO_BIN" upatch reconcile &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
	[ ! -e "$B/$NAME/link_1" ]
'

test_tcx_success 'a gone device loses its pin and the upatch stays loaded' '
	add_pair && load &&
	ip link del tcxa &&
	"$SHIRUDO_BIN" status --check &&
	"$SHIRUDO_BIN" upatch reconcile &&
	[ ! -e "$B/$NAME/link_0" ] && [ -e "$B/$NAME/tcx_prog_0" ] &&
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	"$SHIRUDO_BIN" init &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ]
'

test_tcx_success 'a tcx/ingress upatch drops what arrives and leaves egress alone' '
	add_pair && load "$INGRESS" &&
	[ "$("$H" query tcxa ingress | wc -l)" = 1 ] &&
	[ -z "$("$H" query tcxa egress)" ] &&
	"$SHIRUDO_BIN" status | grep "$INGRESS" | grep -q "tcx/ingress/tcxa" &&
	! arrives 0x54 "$NS" - 198.18.21.1 && arrives 0 "$NS" - 198.18.21.1 &&
	arrives 0x54 &&
	unload "$INGRESS" &&
	[ -z "$("$H" query tcxa ingress)" ] && [ ! -e "$B/$INGRESS" ] &&
	arrives 0x54 "$NS" - 198.18.21.1
'

test_tcx_success 'root has no descriptor to hand cls_bpf in a tc netlink request' '
	add_pair && load &&
	before=$(objget_counter) && "$H" cls-bpf tcxa egress &&
	[ "$(objget_counter)" -gt "$before" ] &&
	unload && arrives 0x54
'

test_tcx_success 'one upatch runs its XDP and tcx programs on one device' '
	add_pair && load "$MIXED" &&
	prog_pinned "$MIXED" "xdp_prog_*" && prog_pinned "$MIXED" "tcx_prog_*" &&
	[ -e "$B/$MIXED/link_0" ] && [ -e "$B/$MIXED/link_1" ] &&
	[ ! -e "$B/$MIXED/link_2" ] &&
	[ "$("$H" query tcxa egress | wc -l)" = 1 ] &&
	! arrives 0x54 && arrives 0x58 &&
	! arrives 0x58 "$NS" - 198.18.21.1 && arrives 0x54 "$NS" - 198.18.21.1 &&
	! "$SHIRUDO_BIN" status | grep -q "XdpCovered *WARN" &&
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	"$SHIRUDO_BIN" upatch reconcile &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
	[ ! -e "$B/$MIXED/link_2" ] &&
	unload "$MIXED" &&
	[ ! -e "$B/$MIXED" ] && [ -z "$("$H" query tcxa egress)" ] &&
	arrives 0x54 && arrives 0x58 "$NS" - 198.18.21.1
'

test_tcx_success 'two tcx upatches share a device, the one loaded last first' '
	add_pair && load && first=$("$H" query tcxa egress) &&
	load "$SECOND" &&
	[ "$("$H" query tcxa egress | wc -l)" = 2 ] &&
	[ "$("$H" query tcxa egress | sed -n 2p)" = "$first" ] &&
	second=$("$H" query tcxa egress | sed -n 1p) &&
	"$SHIRUDO_BIN" status | grep "$SECOND" | grep -q "tcx/egress/tcxa" &&
	! "$SHIRUDO_BIN" status | grep -q "XdpCovered *WARN" &&
	! arrives 0x54 &&
	unload && [ "$("$H" query tcxa egress)" = "$second" ] && ! arrives 0x54 &&
	load && [ "$("$H" query tcxa egress | sed -n 2p)" = "$second" ] &&
	unload "$SECOND" && [ "$("$H" query tcxa egress | wc -l)" = 1 ] &&
	! arrives 0x54
'

test_tcx_success 'a device keeps its tcx link in another namespace and back' '
	add_pair && load && prog=$("$H" query tcxa egress) &&
	ip netns add "$AWAY" && ip link set tcxa netns "$AWAY" &&
	ip -n "$AWAY" addr add 198.18.21.1/30 dev tcxa &&
	ip -n "$AWAY" link set tcxa up &&
	[ "$(in_ns "$AWAY" "$H" query tcxa egress)" = "$prog" ] &&
	! arrives 0x54 "$AWAY" && arrives 0 "$AWAY" &&
	"$SHIRUDO_BIN" status | grep "$NAME" | grep -q "tcx/egress/ifindex:" &&
	! "$SHIRUDO_BIN" status | grep -q "XdpCovered *WARN" &&
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	"$SHIRUDO_BIN" upatch reconcile &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
	[ -e "$B/$NAME/link_0" ] && [ ! -e "$B/$NAME/link_1" ] &&
	ip -n "$AWAY" link set tcxa netns 1 &&
	ip addr add 198.18.21.1/30 dev tcxa && ip link set tcxa up &&
	[ "$("$H" query tcxa egress)" = "$prog" ] &&
	"$SHIRUDO_BIN" status | grep "$NAME" | grep -q "tcx/egress/tcxa" &&
	"$SHIRUDO_BIN" upatch reconcile &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
	[ ! -e "$B/$NAME/link_1" ] &&
	! arrives 0x54 && arrives 0
'

test_tcx_success 'a device that takes the ifindex of one that left is not named' '
	add_pair && load &&
	ip netns add "$AWAY" && ip link set tcxa netns "$AWAY" &&
	idx=$("$SHIRUDO_BIN" status | grep "$NAME" |
		sed -n "s|.*tcx/egress/ifindex:\([0-9][0-9]*\).*|\1|p") &&
	[ -n "$idx" ] &&
	ip link add tcxc index "$idx" type veth peer name tcxd netns "$AWAY" &&
	ip link set tcxc up &&
	[ "$(cat /sys/class/net/tcxc/ifindex)" = "$idx" ] &&
	"$SHIRUDO_BIN" status |
		grep -q "XdpCovered *WARN .*$NAME on tcxc (not attached)" &&
	"$SHIRUDO_BIN" status | grep "$NAME" |
		grep -q "tcx/egress/ifindex:$idx" &&
	"$SHIRUDO_BIN" upatch reconcile &&
	[ -e "$B/$NAME/link_1" ] &&
	[ "$("$H" query tcxc egress | wc -l)" = 1 ] &&
	! "$SHIRUDO_BIN" status | grep -q "XdpCovered *WARN" &&
	"$SHIRUDO_BIN" status | grep "$NAME" |
		grep -q "tcx/egress/ifindex:$idx (+1)" &&
	! "$SHIRUDO_BIN" status | grep "$NAME" | grep -q "tcx/egress/tcxc"
'

test_done

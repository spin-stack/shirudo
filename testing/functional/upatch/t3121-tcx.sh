#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3121 -- a signed tcx/egress upatch attaches at the head of the egress
# chain of every device of its classes, drops what it is signed to drop,
# follows devices that come and go, and its program is root's neither to
# take nor to move.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
H=./helper/test-tcx
B=/run/shirudo/bpffs/upatches
NAME=shirudo-test-tcx-dscp
NS=tcx-test
WORK=$(mktemp -d)
[ -x "$H" ] || test_skip_all "tcx helper unavailable"
command -v ip >/dev/null 2>&1 || test_skip_all "ip unavailable"
command -v python3 >/dev/null 2>&1 || test_skip_all "python3 unavailable"
[ -s "$FIXTURES/$NAME.upatch" ] || test_skip_all "tcx fixture unavailable"

load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$NAME.upatch" --no-precheck
}

unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$NAME.unload.upatch" --no-precheck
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

# Whether one UDP datagram with the IPv4 TOS byte $1 reaches the peer.
arrives() {
	ip netns exec "$NS" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.18.21.2", 4021))
s.settimeout(3)
sys.stdout.write("ready\n"); sys.stdout.flush()
try:
	s.recv(16)
except socket.timeout:
	sys.exit(1)
' >"$WORK/recv" &
	recv=$!
	while ! grep -q ready "$WORK/recv" 2>/dev/null; do
		kill -0 "$recv" 2>/dev/null || return 1
		sleep 0.1
	done
	python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, int(sys.argv[1], 0))
s.sendto(b"t3121", ("198.18.21.2", 4021))
' "$1" && wait "$recv"
}

cleanup() {
	unload >/dev/null 2>&1 || true
	ip link del tcxa >/dev/null 2>&1 || true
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
	"$SHIRUDO_BIN" upatch list | grep "$NAME" | grep -q "tcx/egress/tcxa" &&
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
	"$SHIRUDO_BIN" upatch list | grep "$NAME" | grep -q "tcx (waiting for a device)" &&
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

test_done

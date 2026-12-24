#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6163 -- the kernel tracing that reads kernel memory, which lockdown in
# integrity mode leaves open, is refused to a caller without runtime
# authority: with a confidential upatch loaded, opening the trace buffer,
# uprobe_events, dynamic_events or kprobe_events fails with EPERM and
# counts on the integrity counter Other, so root cannot aim a tracing
# fetch argument at the arena or a map that upatch seals (T13). shirudo's
# own attach keeps working: a kprobe, a uprobe and a tracepoint upatch
# still load and unload.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
T=/sys/kernel/tracing
[ -d "$T" ] || test_skip_all "no tracefs"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
B=/run/shirudo/bpffs/upatches
SEALED=shirudo-test-sealed-counters
KPROBE=shirudo-test-kprobe-multi
UPROBE=shirudo-test-uprobe-multi
TRACEPOINT=shirudo-test-tracepoint
UPROBE_TARGET=/tmp/shirudo-test-uprobe-target
for n in "$SEALED" "$KPROBE" "$UPROBE" "$TRACEPOINT"; do
	[ -s "$FIXTURES/$n.upatch" ] || test_skip_all "missing fixture $n"
done

unload() {
	[ ! -e "$B/$1" ] ||
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$1.unload.upatch" \
			>/dev/null 2>&1 || :
}
cleanup() {
	unload "$TRACEPOINT"
	unload "$UPROBE"
	unload "$KPROBE"
	unload "$SEALED"
	rm -f "$UPROBE_TARGET"
}
trap cleanup EXIT

counter() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
d = json.load(sys.stdin)["integrity_attempts"]
print(d["total"] if sys.argv[1] == "total" else d["counters"][sys.argv[1]])
' "$1"
}
# The errno name an open of $1 for reading fails with, or done. The tracefs
# that reads kernel memory refuses every open, read or write, at the top of
# its open handler, so a read open is enough to reach the check.
open_errno() {
	python3 -c '
import errno, os, sys
try:
    os.close(os.open(sys.argv[1], os.O_RDONLY))
    print("done")
except OSError as e:
    print(errno.errorcode[e.errno])
' "$1"
}
counter total >/dev/null || test_skip_all "no integrity counters"

# A confidential upatch is the asset: its records live in kernel memory a
# tracing fetch argument could otherwise read.
test_expect_success 'a confidential upatch loads' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$SEALED.upatch" >/dev/null 2>&1 &&
	[ -e "$B/$SEALED/serializers/counters" ]
'

# trace holds what a probe recorded; uprobe_events and dynamic_events make
# the probes (dynamic_events is the fprobe and event-probe route that reads
# kernel memory by address); kprobe_events needs a kernel built with
# kprobes, which the test kernel is not.
for entry in \
	'the trace buffer:trace' \
	'uprobe events:uprobe_events' \
	'dynamic events:dynamic_events' \
	'kprobe events:kprobe_events'
do
	what=${entry%:*}
	file=$T/${entry##*:}
	[ -e "$file" ] || continue
	test_expect_success "opening $what is refused and counted on Other" '
		now=$(counter Other) &&
		[ "$(open_errno "$file")" = EPERM ] &&
		[ "$(counter Other)" -gt "$now" ]
	'
done

test_expect_success 'a kprobe upatch still loads and unloads' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$KPROBE.upatch" >/dev/null 2>&1 &&
	[ -e "$B/$KPROBE/link_0" ] &&
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$KPROBE.unload.upatch" \
		>/dev/null 2>&1 &&
	[ ! -e "$B/$KPROBE" ]
'

test_expect_success 'a uprobe upatch still loads and unloads' '
	cp "$FIXTURES/shirudo-test-uprobe-target" "$UPROBE_TARGET" &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$UPROBE.upatch" >/dev/null 2>&1 &&
	[ -e "$B/$UPROBE/link" ] &&
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$UPROBE.unload.upatch" \
		>/dev/null 2>&1 &&
	[ ! -e "$B/$UPROBE" ]
'

test_expect_success 'a tracepoint upatch still loads and unloads' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$TRACEPOINT.upatch" \
		>/dev/null 2>&1 &&
	[ -e "$B/$TRACEPOINT/link" ] &&
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$TRACEPOINT.unload.upatch" \
		>/dev/null 2>&1 &&
	[ ! -e "$B/$TRACEPOINT" ]
'

test_expect_success 'the confidential upatch unloads' '
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$SEALED.unload.upatch" \
		>/dev/null 2>&1 &&
	[ ! -e "$B/$SEALED" ]
'
test_done

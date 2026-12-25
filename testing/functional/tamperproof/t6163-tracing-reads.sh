#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6163 -- the kernel tracing that reads kernel memory, which lockdown in
# integrity mode leaves open, is refused to a caller without runtime
# authority: with a confidential upatch loaded, opening the trace buffer,
# uprobe_events, dynamic_events or kprobe_events fails with EPERM and
# counts on the integrity counter Other, so root cannot aim a tracing
# fetch argument at the arena or a map that upatch seals (T13). So does a
# perf event that asks for registers, at the interrupt or in user space,
# or for the user stack, which it would copy from the shirudo process that
# seals the records, where a perf event that samples or counts without
# them still opens. shirudo's own attach keeps working: a kprobe, a uprobe
# and a tracepoint upatch still load and unload.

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
# The errno name perf_event_open(2) fails with, or done, for a disabled
# software clock event, kernel included, that takes the sample types $1
# every $2 ns, 0 to count without samples, on $3: cpu, whatever runs on
# CPU 0, or self, the calling task. The event is closed before it runs.
perf_errno() {
	python3 - "$1" "$2" "$3" <<'PY'
import ctypes, errno, os, struct, sys

sample_type, period = int(sys.argv[1], 0), int(sys.argv[2])
pid, cpu = {"cpu": (-1, 0), "self": (0, -1)}[sys.argv[3]]
perf_open = {"x86_64": 298, "aarch64": 241, "riscv64": 241}[os.uname().machine]
PERF_TYPE_SOFTWARE = 1
PERF_ATTR_DISABLED = 1

attr = bytearray(128)
struct.pack_into("<II", attr, 0, PERF_TYPE_SOFTWARE, len(attr))
struct.pack_into("<QQ", attr, 16, period, sample_type)
struct.pack_into("<Q", attr, 40, PERF_ATTR_DISABLED)
if sample_type & 1 << 12:                         # PERF_SAMPLE_REGS_USER
    struct.pack_into("<Q", attr, 80, 1)           # sample_regs_user
if sample_type & 1 << 13:                         # PERF_SAMPLE_STACK_USER
    struct.pack_into("<I", attr, 88, 8)           # sample_stack_user
if sample_type & 1 << 18:                         # PERF_SAMPLE_REGS_INTR
    struct.pack_into("<Q", attr, 96, 1)           # sample_regs_intr
buf = (ctypes.c_char * len(attr)).from_buffer(attr)

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
fd = libc.syscall(perf_open, ctypes.byref(buf), pid, cpu, -1, 0)
if fd < 0:
    print(errno.errorcode[ctypes.get_errno()])
else:
    os.close(fd)
    print("done")
PY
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

# PERF_SAMPLE_IP, _TID and _CALLCHAIN, what perf record -g takes, alone and
# with PERF_SAMPLE_REGS_INTR, _REGS_USER or _STACK_USER. An event on the
# calling task counts as one on a CPU does: it would survive an exec of
# shirudo.
SAMPLE=0x23
for entry in \
	'the registers at the interrupt:0x40023' \
	'the user registers:0x1023' \
	'the user stack:0x2023'
do
	what=${entry%:*}
	sample=${entry##*:}
	for target in cpu self; do
		test_expect_success "a perf event with $what on $target is refused and counted on Other" '
			now=$(counter Other) &&
			[ "$(perf_errno "$sample" 1000000 "$target")" = EPERM ] &&
			[ "$(counter Other)" -gt "$now" ]
		'
	done
done
test_expect_success 'a perf event that samples or counts without them still opens' '
	[ "$(perf_errno $SAMPLE 1000000 cpu)" = "done" ] &&
	[ "$(perf_errno $SAMPLE 1000000 self)" = "done" ] &&
	[ "$(perf_errno 0 0 cpu)" = "done" ]
'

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

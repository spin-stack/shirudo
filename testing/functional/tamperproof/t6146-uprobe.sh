#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6146 -- a uprobe on the runtime binary takes the authority of the
# shirudo tasks whose memory it reaches. shirudo refuses the tracefs that
# would set one (t6163), so the probe here goes on through the perf PMU,
# the route that stays open: while it sits at the binary's entry point a
# load is refused and SealUprobe counts it, and shirudo works again once
# the probe is gone.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -r /sys/bus/event_source/devices/uprobe/type ] ||
	test_skip_all "no uprobe PMU"
FIXTURES=$SHIRUDO_TEST_FIXTURES_DIR
NAME=shirudo-test-basic
PINDIR="/run/shirudo/bpffs/upatches/$NAME"
[ -s "$FIXTURES/$NAME.upatch" ] || test_skip_all "missing fixture $NAME"
RUNTIME=$(runtime_binary)
W=$(mktemp -d)
cleanup() {
	[ ! -e "$PINDIR" ] ||
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$NAME.unload.upatch" \
			>/dev/null 2>&1 || :
	rm -rf "$W"
}
trap cleanup EXIT
counter() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["tamper_attempts"]["counters"][sys.argv[1]])
' "$1"
}
# The file offset of the ELF entry point, from the segment that holds it.
entry_offset() {
	python3 - "$1" <<'PY'
import struct, sys
elf = open(sys.argv[1], "rb").read()
entry, = struct.unpack_from("<Q", elf, 24)
phoff, = struct.unpack_from("<Q", elf, 32)
phentsize, phnum = struct.unpack_from("<HH", elf, 54)
for i in range(phnum):
    kind, flags, offset, vaddr, _, filesz = struct.unpack_from(
        "<IIQQQQ", elf, phoff + i * phentsize)
    if kind == 1 and flags & 1 and vaddr <= entry < vaddr + filesz:
        print(hex(entry - vaddr + offset))
        break
else:
    sys.exit(1)
PY
}
# Opens a perf uprobe on $1 at offset $2, so that any task that maps the
# binary has MMF_HAS_UPROBES set, then runs the load of $4 through $3 while
# the probe is in place and prints whether the pin $5 stayed away.
load_under_uprobe() {
	python3 - "$1" "$2" "$3" "$4" "$5" <<'PY'
import ctypes, fcntl, os, struct, subprocess, sys

runtime, off = sys.argv[1], int(sys.argv[2], 0)
shirudo, upatch, pindir = sys.argv[3], sys.argv[4], sys.argv[5]
perf_open = {"x86_64": 298, "aarch64": 241, "riscv64": 241}[os.uname().machine]
PERF_EVENT_IOC_ENABLE = 0x2400

ptype = int(open("/sys/bus/event_source/devices/uprobe/type").read())
path = ctypes.create_string_buffer(os.fsencode(runtime) + b"\0")
attr = bytearray(128)
struct.pack_into("<II", attr, 0, ptype, 128)      # type, size
struct.pack_into("<Q", attr, 56, ctypes.addressof(path))  # config1: path
struct.pack_into("<Q", attr, 64, off)             # config2: offset
buf = (ctypes.c_char * 128).from_buffer(attr)

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
ctypes.set_errno(0)
fd = libc.syscall(perf_open, ctypes.byref(buf), -1, 0, -1, 0)
if fd < 0:
    sys.exit("perf_event_open: " + os.strerror(ctypes.get_errno()))
try:
    fcntl.ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)
    r = subprocess.run([shirudo, "upatch", "load", upatch],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    refused = r.returncode != 0 and not os.path.exists(pindir)
    print("refused" if refused else "loaded")
finally:
    os.close(fd)
PY
}
ENTRY=$(entry_offset "$RUNTIME") || test_skip_all "no entry point in $RUNTIME"
before=$(counter SealUprobe) || test_skip_all "no tamper counters"
[ ! -e "$PINDIR" ] ||
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$NAME.unload.upatch" \
		>/dev/null 2>&1
[ ! -e "$PINDIR" ] || test_skip_all "$NAME cannot be unloaded"

test_expect_success 'a load is refused while a uprobe sits on the runtime binary' '
	[ "$(load_under_uprobe "$RUNTIME" "$ENTRY" "$SHIRUDO_BIN" \
		"$FIXTURES/$NAME.upatch" "$PINDIR")" = refused ] &&
	[ ! -e "$PINDIR" ]
'
test_expect_success 'the lost authority is counted as SealUprobe' '
	[ "$(counter SealUprobe)" -gt "$before" ]
'
test_expect_success 'a load without the probe succeeds and is undone' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$NAME.upatch" >/dev/null 2>&1 &&
	[ -e "$PINDIR/link" ] &&
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$NAME.unload.upatch" \
		>/dev/null 2>&1 &&
	[ ! -e "$PINDIR" ]
'
test_done

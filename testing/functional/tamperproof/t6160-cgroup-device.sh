#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6160 -- unsigned cgroup device programs. A container runtime's or
# systemd's device filter, whose verdict depends on the device and the
# access alone, loads unsigned, attaches to a cgroup and holds there. A
# device program that calls anything, loads a map, reads its stack, lets
# the context pointer reach its verdict, jumps back or asks for CO-RE is
# refused and counted as LoadNotLoader, and a device program attaches as
# nothing else.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

H=helper/test-cgroup-device
[ -x "$H" ] || test_skip_all "test-cgroup-device helper not built"
CG=/sys/fs/cgroup/shirudo-t6160
[ -w /sys/fs/cgroup/cgroup.subtree_control ] ||
	test_skip_all "no writable cgroup v2 hierarchy"
trap 'rmdir "$CG" 2>/dev/null' EXIT

load_not_loader() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["tamper_attempts"]["counters"]["LoadNotLoader"])
'
}

test_expect_success 'runc-shaped and constant device filters load' '
	[ "$(./$H load runc)" = loaded ] &&
	[ "$(./$H load allow)" = loaded ] &&
	[ "$(./$H load deny)" = loaded ]
'

test_expect_success 'a device filter attached to a cgroup decides its opens' '
	mkdir -p "$CG" &&
	[ "$(./$H enforce "$CG" deny)" = "errno=1" ] &&
	[ "$(./$H enforce "$CG" runc)" = "errno=0" ] &&
	[ "$(./$H enforce "$CG" allow)" = "errno=0" ]
'

for shape in helper ctx-pointer stack map back-jump core-relo; do
	test_expect_success "a device program of shape $shape is refused and counted" '
		before=$(load_not_loader) &&
		[ "$(./$H load '"$shape"')" = "errno=13" ] &&
		[ "$(load_not_loader)" -gt "$before" ]
	'
done

test_expect_success 'a device program does not attach as another type' '
	mkdir -p "$CG" &&
	[ "$(./$H attach-egress "$CG")" = "errno=13" ]
'

test_done

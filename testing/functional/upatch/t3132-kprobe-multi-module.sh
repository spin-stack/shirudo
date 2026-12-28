#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3132 -- a kprobe.multi upatch at a function of the kernel that ftrace
# cannot trace, which the kernel links at a module's function of the same
# name, is refused as attach_scope_mismatch and leaves no pin, whether or
# not root may read kernel addresses; one at functions ftrace can trace
# loads either way.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
UPATCHES=/run/shirudo/bpffs/upatches
RESTRICT=/proc/sys/kernel/kptr_restrict
for fixture in shirudo-test-kprobe-multi-module.upatch \
	shirudo-test-kprobe-multi.upatch shirudo-test-kprobe-multi.unload.upatch; do
	[ -s "$FIXTURES/$fixture" ] || test_skip_all "missing fixture $fixture"
done
modprobe can_raw 2>/dev/null || test_skip_all "the kernel has no can_raw module"
[ "$(awk '$3 == "raw_init" { print NF }' /proc/kallsyms | sort -u | tr '\n' ' ')" = '3 4 ' ] ||
	test_skip_all "raw_init is not a function of both the kernel and can_raw"

WORK=$(mktemp -d)
WAS=$(cat "$RESTRICT")
trap 'echo "$WAS" >"$RESTRICT"; rm -rf "$WORK"' EXIT

refused() {
	status=0
	"$SHIRUDO_BIN" upatch load "$FIXTURES/shirudo-test-kprobe-multi-module.upatch" \
		--report="$WORK/report.json" >/dev/null 2>&1 || status=$?
	[ "$status" = 1 ] &&
		[ "$(report_field category <"$WORK/report.json")" = attach_scope_mismatch ] &&
		[ ! -e "$UPATCHES/shirudo-test-kprobe-multi-module" ]
}

loads() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/shirudo-test-kprobe-multi.upatch" &&
		[ -e "$UPATCHES/shirudo-test-kprobe-multi/link_1" ] &&
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/shirudo-test-kprobe-multi.unload.upatch"
}

for restrict in 1 2; do
	echo "$restrict" >"$RESTRICT"
	test_expect_success "a link at the module's function is refused with kptr_restrict $restrict" refused
	test_expect_success "a link at the kernel's functions loads with kptr_restrict $restrict" loads
done

test_done

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5110 -- a loader reaches every map whose descriptor its process holds,
# through bpf_sys_bpf(), so while it runs the process may hold no map but
# its own and its signer's slot's task, socket and slot maps: not another
# slot's, not the outer maps the seal reads them by and not the seal's
# own. The fixture's test-run program counts the maps at load and fails
# the load on any other, at a load and at the next boot's restore, which
# loads every upatch in one process.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
: "${SHIRUDO_TEST_FIXTURES_DIR:?signed upatch fixtures are required}"
NAME=policy-fds
LOAD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-$NAME.upatch
UNLOAD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-$NAME.unload.upatch
PIN=/run/shirudo/bpffs/upatches/$NAME/link
[ -s "$LOAD" ] || test_skip_all "missing $NAME fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing $NAME unload fixture"

case ${SHIRUDO_TEST_BOOT:-1} in
1)
	test_expect_success 'a load reaches only its own maps and those of its slot' '
		"$SHIRUDO_BIN" upatch load "$LOAD" &&
		[ -e "$PIN" ]
	'
	;;
2)
	restore() {
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	}
	trap restore EXIT HUP INT TERM
	test_expect_success 'the restore reaches only its own maps and those of its slot' '
		[ -e "$PIN" ]
	'
	;;
*)
	test_expect_success 'the test knows the boot it runs in' 'false'
	;;
esac
test_done

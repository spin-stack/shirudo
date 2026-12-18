#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6161 -- a signed program's bpf() calls from kernel context open no map
# by id. bpf_sys_bpf() lets a loader, or the test-run program a load runs,
# ask for BPF_MAP_GET_FD_BY_ID, and lsm/bpf_map lets shirudo's own task,
# the one that runs it, have any map, shirudo's policy maps among them.
# lsm/bpf refuses that command from kernel context and counts it as
# ObjGet. The fixture asks for every map id up to 1024 and fails its own
# load unless each is refused.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
NAME=shirudo-test-map-by-id
LOAD="$SHIRUDO_TEST_FIXTURES_DIR/$NAME.upatch"
UNLOAD="$SHIRUDO_TEST_FIXTURES_DIR/$NAME.unload.upatch"
PINDIR="/run/shirudo/bpffs/upatches/$NAME"
[ -s "$LOAD" ] && [ -s "$UNLOAD" ] || test_skip_all "missing fixture $NAME"
W=$(mktemp -d) || test_skip_all "cannot make a scratch directory"
cleanup() {
	[ ! -e "$PINDIR" ] ||
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || :
	rm -rf "$W"
}
trap cleanup EXIT

obj_get() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["tamper_attempts"]["counters"]["ObjGet"])
'
}

test_expect_success 'a program run at load opens no map by id' '
	before=$(obj_get) &&
	if ! "$SHIRUDO_BIN" upatch load "$LOAD" >"$W/load.log" 2>&1; then
		cat "$W/load.log" >&2
		false
	fi &&
	[ -e "$PINDIR/link" ] &&
	[ "$(obj_get)" -ge $((before + 1024)) ]
'

test_done

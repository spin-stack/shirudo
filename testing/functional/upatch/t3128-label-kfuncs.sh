#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3128 -- lsm/bpf_prog_load refuses a program that calls a kfunc that
# writes security.bpf xattrs past the seal's xattr hooks, and counts it as
# LoadLabelKfunc: bpf_set_dentry_xattr, bpf_remove_dentry_xattr and
# bpf_inode_init_xattr, each loaded by a signed gen_loader loader, and a
# program a hand-written loader builds at run time, which nothing in the
# signed data shows. Each refused load leaves no pin, archive or event.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
EVENTLOG=/var/lib/shirudo/eventlog
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
for n in 1 2 3 loader; do
	[ -s "$FIXTURES/shirudo-test-label-kfunc-$n.upatch" ] ||
		test_skip_all "label kfunc fixture $n unavailable"
done

counter() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["tamper_attempts"]["counters"]["LoadLabelKfunc"])
'
}

# The load of fixture $1 fails with $2 on stderr, the gate counts one
# refusal, and the load leaves no pin, no archive and no event.
refused() {
	name=shirudo-test-label-kfunc-$1 &&
	before=$(wc -l <"$EVENTLOG") &&
	count=$(counter) &&
	! "$SHIRUDO_BIN" upatch load "$FIXTURES/$name.upatch" \
		>"$WORK/$1.out" 2>"$WORK/$1.err" &&
	grep -q "$2" "$WORK/$1.err" &&
	[ "$(counter)" = $((count + 1)) ] &&
	[ ! -e "/run/shirudo/bpffs/upatches/$name" ] &&
	[ ! -e "/var/lib/shirudo/upatches/$name.upatch" ] &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ] || {
		cat "$WORK/$1.err" >&2
		return 1
	}
}

test_expect_success 'a load calling bpf_set_dentry_xattr is refused' '
	refused 1 "upatch: the signed loader returned -13"
'

test_expect_success 'a load calling bpf_remove_dentry_xattr is refused' '
	refused 2 "upatch: the signed loader returned -13"
'

test_expect_success 'a load calling bpf_inode_init_xattr is refused' '
	refused 3 "upatch: the signed loader returned -13"
'

test_expect_success 'a program a hand-written loader builds is refused' '
	refused loader "initialize test-run arena: Permission denied"
'

test_done

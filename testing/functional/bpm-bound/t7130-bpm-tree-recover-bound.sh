#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7130 -- the recovery of an operation a sync left pending reads the
# tree's own files. A sync stops at the fetch of a delete with the delete
# in pending.json. Labeled inodes are interchangeable (R22), so root binds
# the tree's own state.json over pending.json or over the tree eventlog:
# the label passes, and the read refuses the mount itself, with the
# delete still pending and its upatch loaded. Without the bind the next
# sync applies it. After t7129, on the tree it leaves the node on.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
SKIP_PIN=/run/shirudo/bpffs/upatches/shirudo-test-tree-skip/link
TREE_DIR=/var/lib/shirudo/bpm/upatch-tree
PENDING=$TREE_DIR/pending.json
WORK=$(mktemp -d)
SERVED="$WORK/registry"
REPO="$SERVED/shirudo/upatch-tree"
UNLOAD_REPO="$SERVED/shirudo/tree-skip-unload"

for fixture in "$FIXTURES/bound-oci/shirudo/upatch-tree/manifests/next-2" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-bound-next ] ||
	test_skip_all "the node does not follow the tree t7129 left it on"
[ "$(tree_state_field last_seq)" = 1 ] ||
	test_skip_all "the node is not at seq 1 of its tree"
[ -e "$SKIP_PIN" ] || test_skip_all "the tree has not loaded its upatch"

cleanup()
{
	tree_registry_stop
	rm -rf "$WORK"
}
trap cleanup EXIT

# A sync in a mount namespace of root's own, with the tree's state.json
# bound over $1; its output in $2.
bound_sync() {
	! unshare -m sh -c "mount --bind \"$TREE_DIR/state.json\" \"$1\" &&
		BPM_OCI_SCHEME=http \"$RUNTIME\" bpm tree sync" >"$2" 2>&1
}

cp -R "$FIXTURES/bound-oci" "$SERVED"
cp "$REPO/manifests/next-2" "$REPO/manifests/bound"
tree_registry_start "$SERVED" "$WORK"

test_expect_success 'a sync that cannot fetch the delete leaves it pending' '
	mv "$UNLOAD_REPO" "$WORK/unload" &&
	! BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
		--report "$WORK/stopped.json" >/dev/null 2>"$WORK/stopped.err" &&
	mv "$WORK/unload" "$UNLOAD_REPO" &&
	grep -q "artifact_fetch_or_verify failed at seq 2" "$WORK/stopped.err" &&
	[ -e "$PENDING" ] &&
	[ "$(tree_state_field last_seq)" = 1 ] &&
	[ -e "$SKIP_PIN" ]
'

RUNTIME=$(runtime_binary)
for target in pending.json tree-eventlog; do
	test_expect_success "the state bound over $target is refused at the read" '
		bound_sync "$TREE_DIR/$target" "$WORK/$target.out" &&
		grep -q "pending_recovery failed: Invalid cross-device link" \
			"$WORK/$target.out" &&
		[ -e "$PENDING" ] &&
		[ "$(tree_state_field last_seq)" = 1 ] &&
		[ -e "$SKIP_PIN" ]
	'
done

test_expect_success 'without the bind the next sync applies the delete' '
	tree_sync "$WORK/applied.json" &&
	[ "$(report_field last_seq <"$WORK/applied.json")" = 2 ] &&
	[ ! -e "$PENDING" ] &&
	[ ! -e "$SKIP_PIN" ]
'

test_done

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7129 -- a leave of a upatch tree takes only what that tree holds. A
# leave record root binds over the bpm directory is refused where the
# sync reads it, by a dry run that reads no other state first. After
# t7125, on the tree it leaves the node on.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

BPM=/var/lib/shirudo/bpm
WORK=$(mktemp -d)

[ "$(tree_state_field tree_id)" = shirudo-test-bound ] ||
	test_skip_all "the node does not follow the tree t7125 left it on"

cleanup()
{
	rm -rf "$WORK"
}
trap cleanup EXIT

# A record of a leave of the node's tree for another one, which parses.
forge_leave() {
	mkdir -p "$1" &&
	root=$(printf '%064d' 0) &&
	printf '{"schema":1,"tree_id":"shirudo-test-bound","generation":3,"last_seq":3,"projection_root":"%s","to":"shirudo-test-bound-next","join_generation":1,"join_manifest_digest":"sha256:%s","join_head_seq":1}' \
		"$root" "$root" >"$1/tree-leaving.json"
}

# The bind is made in a mount namespace of root's own. A dry run skips
# the check for a pending package change, which would refuse the bind
# before the leave is read.
RUNTIME=$(runtime_binary)
test_expect_success 'a leave record bound over the bpm directory is refused' '
	forge_leave "$WORK/forged" &&
	! unshare -m sh -c "mount --bind \"$WORK/forged\" \"$BPM\" &&
		\"$RUNTIME\" bpm tree sync --dry-run" \
		>"$WORK/forged.out" 2>&1 &&
	grep -q "leave_record failed: Invalid cross-device link" \
		"$WORK/forged.out" &&
	! grep -q "would finish leaving" "$WORK/forged.out" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-bound ] &&
	[ ! -e "$BPM/tree-leaving.json" ]
'

test_done

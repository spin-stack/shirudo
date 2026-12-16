#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7129 -- a leave of a upatch tree takes only what that tree holds. A
# leave record root binds over the bpm directory is refused where the
# sync reads it, by a dry run that reads no other state first. A leave
# under a mount over the upatch archives stops with the tree's upatch
# still loaded. A leave under a mount over the tree's artifact cache
# still unloads the upatch the tree loaded, and it keeps one root loaded
# by hand with the name and payload of the tree's earlier add. After
# t7125, on the tree it leaves the node on.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
MATCH=shirudo-test-tree-match
SKIP=shirudo-test-tree-skip
MATCH_PIN=/run/shirudo/bpffs/upatches/$MATCH/link
SKIP_PIN=/run/shirudo/bpffs/upatches/$SKIP/link
ARCHIVE=/var/lib/shirudo/upatches/$MATCH.upatch
BPM=/var/lib/shirudo/bpm
EVENTLOG=/var/lib/shirudo/eventlog
WORK=$(mktemp -d)
SERVED="$WORK/registry"
REPO="$SERVED/shirudo/upatch-tree"

for fixture in "$FIXTURES/bound-oci/shirudo/upatch-tree/manifests/next" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-bound-next.img" \
	"$FIXTURES/$MATCH.upatch" "$FIXTURES/$MATCH.unload.upatch" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-bound ] ||
	test_skip_all "the node does not follow the tree t7125 left it on"
[ -e "$SKIP_PIN" ] || test_skip_all "the tree of t7125 has not loaded $SKIP"
[ ! -e "$MATCH_PIN" ] || test_skip_all "$MATCH is loaded"

cleanup()
{
	tree_registry_stop
	[ ! -e "$MATCH_PIN" ] ||
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$MATCH.unload.upatch" \
			>/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT

# The tree ID the archive records, or nothing.
archive_tree()
{
	python3 -c '
import os, sys
try:
    sys.stdout.write(os.getxattr(sys.argv[1],
                                 "security.bpf.shirudo.tree").decode())
except OSError:
    pass
' "$ARCHIVE"
}

# The eventlog's upatch records from line $1 on: the type, the name and
# the reason.
upatch_events_from() {
	python3 - "$EVENTLOG" "$1" <<-'PY'
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	for line in lines[int(sys.argv[2]):]:
	    r = json.loads(line)
	    if "upatch" in r:
	        print(r["type"], r["upatch"]["name"], r.get("reason", "-"))
	PY
}

# Whether the tree's artifact cache holds the file $1, byte for byte.
cached() {
	for f in "$BPM/upatch-tree/artifacts"/*.upatch; do
		cmp -s "$f" "$1" && return 0
	done
	return 1
}

# A record of a leave of the node's tree for the next one, which parses.
forge_leave() {
	mkdir -p "$1" &&
	root=$(printf '%064d' 0) &&
	printf '{"schema":1,"tree_id":"shirudo-test-bound","generation":3,"last_seq":3,"projection_root":"%s","to":"shirudo-test-bound-next","join_generation":1,"join_manifest_digest":"sha256:%s","join_head_seq":1}' \
		"$root" "$root" >"$1/tree-leaving.json"
}

cp -R "$FIXTURES/bound-oci" "$SERVED"
cp "$REPO/manifests/next" "$REPO/manifests/bound"
tree_registry_start "$SERVED" "$WORK"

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

# A directory bound over the upatch archives fails the archive check of
# $MATCH, which the tree's cache holds and nothing loaded. The leave stops
# at that listing, before its record, instead of taking it for no archive
# and going on to leave $SKIP loaded on a node past the tree.
test_expect_success 'a leave under a mount over the archives stops' '
	mkdir "$WORK/archives" &&
	tree_configure bound-next &&
	! unshare -m sh -c "mount --bind \"$WORK/archives\" \
		/var/lib/shirudo/upatches &&
		BPM_OCI_SCHEME=http \"$RUNTIME\" bpm tree sync" \
		>"$WORK/hidden.out" 2>&1 &&
	grep -q "leave_unload failed: Invalid cross-device link" \
		"$WORK/hidden.out" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-bound ] &&
	[ ! -e "$BPM/tree-leaving.json" ] && [ -e "$SKIP_PIN" ] &&
	[ -e "/var/lib/shirudo/upatches/$SKIP.upatch" ]
'

# The tree's add of $MATCH is in its cache, and its delete unloaded it.
# The leave the mount stopped recorded nothing. The next sync makes it
# with an empty directory bound over the artifact cache, which names
# nothing the tree loaded: the leave takes its list from the archives
# and unloads $SKIP there. Its commit cannot take the tree's directory
# away under the mount, and a sync without it finishes the leave.
test_expect_success 'a leave under a mount over the cache keeps what root loaded by hand' '
	cached "$FIXTURES/$MATCH.upatch" &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$MATCH.upatch" >/dev/null 2>&1 &&
	[ -z "$(archive_tree)" ] &&
	before=$(wc -l <"$EVENTLOG") &&
	mkdir "$WORK/no-artifacts" &&
	{ unshare -m sh -c "mount --bind \"$WORK/no-artifacts\" \
		\"$BPM/upatch-tree/artifacts\" &&
		BPM_OCI_SCHEME=http \"$RUNTIME\" bpm tree sync" \
		>"$WORK/cache.out" 2>&1 || :; } &&
	upatch_events_from "$before" >"$WORK/cache-events" &&
	grep -qx "upatch_unload $SKIP tree_leave" "$WORK/cache-events" &&
	tree_sync "$WORK/next.json" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-bound-next ] &&
	[ "$(report_field last_seq <"$WORK/next.json")" = 1 ] &&
	upatch_events_from "$before" >"$WORK/events" &&
	cat >"$WORK/expected" <<-EOF &&
	upatch_unload $SKIP tree_leave
	upatch_load $SKIP -
	EOF
	diff -u "$WORK/expected" "$WORK/events" &&
	[ -e "$MATCH_PIN" ] && [ -e "$ARCHIVE" ] && [ -z "$(archive_tree)" ] &&
	[ -e "$SKIP_PIN" ]
'

test_done

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7125 -- a upatch a tree loaded is unloaded only by a delete of that
# tree: its own unload directive by hand, the publication of another tree
# that deletes the same payload, and that of the tree it was forked from
# are refused, and its own tree's delete unloads it. In a VM of its own,
# as the node starts without a tree.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
MATCH="$FIXTURES/shirudo-test-tree-match.upatch"
UNLOAD="$FIXTURES/shirudo-test-tree-match.unload.upatch"
MATCH_PIN=/run/shirudo/bpffs/upatches/shirudo-test-tree-match/link
ARCHIVE=/var/lib/shirudo/upatches/shirudo-test-tree-match.upatch
WORK=$(mktemp -d)
SERVED="$WORK/registry"
REPO="$SERVED/shirudo/upatch-tree"

for fixture in "$FIXTURES/bound-oci/shirudo/upatch-tree/manifests/own-3" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-bound.img" \
	"$MATCH" "$UNLOAD" ./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done
[ ! -e "$TREE_STATE_FILE" ] || test_skip_all "the node already follows a tree"
[ ! -e "$MATCH_PIN" ] || test_skip_all "shirudo-test-tree-match is loaded"

cleanup()
{
	tree_registry_stop
	rm -rf "$WORK"
}
trap cleanup EXIT

# The tree's reference names the publication $1.
serve()
{
	cp "$REPO/manifests/$1" "$REPO/manifests/bound"
}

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

unload_by_hand()
{
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck \
		--report=- >"$WORK/$1.json" 2>"$WORK/$1.err"
}

cp -R "$FIXTURES/bound-oci" "$SERVED"
tree_configure bound
tree_registry_start "$SERVED" "$WORK"

test_expect_success 'a upatch no tree loaded unloads by hand as before' '
	"$SHIRUDO_BIN" upatch load "$MATCH" --no-precheck >/dev/null 2>&1 &&
	[ -z "$(archive_tree)" ] &&
	unload_by_hand untreed &&
	[ ! -e "$MATCH_PIN" ] && [ ! -e "$ARCHIVE" ]
'

test_expect_success 'the add of a tree takes over the same payload loaded by hand' '
	"$SHIRUDO_BIN" upatch load "$MATCH" --no-precheck >/dev/null 2>&1 &&
	serve own-1 &&
	tree_sync "$WORK/own-1.json" &&
	[ "$(report_field last_seq <"$WORK/own-1.json")" = 1 ] &&
	[ "$(archive_tree)" = shirudo-test-bound ]
'

test_expect_success 'its signed unload directive, applied by hand, is refused' '
	! unload_by_hand bound &&
	[ "$(report_field category <"$WORK/bound.json")" = tree_bound ] &&
	grep -q "loaded by the tree shirudo-test-bound" "$WORK/bound.err" &&
	[ -e "$MATCH_PIN" ] && [ -e "$ARCHIVE" ]
'

test_expect_success 'root cannot take the tree record off the archive' '
	! python3 -c "import os, sys; os.removexattr(sys.argv[1], \"security.bpf.shirudo.tree\")" \
		"$ARCHIVE" 2>/dev/null &&
	! python3 -c "import os, sys; os.setxattr(sys.argv[1], \"security.bpf.shirudo.tree\", b\"x\")" \
		"$ARCHIVE" 2>/dev/null &&
	[ "$(archive_tree)" = shirudo-test-bound ]
'

test_expect_success 'another tree that deletes the same payload is refused' '
	serve other &&
	! tree_sync "$WORK/other.json" 2>"$WORK/other.err" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-bound ] &&
	[ "$(tree_state_field last_seq)" = 1 ] &&
	[ -e "$MATCH_PIN" ]
'

test_expect_success 'past the fork, the delete of the tree it was forked from is refused' '
	serve own-2 &&
	tree_sync "$WORK/own-2.json" &&
	[ "$(report_field last_seq <"$WORK/own-2.json")" = 2 ] &&
	serve source &&
	! tree_sync "$WORK/source.json" 2>"$WORK/source.err" &&
	grep -q "phase=history_prefix" "$WORK/source.err" &&
	[ "$(tree_state_field last_seq)" = 2 ] &&
	[ -e "$MATCH_PIN" ]
'

test_expect_success 'the delete of its own tree unloads it' '
	serve own-3 &&
	tree_sync "$WORK/own-3.json" &&
	[ "$(report_field last_seq <"$WORK/own-3.json")" = 3 ] &&
	[ "$(report_field applied <"$WORK/own-3.json")" = 1 ] &&
	[ ! -e "$MATCH_PIN" ] && [ ! -e "$ARCHIVE" ]
'

test_done

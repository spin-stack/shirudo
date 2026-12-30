#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7126 -- boot restore keeps the archive of a upatch a tree loaded. The
# tree adds shirudo-test-uprobe-root, then root puts another build at its
# uprobe target and reboots. The next boot leaves the upatch out and holds
# its archive with the tree's record, which status reports at every
# boot, and the tree's state still holds the add. Neither its unload
# directive nor a load by hand takes it, and a sync leaves it held while
# the file is another build. With the build back, a sync does not load
# it while a mount covers the held archive or the archive directory, and
# the tree's delete stays pending under each: the held archive bound
# over itself, a file bound over it, and a labeled directory bound over
# the archive directory. Once nothing covers them, the next sync loads it
# again as the add the state holds and applies the delete, which drops
# the add, and a later sync loads nothing back. In a VM of its own that
# boots twice.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
: "${SHIRUDO_TEST_RESULTS:?results that outlive the reboot are required}"
PROBE=shirudo-test-uprobe-root
UPATCH="$FIXTURES/$PROBE.upatch"
UNLOAD="$FIXTURES/$PROBE.unload.upatch"
BUILD="$FIXTURES/shirudo-test-uprobe-target"
TARGET=/usr/local/lib/shirudo-test-other/uprobe-target
PINS=/run/shirudo/bpffs/upatches
ARCHIVE=/var/lib/shirudo/upatches/$PROBE.upatch
ARCHIVES=/var/lib/shirudo/upatches
HELD=$ARCHIVES/$PROBE.upatch.held
# A labeled directory of the state root's other than the archives.
LABELED=/var/lib/shirudo/config-update
WORK=$SHIRUDO_TEST_RESULTS/tree-held
SERVED="$WORK/registry"
REPO="$SERVED/shirudo/upatch-tree"
mkdir -p "$WORK"

for fixture in "$FIXTURES/bound-oci/shirudo/upatch-tree/manifests/held-2" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-bound.img" \
	"$UPATCH" "$UNLOAD" "$BUILD" ./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done

trap tree_registry_stop EXIT

# The tree's reference names the publication $1.
serve()
{
	cp "$REPO/manifests/$1" "$REPO/manifests/bound"
}

# replace_with: rename a copy of the file $1 over the uprobe target.
replace_with()
{
	mkdir -p "${TARGET%/*}" &&
	cp "$1" "$TARGET.new" &&
	mv "$TARGET.new" "$TARGET"
}

# The tree ID the file $1 records, or nothing.
recorded_tree()
{
	python3 -c '
import os, sys
try:
    sys.stdout.write(os.getxattr(sys.argv[1],
                                 "security.bpf.shirudo.tree").decode())
except OSError:
    pass
' "$1"
}

# The status and the detail of the condition $1, a line each.
condition()
{
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	python3 - "$WORK/status.json" "$1" <<'PY'
import json
import sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
row = next(c for c in status["conditions"] if c["type"] == sys.argv[2])
print(row["status"])
print(row["detail"])
PY
}

# Whether the tree's state holds an add of the upatch.
state_holds_add()
{
	python3 - "$TREE_STATE_FILE" "$PROBE" <<'PY'
import json
import sys
state = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if any(a["id"] == sys.argv[2] for a in state["adds"]) else 1)
PY
}

# Sync to the report $1.json, the warnings in $1.err.
sync_to()
{
	tree_sync "$WORK/$1.json" 2>"$WORK/$1.err"
}

by_hand()
{
	"$SHIRUDO_BIN" upatch "$1" "$2" \
		--report=- >"$WORK/$3.json" 2>"$WORK/$3.err"
}

case ${SHIRUDO_TEST_BOOT:-1} in
1)
	[ ! -e "$TREE_STATE_FILE" ] || test_skip_all "the node already follows a tree"
	rm -rf "$SERVED"
	cp -R "$FIXTURES/bound-oci" "$SERVED"
	tree_configure bound
	tree_registry_start "$SERVED" "$WORK"
	test_expect_success 'the tree loads a upatch that probes a file on the root disk' '
		replace_with "$BUILD" &&
		serve held-1 &&
		tree_sync "$WORK/held-1.json" &&
		[ "$(report_field applied <"$WORK/held-1.json")" = 1 ] &&
		[ -d "$PINS/$PROBE" ] &&
		[ "$(recorded_tree "$ARCHIVE")" = shirudo-test-bound ]
	'
	test_expect_success 'root puts another build at the uprobe target' '
		replace_with /bin/true
	'
	;;
2)
	tree_registry_start "$SERVED" "$WORK"
	test_expect_success 'the restore holds the archive with the tree record' '
		[ ! -e "$PINS/$PROBE" ] && [ ! -e "$ARCHIVE" ] &&
		[ "$(recorded_tree "$HELD")" = shirudo-test-bound ] &&
		[ "$(tree_state_field last_seq)" = 1 ] &&
		journalctl -b -u shirudo-initrd.service --no-pager \
			>"$WORK/journal" 2>/dev/null &&
		grep -qF "boot-restore: $PROBE is not restored and its archive is held for its tree, its uprobe target $TARGET is another build" \
			"$WORK/journal"
	'
	test_expect_success 'status names the file the upatch was left out for' '
		condition BinariesCovered >"$WORK/covered" &&
		[ "$(sed -n 1p "$WORK/covered")" = WARN ] &&
		sed -n 2p "$WORK/covered" |
			grep -qF "$PROBE on $TARGET (not restored at boot: another build)"
	'
	test_expect_success 'a restore that finds the archive held keeps the target it names' '
		"$SHIRUDO_BIN" init >/dev/null 2>"$WORK/init.err" &&
		condition BinariesCovered >"$WORK/covered-held" &&
		[ "$(sed -n 1p "$WORK/covered-held")" = WARN ] &&
		sed -n 2p "$WORK/covered-held" |
			grep -qF "$PROBE on $TARGET (not restored at boot: another build)"
	'
	test_expect_success 'root cannot remove or rename the held archive' '
		! rm -f "$HELD" 2>/dev/null &&
		! mv "$HELD" "$ARCHIVE" 2>/dev/null &&
		[ -e "$HELD" ] && [ ! -e "$ARCHIVE" ]
	'
	test_expect_success 'its signed unload directive, applied by hand, is refused' '
		! by_hand unload "$UNLOAD" unload &&
		[ "$(report_field category <"$WORK/unload.json")" = tree_bound ] &&
		[ -e "$HELD" ]
	'
	test_expect_success 'a load by hand does not replace the held archive' '
		replace_with "$BUILD" &&
		! by_hand load "$UPATCH" load &&
		[ "$(report_field category <"$WORK/load.json")" = tree_bound ] &&
		[ ! -e "$PINS/$PROBE" ] && [ ! -e "$ARCHIVE" ] &&
		[ "$(recorded_tree "$HELD")" = shirudo-test-bound ]
	'
	test_expect_success 'a sync keeps it held while the file is another build' '
		replace_with /bin/true &&
		tree_sync "$WORK/held-other.json" &&
		[ ! -e "$PINS/$PROBE" ] && [ ! -e "$ARCHIVE" ] && [ -e "$HELD" ]
	'
	test_expect_success 'the tree state still holds the add' '
		state_holds_add
	'
	test_expect_success 'with the build back, a sync does not load it under a mount' '
		replace_with "$BUILD" &&
		mount --bind "$HELD" "$HELD" &&
		sync_to held-self &&
		umount "$HELD" &&
		grep -qF "bpm tree sync: cannot load the held archive of $PROBE again for the tree shirudo-test-bound: Invalid cross-device link" \
			"$WORK/held-self.err" &&
		mount --bind "$LABELED" "$ARCHIVES" &&
		sync_to held-dir &&
		umount "$ARCHIVES" &&
		grep -qF "bpm tree sync: cannot load the held archive of $PROBE again for the tree shirudo-test-bound: Invalid cross-device link" \
			"$WORK/held-dir.err" &&
		[ ! -e "$PINS/$PROBE" ] && [ ! -e "$ARCHIVE" ] && [ -e "$HELD" ]
	'
	test_expect_success 'the held archive bound over itself stalls the delete' '
		serve held-2 &&
		mount --bind "$HELD" "$HELD" &&
		! sync_to held-pending &&
		umount "$HELD" &&
		grep -qF "cannot read the tree recorded for $PROBE: Invalid cross-device link" \
			"$WORK/held-pending.err" &&
		[ "$(tree_state_field last_seq)" = 1 ] && state_holds_add &&
		[ ! -e "$PINS/$PROBE" ] && [ -e "$HELD" ]
	'
	test_expect_success 'a file bound over the held archive stalls the delete' '
		cp "$UPATCH" /run/shirudo-test-held.upatch &&
		mount --bind /run/shirudo-test-held.upatch "$HELD" &&
		! sync_to held-bound &&
		umount "$HELD" &&
		grep -qF "cannot read the tree recorded for $PROBE: Invalid cross-device link" \
			"$WORK/held-bound.err" &&
		[ "$(tree_state_field last_seq)" = 1 ] && state_holds_add &&
		[ "$(recorded_tree "$HELD")" = shirudo-test-bound ]
	'
	test_expect_success 'a labeled directory bound over the archives stalls the delete' '
		mount --bind "$LABELED" "$ARCHIVES" &&
		! sync_to held-dir-pending &&
		umount "$ARCHIVES" &&
		grep -qF "cannot read the tree recorded for $PROBE: Invalid cross-device link" \
			"$WORK/held-dir-pending.err" &&
		[ "$(tree_state_field last_seq)" = 1 ] && state_holds_add &&
		[ ! -e "$PINS/$PROBE" ] &&
		[ "$(recorded_tree "$HELD")" = shirudo-test-bound ]
	'
	test_expect_success 'once nothing covers it, the sync loads it again and applies the delete' '
		sync_to held-2 &&
		grep -qF "$HELD is loaded again for the tree shirudo-test-bound" \
			"$WORK/held-2.err" &&
		[ "$(report_field applied <"$WORK/held-2.json")" = 1 ] &&
		[ "$(tree_state_field last_seq)" = 2 ] && ! state_holds_add &&
		[ ! -e "$PINS/$PROBE" ] && [ ! -e "$ARCHIVE" ] && [ ! -e "$HELD" ] &&
		[ "$(condition UpatchesMeasured | sed -n 1p)" = OK ] &&
		[ "$(condition BinariesCovered | sed -n 1p)" = OK ]
	'
	test_expect_success 'a later sync loads nothing back' '
		sync_to held-after &&
		[ ! -e "$PINS/$PROBE" ] && [ ! -e "$ARCHIVE" ] && [ ! -e "$HELD" ]
	'
	umount "$HELD" 2>/dev/null || :
	umount "$ARCHIVES" 2>/dev/null || :
	rm -f /run/shirudo-test-held.upatch
	rm -rf "${TARGET%/*}"
	;;
*)
	test_expect_success 'the test knows the boot it runs in' 'false'
	;;
esac
test_done

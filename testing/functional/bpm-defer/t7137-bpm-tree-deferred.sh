#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7137 -- boot restore leaves a upatch signed to only observe for the
# next sync of the tree that loaded it, and no other. A tree loads one
# that is marked and two that are not, and one that is marked is loaded
# by hand. Root cannot make a held archive of any of them, nor write a
# tree's record on one; the fault helper does, to the archive of one that
# is not marked and to the one loaded by hand. The next boot leaves the
# tree's marked one to its sync, on record as deferred, and restores the
# rest but the one whose archive bears the name of a held one: that one
# is on record nowhere, and status is degraded for it. The init event is
# that of a boot that deferred the upatch, and not of one that restored
# it. A sync that a mount keeps from the archive tells status; the next
# loads what is held with no registry to answer. In a separate VM that
# boots twice.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
: "${SHIRUDO_TEST_RESULTS:?results that outlive the reboot are required}"
FAULT=/run/shirudo/runtime/usr/bin/shirudo-image-fault
[ -x "$FAULT" ] || test_skip_all "the runtime image has no fault helper"
OBSERVER=shirudo-test-observer
BY_HAND=shirudo-test-observer-hand
MATCH=shirudo-test-tree-match
SKIP=shirudo-test-tree-skip
PINS=/run/shirudo/bpffs/upatches
ARCHIVES=/var/lib/shirudo/upatches
EVENTLOG=/var/lib/shirudo/eventlog
HELD=$ARCHIVES/$OBSERVER.upatch.held
NONCE=00112233445566778899aabbccddeeff
WORK=$SHIRUDO_TEST_RESULTS/tree-deferred
SERVED="$WORK/registry"
REPO="$SERVED/shirudo/upatch-tree"
mkdir -p "$WORK"

for fixture in "$FIXTURES/bound-oci/shirudo/upatch-tree/manifests/defer-1" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-bound.img" \
	"$FIXTURES/$OBSERVER.upatch" "$FIXTURES/$BY_HAND.upatch" \
	"$FIXTURES/$MATCH.upatch" "$FIXTURES/$SKIP.upatch" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done

trap tree_registry_stop EXIT

loaded()
{
	for name in "$@"; do
		[ -d "$PINS/$name" ] && [ -e "$ARCHIVES/$name.upatch" ] ||
			return 1
	done
}

# tree_record <file> [<tree>]: print the tree the file records, or write it.
tree_record()
{
	python3 -c '
import os, sys
name = "security.bpf.shirudo.tree"
if len(sys.argv) > 2:
    os.setxattr(sys.argv[1], name, sys.argv[2].encode())
else:
    print(os.getxattr(sys.argv[1], name).decode())
' "$@"
}

payload()
{
	"$SHIRUDO_BIN" upatch info --json "$FIXTURES/$1.upatch" |
		report_field payload_sha256
}

# in_init <set|deferred>: the names this boot's init event lists there.
in_init()
{
	python3 - "$EVENTLOG" "$1" <<'PY'
import json
import sys
records = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
event = [r for r in records if r["type"] == "init"][-1]
print(" ".join(sorted(m["name"] for m in event.get(sys.argv[2], []))))
PY
}

# The names status lists as deferred.
in_status()
{
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(" ".join(m["name"] for m in json.load(sys.stdin)["deferred"]))'
}

# The status and the detail of BinariesCovered, a line each.
covered()
{
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
row = next(c for c in json.load(sys.stdin)["conditions"]
           if c["type"] == "BinariesCovered")
print(row["status"])
print(row["detail"])'
}

# The register's word on this boot in $WORK/evidence.json. A target takes
# no --cert, so what the init event covers is for covers() to say.
attest()
{
	"$SHIRUDO_BIN" attest --nonce="$NONCE" \
		--output="$WORK/evidence.json" &&
	"$SHIRUDO_BIN" attest verify --evidence="$WORK/evidence.json" \
		--nonce="$NONCE" --allow-runtime-events \
		--ak-name="$(report_field ak.name <"$WORK/evidence.json")" \
		>"$WORK/report" 2>&1 &&
	grep -qx "Verdict: *OK" "$WORK/report"
}

# covers <prefix>: whether the init event in the evidence is that of a
# boot that restored $BY_HAND and $MATCH and has the observer on a line
# with <prefix>, "deferred " or "", by the formula of
# internals/measurement-register.rst.
covers()
{
	python3 - "$WORK/evidence.json" "$1" "$OBSERVER" \
		"$(payload $OBSERVER)" "$BY_HAND" "$(payload $BY_HAND)" \
		"$MATCH" "$(payload $MATCH)" <<'PY'
import hashlib
import json
import sys
path, prefix, *members = sys.argv[1:]
event = [r for r in json.load(open(path, encoding="utf-8"))["eventlog"]
         if r["type"] == "init"][-1]
lines = [f"{members[1]} {members[0]}\n", f"{members[3]} {members[2]}\n",
         f"{members[5]} {members[4]}\n"]
lines[0] = prefix + lines[0]
listing = "".join(line for _, line in sorted(zip(members[::2], lines)))
digest = hashlib.sha256(
    b"shirudo-init\0" + bytes.fromhex(event["cert_sha256"]) +
    hashlib.sha256(listing.encode()).digest() +
    bytes.fromhex(event["tree_root"])).hexdigest()
sys.exit(digest != event["digest"])
PY
}

case ${SHIRUDO_TEST_BOOT:-1} in
1)
	[ ! -e "$TREE_STATE_FILE" ] || test_skip_all "the node already follows a tree"
	rm -rf "$SERVED"
	cp -R "$FIXTURES/bound-oci" "$SERVED"
	cp "$REPO/manifests/defer-1" "$REPO/manifests/bound"
	tree_configure bound
	tree_registry_start "$SERVED" "$WORK"
	test_expect_success 'the tree loads three upatches, and root one by hand' '
		tree_sync "$WORK/defer-1.json" &&
		[ "$(report_field applied <"$WORK/defer-1.json")" = 3 ] &&
		"$SHIRUDO_BIN" upatch load "$FIXTURES/$BY_HAND.upatch" &&
		loaded "$OBSERVER" "$MATCH" "$SKIP" "$BY_HAND"
	'
	test_expect_success 'one is marked as observing only for the tree, one for the hand' '
		for name in "$OBSERVER" "$BY_HAND" "$MATCH" "$SKIP"; do
			"$SHIRUDO_BIN" upatch info --json "$ARCHIVES/$name.upatch" |
				report_field observes_only
		done >"$WORK/marks" &&
		printf "True\nTrue\nFalse\nFalse\n" | cmp - "$WORK/marks"
	'
	test_expect_success 'root cannot hold, edit or give a tree to an archive' '
		! mv "$ARCHIVES/$SKIP.upatch" "$ARCHIVES/$SKIP.upatch.held" 2>/dev/null &&
		! cp "$ARCHIVES/$SKIP.upatch" "$ARCHIVES/$SKIP.upatch.held" 2>/dev/null &&
		! (: >>"$ARCHIVES/$SKIP.upatch") 2>/dev/null &&
		! tree_record "$ARCHIVES/$BY_HAND.upatch" shirudo-test-bound 2>/dev/null &&
		! (: >>"$TREE_STATE_FILE") 2>/dev/null &&
		loaded "$SKIP" "$BY_HAND"
	'
	test_expect_success 'the fault helper holds one, and gives the tree the other' '
		"$FAULT" archive-hold "$SKIP" &&
		"$FAULT" archive-tree "$BY_HAND" shirudo-test-bound &&
		[ -e "$ARCHIVES/$SKIP.upatch.held" ] &&
		[ "$(tree_record "$ARCHIVES/$BY_HAND.upatch")" = shirudo-test-bound ]
	'
	;;
2)
	test_expect_success 'the restore leaves the marked one to its tree' '
		[ ! -e "$PINS/$OBSERVER" ] &&
		[ ! -e "$ARCHIVES/$OBSERVER.upatch" ] &&
		[ "$(tree_record "$HELD")" = shirudo-test-bound ] &&
		journalctl -b -u shirudo-initrd.service --no-pager \
			>"$WORK/journal" 2>/dev/null &&
		grep -qF "boot-restore: $OBSERVER only observes and is left for the tree shirudo-test-bound to load" \
			"$WORK/journal"
	'
	test_expect_success 'it restores what is not marked, and what no sync would load' '
		loaded "$MATCH" "$BY_HAND"
	'
	test_expect_success 'the init event tells the deferred from the missing one' '
		[ "$(in_init set)" = "$BY_HAND $MATCH" ] &&
		[ "$(in_init deferred)" = "$OBSERVER" ] &&
		[ ! -e "$PINS/$SKIP" ]
	'
	test_expect_success 'status lists the deferred one, and warns of the other alone' '
		[ "$(in_status)" = "$OBSERVER" ] &&
		"$SHIRUDO_BIN" status >"$WORK/status" &&
		grep -A1 "^Deferred to the next tree sync:" "$WORK/status" |
			grep -q "$OBSERVER  *$(payload $OBSERVER)" &&
		covered >"$WORK/covered" &&
		[ "$(sed -n 1p "$WORK/covered")" = WARN ] &&
		grep -qF "$SKIP on $ARCHIVES/$SKIP.upatch.held (held for its tree)" \
			"$WORK/covered" &&
		! grep -q "$OBSERVER" "$WORK/covered"
	'
	test_expect_success 'the evidence has it deferred, not restored and not loaded' '
		attest &&
		covers "deferred " &&
		! covers "" &&
		! grep -q "event after boot: upatch_load $OBSERVER" \
			"$WORK/report"
	'
	test_expect_success 'root cannot remove, rename or change the held archive' '
		! rm -f "$HELD" 2>/dev/null &&
		! mv "$HELD" "$ARCHIVES/$OBSERVER.upatch" 2>/dev/null &&
		! tree_record "$HELD" other 2>/dev/null &&
		! (: >>"$HELD") 2>/dev/null &&
		[ "$(tree_record "$HELD")" = shirudo-test-bound ]
	'
	test_expect_success 'a second init leaves it deferred' '
		"$SHIRUDO_BIN" init >/dev/null 2>"$WORK/init.err" &&
		[ "$(in_status)" = "$OBSERVER" ] &&
		covered >"$WORK/covered-init" &&
		cmp "$WORK/covered" "$WORK/covered-init"
	'
	test_expect_success 'a sync a mount keeps from it tells status' '
		mount --bind "$HELD" "$HELD" &&
		! tree_sync "$WORK/mount.json" 2>"$WORK/mount.err" &&
		umount "$HELD" &&
		grep -qF "cannot load the held archive of $OBSERVER again for the tree shirudo-test-bound: Invalid cross-device link" \
			"$WORK/mount.err" &&
		[ ! -e "$PINS/$OBSERVER" ] && [ "$(in_status)" = "$OBSERVER" ] &&
		covered >"$WORK/covered" &&
		[ "$(sed -n 1p "$WORK/covered")" = WARN ] &&
		grep -qF "$OBSERVER on $HELD (not loaded by its tree" \
			"$WORK/covered"
	'
	test_expect_success 'the next sync loads it with no registry to answer' '
		! tree_sync "$WORK/sync.json" 2>"$WORK/sync.err" &&
		grep -qF "$HELD is loaded again for the tree shirudo-test-bound" \
			"$WORK/sync.err" &&
		loaded "$OBSERVER" "$MATCH" "$SKIP" "$BY_HAND" &&
		[ ! -e "$HELD" ] && [ -z "$(in_status)" ] &&
		[ "$(covered | sed -n 1p)" = OK ]
	'
	test_expect_success 'the evidence says it was loaded since' '
		attest &&
		covers "deferred " &&
		grep -q "event after boot: upatch_load $OBSERVER" "$WORK/report"
	'
	umount "$HELD" 2>/dev/null || :
	;;
*)
	test_expect_success 'the test knows the boot it runs in' 'false'
	;;
esac
test_done

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7120 -- a node follows a tree that bpm tree create published without
# operations. Told by its signed config to follow it, the node leaves the
# tree it is on, unloading what that tree loaded, and joins the empty one
# at sequence number 0: it records the tree and its first generation,
# measures the unloads and the leave, and loads nothing. A
# second sync changes nothing. Once bpm tree append has added the first
# operation, in a segment of generation 2 that the head of generation 3
# names, the node applies it as sequence number 1, its status and
# evidence hold, and a delete takes the upatch out again. The bundle
# published the tree on the operator host, in the registry of the segment
# tree. After t7119, on the tree it left the node on.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
SOURCE="$FIXTURES/segments-oci"
EVENTLOG=/var/lib/shirudo/eventlog
NAME=shirudo-test-seg-match
PINS=/run/shirudo/bpffs/upatches
PIN=$PINS/$NAME
NONCE=0102030405060708
WORK=$(mktemp -d)
SERVED="$WORK/registry"
REPO="$SERVED/shirudo/empty"
SERVER_PID=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/empty/manifests/g1" \
	"$SOURCE/shirudo/empty/manifests/g2" \
	"$SOURCE/shirudo/empty/manifests/g3" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-empty.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing empty tree fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-tree ] &&
	[ "$(tree_state_field last_seq)" = 3 ] ||
	test_skip_all "tree state is not where t7119 leaves it"
PORT=$(cat "$SOURCE/port")

cleanup()
{
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT

# Have the registry serve the publication $1 of the tree, what create or
# an append left, at the reference the node follows.
serve()
{
	cp "$REPO/manifests/$1" "$REPO/manifests/empty"
}

# The eventlog's records from line $1 on, one a line: the type, then what
# a upatch record names and why, or what a tree record names.
events_from() {
	python3 - "$EVENTLOG" "$1" <<-'PY'
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	for line in lines[int(sys.argv[2]):]:
	    r = json.loads(line)
	    if "upatch" in r:
	        print(r["type"], r["upatch"]["name"], r.get("reason", "-"))
	    elif "tree" in r:
	        print(r["type"], r["tree"]["seq"], r["tree"]["id"])
	    elif "leave" in r:
	        print(r["type"], r["leave"]["tree_id"], r["leave"]["last_seq"],
	              r["leave"]["projection_root"])
	    else:
	        print(r["type"])
	PY
}

cp -R "$SOURCE" "$SERVED"
serve g1
python3 ./helper/test-oci-registry.py --root "$SERVED" --port "$PORT" \
	--log "$WORK/requests.log" --ready-file "$WORK/ready" &
SERVER_PID=$!
for _ in 1 2 3 4 5; do
	[ -e "$WORK/ready" ] && break
	sleep 1
done
[ -e "$WORK/ready" ] || test_skip_all "the registry of the empty tree did not start"

test_expect_success 'the node leaves its tree for one without operations' '
	root=$(tree_state_field projection_root) &&
	for name in shirudo-test-tree-match shirudo-test-tree-skip; do
		[ ! -e "$PINS/$name/link" ] ||
			echo "upatch_unload $name tree_leave" || return 1
	done >"$WORK/expected" &&
	before=$(wc -l <"$EVENTLOG") &&
	tree_configure empty &&
	tree_sync "$WORK/joined.json" &&
	{
		[ "$(tree_state_field tree_id)" = shirudo-test-empty ] &&
		[ "$(tree_state_field generation)" = 1 ] &&
		[ "$(tree_state_field last_seq)" = 0 ] &&
		[ "$(report_field last_seq <"$WORK/joined.json")" = 0 ] &&
		[ "$(report_field applied <"$WORK/joined.json")" = 0 ] ||
		{ cat "$TREE_STATE_FILE" "$WORK/joined.json" >&2; false; }
	} &&
	[ ! -e "$PIN" ] &&
	events_from "$before" >"$WORK/events" &&
	echo "tree_leave shirudo-test-tree 3 $root" >>"$WORK/expected" &&
	diff -u "$WORK/expected" "$WORK/events" >&2
'

test_expect_success 'a second sync of the empty tree changes nothing' '
	cp "$TREE_STATE_FILE" "$WORK/state" &&
	before=$(wc -l <"$EVENTLOG") &&
	tree_sync "$WORK/again.json" &&
	[ "$(report_field applied <"$WORK/again.json")" = 0 ] &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ] &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state"
'

test_expect_success 'the first operation of the tree is applied as sequence number 1' '
	serve g2 &&
	before=$(wc -l <"$EVENTLOG") &&
	tree_sync "$WORK/first.json" &&
	[ "$(tree_state_field generation)" = 3 ] &&
	[ "$(report_field last_seq <"$WORK/first.json")" = 1 ] &&
	[ "$(report_field applied <"$WORK/first.json")" = 1 ] &&
	[ -d "$PIN" ] &&
	events_from "$before" >"$WORK/events" &&
	cat >"$WORK/expected" <<-EOF &&
	upatch_load $NAME -
	tree_op 1 $NAME
	EOF
	diff -u "$WORK/expected" "$WORK/events" >&2
'

test_expect_success 'status and the evidence hold on the tree' '
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	[ "$(report_field status <"$WORK/status.json")" = ok ] &&
	"$SHIRUDO_BIN" attest --nonce="$NONCE" --output="$WORK/evidence.json" &&
	ak=$(python3 -c "
import json, sys
print(json.load(open(sys.argv[1]))[\"ak\"][\"name\"])" "$WORK/evidence.json") &&
	"$SHIRUDO_BIN" attest verify --evidence="$WORK/evidence.json" \
		--nonce="$NONCE" --ak-name="$ak" \
		--allow-runtime-events >"$WORK/report" &&
	grep -qx "Verdict: *OK" "$WORK/report"
'

test_expect_success 'a delete takes the upatch out again' '
	serve g3 &&
	tree_sync "$WORK/deleted.json" &&
	[ "$(report_field last_seq <"$WORK/deleted.json")" = 2 ] &&
	[ "$(report_field applied <"$WORK/deleted.json")" = 1 ] &&
	[ ! -e "$PIN" ]
'

test_done

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7123 -- a tree that adds more upatches than a target holds does not
# wedge the node. The test build lowers what a target holds, 4096
# upatches, to the number the fixture names, and the tree adds one upatch
# more, each one every node selects. A node that follows it append by
# append fills up, and the load of the next upatch is refused before it
# changes anything (upatches_full): the sync stops at that operation,
# again on the next run, and so does a load by hand. The records still
# fold, so status holds. An unload by hand of a upatch the tree loaded is
# refused (tree_bound), and a signed config that names another tree takes
# the node off, with every upatch of the tree unloaded. The test prints
# how long the loads and the unloads took. In a VM of its own, on a node
# that follows no tree, and only when the family is named: it loads
# every upatch a target holds, one TPM extend each.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
SOURCE="$FIXTURES/segments-oci"
EVENTLOG=/var/lib/shirudo/eventlog
PINS=/run/shirudo/bpffs/upatches
FIRST=shirudo-test-limit-0001
WORK=$(mktemp -d)
SERVED="$WORK/registry"
LIMIT="$SERVED/shirudo/limit/manifests"
SERVER_PID=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/limit/cap" \
	"$SOURCE/shirudo/limit/appends" \
	"$SOURCE/shirudo/empty/manifests/g1" \
	"$FIXTURES/$FIRST.unload.upatch" \
	"$FIXTURES/many/shirudo-test-many-01.upatch" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-limit.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-empty.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing limit fixture: $fixture"
done
[ ! -e "$TREE_STATE_FILE" ] || test_skip_all "the node follows a tree already"
PORT=$(cat "$SOURCE/port")
CAP=$(cat "$SOURCE/shirudo/limit/cap")
APPENDS=$(cat "$SOURCE/shirudo/limit/appends")
LAST=$(printf "shirudo-test-limit-%04d" $((CAP + 1)))
OVER=$(printf "g%02d" "$APPENDS")

cleanup()
{
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT

loaded()
{
	ls "$PINS" | wc -l
}

sync_err()
{
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
		--report "$WORK/$1.json" >/dev/null 2>"$WORK/$1.err"
}

# How many records of type $1 the eventlog holds from line $2 on.
records_from()
{
	tail -n "+$(($2 + 1))" "$EVENTLOG" | grep -c "\"type\":\"$1\"" || :
}

# The two trees of the fixture registry that the node follows here.
mkdir -p "$SERVED/shirudo"
cp -R "$SOURCE/shirudo/limit" "$SOURCE/shirudo/empty" "$SERVED/shirudo/"
cp "$SERVED/shirudo/empty/manifests/g1" "$SERVED/shirudo/empty/manifests/empty"
python3 ./helper/test-oci-registry.py --root "$SERVED" --port "$PORT" \
	--log "$WORK/requests.log" --ready-file "$WORK/ready" &
SERVER_PID=$!
for _ in 1 2 3 4 5; do
	[ -e "$WORK/ready" ] && break
	sleep 1
done
[ -e "$WORK/ready" ] || test_skip_all "the registry did not start"

test_expect_success 'a node loads as many upatches of the tree as a target holds' '
	tree_configure limit >/dev/null &&
	start=$(date +%s) &&
	for g in $(seq $((APPENDS - 1))); do
		g=$(printf "g%02d" "$g") &&
		cp "$LIMIT/$g" "$LIMIT/limit" &&
		sync_err "$g" ||
		{ tail -n 4 "$WORK/$g.err" >&2; return 1; }
	done &&
	echo $(($(date +%s) - start)) >"$WORK/loads" &&
	[ "$(tree_state_field last_seq)" = "$CAP" ] &&
	[ "$(loaded)" = "$CAP" ] &&
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	[ "$(report_field status <"$WORK/status.json")" = ok ]
'
[ ! -s "$WORK/loads" ] || echo "# $CAP loads took $(cat "$WORK/loads") s"

test_expect_success 'the sync stops at the operation that adds one more' '
	cp "$LIMIT/$OVER" "$LIMIT/limit" &&
	! sync_err join &&
	{
		grep -q "$CAP upatches are loaded, the most a target holds" \
			"$WORK/join.err" &&
		grep -q "upatch_install failed at seq " "$WORK/join.err" &&
		[ "$(tree_state_field last_seq)" = "$CAP" ] &&
		[ "$(loaded)" = "$CAP" ] ||
		{ tail -n 4 "$WORK/join.err" >&2; false; }
	} &&
	[ ! -e "$PINS/$LAST" ]
'

test_expect_success 'the next sync stops at the same operation and changes nothing' '
	cp "$TREE_STATE_FILE" "$WORK/state" &&
	before=$(wc -l <"$EVENTLOG") &&
	! sync_err again &&
	grep -q "upatch_install failed at seq " "$WORK/again.err" &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state" &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ] &&
	[ "$(loaded)" = "$CAP" ]
'

test_expect_success 'a load by hand is refused with upatches_full before it changes anything' '
	before=$(wc -l <"$EVENTLOG") &&
	category=$("$SHIRUDO_BIN" upatch load \
		"$FIXTURES/many/shirudo-test-many-01.upatch" \
		--report=- 2>/dev/null | report_field category) &&
	[ "$category" = upatches_full ] &&
	[ ! -e "$PINS/shirudo-test-many-01" ] &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ]
'

test_expect_success 'an unload by hand of a upatch the tree loaded is refused with tree_bound' '
	before=$(wc -l <"$EVENTLOG") &&
	category=$("$SHIRUDO_BIN" upatch unload \
		"$FIXTURES/$FIRST.unload.upatch" \
		--report=- 2>/dev/null | report_field category) &&
	[ "$category" = tree_bound ] &&
	[ -d "$PINS/$FIRST" ] &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ] &&
	[ "$(loaded)" = "$CAP" ]
'

test_expect_success 'a config that names another tree takes the node off, with every upatch unloaded' '
	before=$(wc -l <"$EVENTLOG") &&
	tree_configure empty >/dev/null &&
	start=$(date +%s) &&
	tree_sync "$WORK/moved.json" &&
	echo $(($(date +%s) - start)) >"$WORK/unloads" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-empty ] &&
	[ "$(loaded)" = 0 ] &&
	[ ! -e /var/lib/shirudo/bpm/tree-leaving.json ] &&
	[ "$(records_from upatch_unload "$before")" = "$CAP" ] &&
	[ "$(records_from tree_leave "$before")" = 1 ]
'
[ ! -s "$WORK/unloads" ] ||
	echo "# the leave with $CAP unloads took $(cat "$WORK/unloads") s"

test_expect_success 'status holds on the tree the node moved to' '
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	[ "$(report_field status <"$WORK/status.json")" = ok ]
'

test_done

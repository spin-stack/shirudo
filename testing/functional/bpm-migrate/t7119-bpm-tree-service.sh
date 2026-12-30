#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7119 -- a subscription that names a tree service. Without a service to
# answer, the sync fails under assignment_fetch and the node keeps its
# tree and what the tree loaded; a subscription that names a service and
# a reference, a repository and a service's authority, or an authority
# the config image does not hold is refused before the node asks anyone.
# Then tree-mock.py answers, which the test starts on 127.0.0.1 and stops
# again: a node the service assigns no tree syncs nothing; an assignment
# without a reference, a status 503, an assignment past 4 KiB and a
# service under another authority fail the sync and leave the node as it
# was; a service does not move the node to a tree that does not accept
# the one it follows; the node syncs the tree a service assigns it,
# asking with the name of its attestation key and its tenant's token;
# a move stopped after the leave has the node on the tree it joins, at
# the generation the leave checked and with nothing applied, from where
# a service sends it neither to a tree that does not accept that one nor
# to an older generation of it; and the next sync finishes the move, with
# the unloads and the one tree_leave event of any leave.
# After t7118, on the tree it left the node on.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
KEYS=$SHIRUDO_TEST_KEY_FIXTURES
REGISTRY="$FIXTURES/tree-oci"
REPOSITORY=oci://127.0.0.1:5443/shirudo/upatch-tree
MOCK=$(pwd)/helper/tree-mock.py
PINS=/run/shirudo/bpffs/upatches
EVENTLOG=/var/lib/shirudo/eventlog
WORK=$(mktemp -d)
SERVED="$WORK/registry"
MOVE="$SERVED/shirudo/upatch-tree-move/manifests/accepting"
STOPPED=

for image in service-down service-up service-reference service-outside \
	oci-ca migrate-a2; do
	[ -s "$KEYS/config-tree-$image.img" ] ||
		test_skip_all "missing config fixture: config-tree-$image"
done
for fixture in "$MOCK" "$KEYS/enroll-server.pem" "$KEYS/enroll-server.key" \
	"$KEYS/tenant-token" \
	"$REGISTRY/shirudo/upatch-tree-move/manifests/accepting"; do
	[ -s "$fixture" ] || test_skip_all "missing fixture: $fixture"
done
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ "$(tree_state_field tree_id)" = shirudo-test-tree ] &&
	[ "$(tree_state_field last_seq)" = 3 ] ||
	test_skip_all "tree state is not where t7118 leaves it"

# Under the library's errexit a failing step would end the cleanup. The
# move loads what the trees deliver again, which only a delete of the
# tree or a leave unloads: t7120 leaves the tree and unloads it.
cleanup()
{
	[ ! -s "$WORK/mock.pid" ] ||
		kill "$(cat "$WORK/mock.pid")" 2>/dev/null || true
	tree_registry_stop
	rm -rf "$WORK"
}
trap cleanup EXIT
# A copy, which takes the file that holds a request of the registry.
cp -R "$REGISTRY" "$SERVED"
tree_registry_start "$SERVED" "$WORK"
cp "$TREE_STATE_FILE" "$WORK/state"

# What is loaded, by name.
loaded() {
	ls "$PINS" | sort
}
loaded >"$WORK/loaded"

# tree_sync, with what it says kept in $1.
tree_sync_err() {
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync 2>"$1" >/dev/null
}

# The node is on its tree with what the tree loaded, and leaves nothing.
node_same() {
	cmp -s "$TREE_STATE_FILE" "$WORK/state" &&
		loaded | cmp -s - "$WORK/loaded" &&
		[ ! -e /var/lib/shirudo/bpm/tree-leaving.json ]
}

# The node is as it was, and asked the registry nothing.
node_kept() {
	node_same && ! grep -q "/v2/" "$WORK/requests.log"
}

# Another authority's certificate for the service's address.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
	-keyout "$WORK/other.key" -out "$WORK/other.pem" -days 1 \
	-subj /CN=t7119-other -addext subjectAltName=IP:127.0.0.1 \
	>/dev/null 2>&1 || test_skip_all "openssl makes no certificate"

mock_stop() {
	[ -s "$WORK/mock.pid" ] || return 0
	pid=$(cat "$WORK/mock.pid")
	rm -f "$WORK/mock.pid"
	kill "$pid" 2>/dev/null || return 0
	i=0
	while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 100 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	! kill -0 "$pid" 2>/dev/null
}

# mock_start <mode> [<tree-id> <repository> <reference> [<cert> <key>]]:
# the service on the port config-tree-service-up names, with an empty
# log. It assigns the tree the node is on unless told another.
mock_start() {
	mock_stop &&
	rm -rf "$WORK/log" "$WORK/port" &&
	mkdir "$WORK/log" &&
	{
		python3 "$MOCK" "$1" 15448 "$WORK/port" "$WORK/log" \
			"${2:-shirudo-test-tree}" "${3:-$REPOSITORY}" \
			"${4:-updated}" "${5:-$KEYS/enroll-server.pem}" \
			"${6:-$KEYS/enroll-server.key}" >"$WORK/mock.out" 2>&1 &
		echo $! >"$WORK/mock.pid"
	} &&
	i=0 &&
	while [ ! -s "$WORK/port" ] && [ "$i" -lt 100 ]; do
		sleep 0.1
		i=$((i + 1))
	done &&
	[ -s "$WORK/port" ] || {
		cat "$WORK/mock.out" >&2
		return 1
	}
}

# The queries the service received.
queries() {
	find "$WORK/log" -name "*-query.json" | wc -l
}

# A member of the JSON object in file $1.
field() {
	python3 -c 'import json, sys
print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

# The tree and seq of each tree_leave event past line $1 of the eventlog.
leaves_from() {
	python3 -c 'import json, sys
for line in open(sys.argv[1]).read().splitlines()[int(sys.argv[2]):]:
    r = json.loads(line)
    if r["type"] == "tree_leave":
        print(r["leave"]["tree_id"], r["leave"]["last_seq"])' "$EVENTLOG" "$1"
}

# Wait until the registry holds the request the file $1 marks.
request_held()
{
	for _ in $(seq 100); do
		[ -e "$1" ] && return 0
		sleep 0.1
	done
	return 1
}

# service_sync <file>: a sync, with all it says kept in the file.
service_sync() {
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync >"$1" 2>&1
}

test_expect_success 'a tree service that does not answer leaves the node on its tree' '
	tree_configure service-down &&
	! tree_sync_err "$WORK/down.err" &&
	grep -q "assignment_fetch failed: " "$WORK/down.err" &&
	node_kept
'

test_expect_success 'a service names the reference itself' '
	tree_configure service-reference &&
	! tree_sync_err "$WORK/reference.err" &&
	grep -q "bpm tree sync: tree_config failed: Invalid argument" "$WORK/reference.err" &&
	! grep -q "assignment_[a-z]* failed" "$WORK/reference.err" &&
	node_kept
'

test_expect_success 'the authority of a service is read from the config image' '
	tree_configure service-outside &&
	! tree_sync_err "$WORK/outside.err" &&
	grep -q "ca_file /etc/ssl/certs/ca-certificates.crt cannot be read from the config image" \
		"$WORK/outside.err" &&
	! grep -q "assignment_[a-z]* failed" "$WORK/outside.err" &&
	node_kept
'

test_expect_success 'a repository takes no authority of a service' '
	tree_configure oci-ca &&
	! tree_sync_err "$WORK/oci.err" &&
	grep -q "bpm tree sync: tree_config failed: Invalid argument" "$WORK/oci.err" &&
	node_kept
'

test_expect_success 'a node the service assigns no tree syncs nothing and reports it' '
	tree_configure service-up &&
	mock_start unassigned &&
	echo stale >"$WORK/unassigned.json" &&
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
		--report "$WORK/unassigned.json" >"$WORK/unassigned.out" 2>&1 &&
	grep -q "the tree service assigns this node no tree" \
		"$WORK/unassigned.out" &&
	test "$(field "$WORK/unassigned.json" assigned)" = False &&
	test "$(field "$WORK/unassigned.json" leaving)" = None &&
	test "$(field "$WORK/unassigned.json" applied)" = 0 &&
	test "$(field "$WORK/unassigned.json" last_seq)" = \
		"$(tree_state_field last_seq)" &&
	test "$(queries)" = 1 &&
	node_kept
'

test_expect_success 'an assignment without a reference is refused' '
	mock_start malformed &&
	! service_sync "$WORK/malformed.out" &&
	grep -q "assignment_parse failed: " "$WORK/malformed.out" &&
	test "$(queries)" = 1 &&
	node_kept
'

test_expect_success 'a service that answers with status 503 fails the sync' '
	mock_start unavailable &&
	! service_sync "$WORK/unavailable.out" &&
	grep -q "answered HTTP 503" "$WORK/unavailable.out" &&
	grep -q "assignment_fetch failed: " "$WORK/unavailable.out" &&
	node_kept
'

test_expect_success 'an assignment past 4 KiB is not taken' '
	mock_start huge &&
	! service_sync "$WORK/huge.out" &&
	grep -q "assignment_fetch failed: " "$WORK/huge.out" &&
	test "$(queries)" = 1 &&
	node_kept
'

test_expect_success 'a service under another authority gets no query' '
	mock_start assign "" "" "" "$WORK/other.pem" "$WORK/other.key" &&
	! service_sync "$WORK/other.out" &&
	grep -q "assignment_fetch failed: " "$WORK/other.out" &&
	test "$(queries)" = 0 &&
	node_kept
'

test_expect_success 'a service does not move the node to a tree that does not accept its own' '
	mock_start assign shirudo-test-move "$REPOSITORY-move" stable &&
	! service_sync "$WORK/move.out" &&
	grep -q "tree shirudo-test-move does not accept nodes from tree shirudo-test-tree" \
		"$WORK/move.out" &&
	test "$(queries)" = 1 &&
	node_same
'

test_expect_success 'the node syncs the tree the service assigns it' '
	mock_start assign &&
	tree_sync "$WORK/assigned.json" &&
	test "$(report_field last_seq <"$WORK/assigned.json")" = 3 &&
	test "$(report_field assigned <"$WORK/assigned.json")" = True &&
	node_same &&
	grep -q "upatch-tree/manifests/updated" "$WORK/requests.log" &&
	test "$(queries)" = 1
'

test_expect_success 'the query names the attestation key and the token of the tenant' '
	"$SHIRUDO_BIN" attest --nonce=0102030405060708 \
		--output="$WORK/evidence.json" >/dev/null &&
	python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[\"ak\"][\"name\"])" \
		"$WORK/evidence.json" >"$WORK/ak" &&
	test "$(field "$WORK/log/1-query.json" schema)" = shirudo.tree.query/1 &&
	test "$(field "$WORK/log/1-query.json" ak_name)" = "$(cat "$WORK/ak")" &&
	test "$(field "$WORK/log/1-query.json" tenant_token)" = \
		"$(cat "$KEYS/tenant-token")"
'

# The leave fetches the publication of the tree it joins once, to check
# it, and the sync that follows a second time: the registry holds that
# one, and the sync is killed with the leave done and nothing applied.
BEFORE=$(wc -l <"$EVENTLOG")
mock_start assign shirudo-test-move "$REPOSITORY-move" accepting || true
echo 2 >"$MOVE.hold"
BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
	--report "$WORK/stopped.json" >/dev/null 2>&1 &
SYNC_PID=$!
request_held "$MOVE.held" && STOPPED=yes
kill -9 "$SYNC_PID" 2>/dev/null || true
wait "$SYNC_PID" 2>/dev/null || true
rm -f "$MOVE.hold"

test_expect_success 'a move stopped after the leave has the node on the tree it joins, with nothing applied' '
	test "$STOPPED" = yes &&
	test ! -e "$WORK/stopped.json" &&
	test "$(tree_state_field tree_id)" = shirudo-test-move &&
	test "$(tree_state_field generation)" = 2 &&
	test "$(tree_state_field last_seq)" = 0 &&
	test "$(tree_state_field head_seq)" = 1 &&
	test "$(tree_state_field segment_base_seq)" = 0 &&
	test -z "$(loaded)" &&
	test ! -e /var/lib/shirudo/bpm/tree-leaving.json &&
	test "$(leaves_from "$BEFORE")" = "shirudo-test-tree 3" &&
	cp "$TREE_STATE_FILE" "$WORK/joined"
'

test_expect_success 'a service does not send that node on to a tree that does not accept the one it joined' '
	mock_start assign &&
	! tree_sync_err "$WORK/onward.err" &&
	grep -q "does not accept nodes from tree shirudo-test-move" \
		"$WORK/onward.err" &&
	cmp -s "$TREE_STATE_FILE" "$WORK/joined" &&
	test -z "$(loaded)"
'

test_expect_success 'nor to an older generation of the tree it joined' '
	mock_start assign shirudo-test-move "$REPOSITORY-move" stable &&
	! tree_sync_err "$WORK/older.err" &&
	cmp -s "$TREE_STATE_FILE" "$WORK/joined" &&
	test -z "$(loaded)"
'

test_expect_success 'the next sync applies the tree from there, and the leave is measured once' '
	mock_start assign shirudo-test-move "$REPOSITORY-move" accepting &&
	tree_sync "$WORK/moved.json" &&
	test "$(queries)" = 1 &&
	test "$(tree_state_field tree_id)" = shirudo-test-move &&
	test "$(report_field last_seq <"$WORK/moved.json")" = 1 &&
	test "$(report_field applied <"$WORK/moved.json")" = 1 &&
	test "$(loaded)" = shirudo-test-tree-skip &&
	test ! -e /var/lib/shirudo/bpm/tree-leaving.json &&
	test "$(leaves_from "$BEFORE")" = "shirudo-test-tree 3"
'

test_expect_success 'and the node follows its tree again after them' '
	mock_stop &&
	tree_configure migrate-a2 &&
	tree_sync "$WORK/after.json" &&
	[ "$(report_field last_seq <"$WORK/after.json")" = 3 ] &&
	cmp -s "$TREE_STATE_FILE" "$WORK/state"
'

test_done

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9115 -- the tls-pqc-kex upatch through the whole pipeline. The
# operator copies the node's libssl, the library the upatch probes,
# checks that it is the build the constants of the source belong to,
# and builds the package against it with --uprobe-file, with
# probe.Beefile of fixtures/tls-pqc-kex, which puts a copy of openssl
# under the policy of nginx. It publishes the package and appends it to
# a new tree by its reference and digest. The node pulls it, and the
# copy, restarted as s_server, then completes a TLS handshake only in
# TLS 1.3 with ML-KEM, and the counters show each handshake. The
# operator deletes the package from the tree, the node unloads it, and
# the server takes X25519 and TLS 1.2 again.
#
# end2end/host.sh runs it on the host after t9114, as root, on x86-64,
# whose registers the upatch writes, against a fresh edge node of its
# own and a registry that holds no tree.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
S=$REPO/shirudo
CHECKS=$PWD/end2end/pipeline_checks.py
REGISTRY=${REGISTRY:-127.0.0.1:15443}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
NAMESPACE=oci://$REGISTRY/pqc
REPOSITORY=shirudo/pipeline-tree
TREE=oci://$REGISTRY/$REPOSITORY
TREE_ID=pipeline-tree
UPATCH=tls-pqc-kex
VERSION=1.0.0
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree
PINS=/run/shirudo/bpffs/upatches/$UPATCH
LIBSSL=/usr/lib/x86_64-linux-gnu/libssl.so.3
# The build of libssl whose offsets tls-pqc-kex.bpf.c holds.
LIBSSL_BUILD_ID=4c487b8b84eb5ad27969aa0c9a49bf58b9730e84
# probe.Beefile labels the server under it.
SERVER_DIR=/tmp/shirudo-tls-pqc-kex
PORT=4433
PROBE=/workspace/shirudo/testing/end2end/tls_probe.sh
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9114, with a keepalive backend"
BACKEND=$END2END_BACKEND
KEYS=$END2END_KEYS
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry and collector CA in $E2E"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the fresh edge node is not up"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

# Start the server in the node from the copy of openssl, in a session of
# its own, and wait until it takes a connection. The wait opens no TLS
# handshake, which the counters would take.
server_start() {
	on edge "cd $SERVER_DIR &&
		setsid -f sh -c 'echo \$\$ >pid &&
			exec ./server s_server -accept $PORT -cert cert.pem \
				-key key.pem -www' </dev/null >log 2>&1 &&
		i=0 && until python3 -c 'import socket
socket.create_connection((\"127.0.0.1\", $PORT), 1).close()' 2>/dev/null; do
			i=\$((i + 1)); [ \$i -lt 50 ] || exit 1; sleep 0.1
		done"
}

server_stop() {
	on edge "kill \$(cat $SERVER_DIR/pid) &&
		while kill -0 \$(cat $SERVER_DIR/pid) 2>/dev/null; do sleep 0.1; done"
}

# The policy bits the node's file $1 is labeled with, in hexadecimal.
policy_bits() {
	on edge "python3 -c 'import os, sys
value = os.getxattr(sys.argv[1], \"security.bpf.shirudo.policy\")
print(hex(int.from_bytes(value, sys.byteorder)))' $1"
}

# One handshake of each kind against the server, into $W/probe.
probe() {
	on edge "sh $PROBE $PORT" >"$W/probe"
}

unrestricted() {
	cat <<-\EOT
	default TLSv1.3 X25519MLKEM768
	x25519 TLSv1.3 x25519
	p384 TLSv1.3 x25519
	tls12 TLSv1.2 x25519
	EOT
}

test_expect_success 'the copied node library has the build ID the upatch offsets require' '
	on edge "cat $LIBSSL" >"$W/libssl.so.3" &&
	test "$(sha256sum <"$W/libssl.so.3")" = \
		"$(on edge "sha256sum <$LIBSSL")" &&
	readelf -n "$W/libssl.so.3" >"$W/notes" &&
	{
		grep -q "Build ID: $LIBSSL_BUILD_ID\$" "$W/notes" || {
			grep "Build ID:" "$W/notes" >&2
			echo "expected libssl build ID $LIBSSL_BUILD_ID" >&2
			echo "read the offsets in tls-pqc-kex.bpf.c from the node library" >&2
			false
		}
	}
'
[ "$TAP_FAILED" -eq 0 ] || test_done

test_expect_success 'the node has followed no tree, and the registry holds no tree and no package' '
	on edge "[ ! -e $STATE/state.json ] && [ ! -e $STATE/outcomes ]" &&
	on edge "[ ! -e $PINS ]" &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 404 &&
	test "$(manifest_status pqc/bpm-index/manifests/stable)" = 404
'

test_expect_success 'the backend starts empty' '
	ch "DROP DATABASE IF EXISTS shirudo SYNC" &&
	ch "DROP DATABASE IF EXISTS otel SYNC" &&
	stack_backend_schema "$BACKEND" &&
	ch "INSERT INTO shirudo.settings (stale_seconds, stuck_seconds, window)
		VALUES (600, 3600, 7)" &&
	version=$(on edge "$RUNTIME version --version-id") &&
	ch "INSERT INTO shirudo.expected_builds (version_id, note)
		VALUES ('\''$version'\'', '\''t9115'\'')"
'

test_expect_success 'the node trusts the CA and reaches the registry' '
	node_reach edge
'

test_expect_success 'the node has the server, which completes every handshake before the load' '
	on edge "rm -rf $SERVER_DIR && mkdir $SERVER_DIR &&
		cp -L /usr/bin/openssl $SERVER_DIR/server &&
		openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
			-subj /CN=localhost -keyout $SERVER_DIR/key.pem \
			-out $SERVER_DIR/cert.pem 2>/dev/null" &&
	server_start &&
	probe &&
	unrestricted | diff -u - "$W/probe" >&2
'

test_expect_success 'the package builds against the node library, whose build ID it signs' '
	mkdir -p "$W/pkg/$UPATCH" &&
	cp "$PWD/fixtures/$UPATCH/probe.Beefile" "$W/pkg/$UPATCH/Beefile" &&
	cp -R "$REPO/upatches/$UPATCH/$UPATCH.bpf.c" \
		"$REPO/upatches/$UPATCH/decoders" "$W/pkg/$UPATCH/" &&
	ln -s "$REPO/vendor" "$REPO/bpf" "$W/pkg/$UPATCH/" &&
	(cd "$W/pkg" && "$S" bpm build "$UPATCH" --version "$VERSION" \
		--keys-dir "$KEYS" \
		--uprobe-file "$LIBSSL=$W/libssl.so.3") >"$W/build.log" 2>&1 &&
	grep -qF "uprobe target $LIBSSL: reading $W/libssl.so.3" "$W/build.log" &&
	tar -xOf "$W/pkg/$UPATCH-$VERSION.bee" \
		"$UPATCH-$VERSION/upatches/$UPATCH.upatch" >"$W/load.upatch" &&
	od -An -tx1 -v "$W/load.upatch" | tr -d " \n" | grep -q "$LIBSSL_BUILD_ID"
'

test_expect_success 'the operator publishes the package and creates the tree with it' '
	"$S" bpm push "$W/pkg/$UPATCH-$VERSION.bee" "$NAMESPACE/$UPATCH" \
		--keys-dir "$KEYS" --new-index >"$W/pushed" &&
	read -r reference digest <"$W/pushed" &&
	test "$reference" = "$NAMESPACE/$UPATCH:$VERSION" &&
	printf "shirudo bpm tree append %s --package-digest %s %s\n" \
		"$reference" "$digest" "$TREE" >"$W/append" &&
	tree_append_pushed &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 200 &&
	tree_ingest &&
	printf "%s\t1\tadd\t%s\n" "$TREE_ID" "$UPATCH" >"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

test_expect_success 'the node pulls the tree, loads the upatch and labels the server' '
	sync_to 1 1 &&
	on edge "[ -d $PINS ]" &&
	test "$(policy_bits "$SERVER_DIR/server")" = 0x4
'

# The server executed its file before the load labeled it.
test_expect_success 'the server that ran at the load still completes every handshake' '
	probe &&
	unrestricted | diff -u - "$W/probe" >&2
'

test_expect_success 'restarted, the server completes a handshake only in TLS 1.3 with ML-KEM' '
	server_stop &&
	server_start &&
	probe &&
	cat >"$W/expected" <<-\EOT &&
	default TLSv1.3 X25519MLKEM768
	x25519 alert handshake failure
	p384 alert handshake failure
	tls12 alert protocol version
	EOT
	diff -u "$W/expected" "$W/probe" >&2
'

test_expect_success 'the counters show each handshake under the server, by key exchange' '
	on edge "$RUNTIME upatch map $UPATCH kex --json" >"$W/kex.json" &&
	python3 -c "import json, sys
for dp in json.load(open(sys.argv[1]))[0][\"sum\"][\"dataPoints\"]:
    print(\"|\".join(a[\"value\"][\"stringValue\"] for a in dp[\"attributes\"]),
          dp[\"asInt\"])" "$W/kex.json" | LC_ALL=C sort >"$W/kex" &&
	cat >"$W/expected" <<-\EOT &&
	nginx|TLS 1.2 or older|blocked 1
	nginx|X25519MLKEM768|passed 1
	nginx|secp384r1|blocked 1
	nginx|x25519|blocked 1
	EOT
	diff -u "$W/expected" "$W/kex" >&2
'

test_expect_success 'the backend sees the node at the head of the tree, the upatch loaded' '
	head_report 1 1
'

test_expect_success 'the operator deletes the package from the tree' '
	tree_append_pushed delete &&
	tree_ingest &&
	printf "%s\t1\tadd\t%s\n%s\t2\tdelete\t%s\n" "$TREE_ID" "$UPATCH" \
		"$TREE_ID" "$UPATCH" >"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

test_expect_success 'the node pulls the delete and unloads the upatch' '
	sync_to 2 "1 2" &&
	on edge "[ ! -e $PINS ]"
'

test_expect_success 'the server completes every handshake again' '
	probe &&
	unrestricted | diff -u - "$W/probe" >&2 &&
	server_stop
'

test_expect_success 'the backend sees the node at the delete, nothing loaded' '
	head_report 2 0
'

test_done

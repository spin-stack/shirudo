#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7016 -- a tree published before the RFC 8785 form, whose bytes nodes
# recorded digests of, is still read and continued. The tree of
# fixtures/tree-earlier-form was written by the shirudo-build of that
# time: an add, its delete and an add with every kind of selector, signed
# by a key thrown away since. bpm tree show prints its document verbatim,
# and bpm tree append, with a key of its own, leaves the three operations
# as they are in the segment it writes and writes the fourth, the
# manifest of the segment and that of the head after it in the RFC 8785
# form. A manifest of those layers in a third key order is refused.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

SHB=${SHIRUDO_BUILD:-../tools/shirudo-build/shirudo-build}
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x ../shirudo ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"

REPO=$(cd .. && pwd)
case "$SHB" in
/*) B="$SHB" ;;
*)  B="$REPO/${SHB#../}" ;;
esac
S="$REPO/shirudo"
FIXTURE="$REPO/testing/fixtures/tree-earlier-form"

WORK=$(mktemp -d)
SERVER_PID=
cleanup() {
	[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || :
	rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

"$S" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed"

export SHIRUDO_BUILD="$B" BPM_OCI_SCHEME=http
export PYTHONPATH="$PWD/helper" PYTHONDONTWRITEBYTECODE=1
export REGISTRY_AUTH_FILE="$WORK/absent-auth.json" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
unset BPM_OCI_CA_FILE BPM_OCI_USERNAME BPM_OCI_PASSWORD

mkdir -p "$WORK/t7016" "$WORK/registry/ns/tree" &&
cp -R "$FIXTURE/manifests" "$FIXTURE/blobs" "$WORK/registry/ns/tree/" &&
ln -s "$REPO/vendor" "$WORK/t7016/vendor" &&
ln -s "$REPO/bpf" "$WORK/t7016/bpf" &&
cp fixtures/basic.bpf.c "$WORK/t7016/t7016.bpf.c" &&
printf '[package]\nname = "t7016"\n\n[[upatches]]\nsource = "t7016.bpf.c"\n\n[upatches.tree]\nid = "t7016"\n' \
	>"$WORK/t7016/Beefile" ||
	test_skip_all "cannot write the package sources"

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
python3 ./helper/test-oci-registry.py --root "$WORK/registry" --port "$PORT" \
	--writable --ready-file "$WORK/ready" &
SERVER_PID=$!
i=0
while [ ! -e "$WORK/ready" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || test_skip_all "registry fixture did not start"
	sleep .05
done
TREE="oci://127.0.0.1:$PORT/ns/tree"

test_expect_success 'show verifies the tree and prints its document' '
	"$S" bpm tree show "$TREE" --cert "$FIXTURE/cert.der" >"$WORK/before" &&
	python3 - "$FIXTURE" "$WORK/before" <<-\PY
	import hashlib, json, pathlib, sys
	fixture, out = map(pathlib.Path, sys.argv[1:])
	raw = (fixture / "manifests" / "stable").read_bytes()
	layers = json.loads(raw)["layers"]
	document = (fixture / "blobs" / layers[0]["digest"]).read_bytes()
	text = out.read_bytes()
	assert document in text, text
	assert hashlib.sha256(raw).hexdigest().encode() in text, text
	PY
'

test_expect_success 'a manifest in a third key order is refused' '
	python3 - "$WORK/registry/ns/tree/manifests" <<-\PY &&
	import json, pathlib, sys
	manifests = pathlib.Path(sys.argv[1])
	manifest = json.loads((manifests / "stable").read_bytes())
	turned = dict(reversed(list(manifest.items())))
	(manifests / "turned").write_text(json.dumps(turned, separators=(",", ":")))
	PY
	! "$S" bpm tree show "$TREE" --reference turned \
		--cert "$FIXTURE/cert.der" 2>"$WORK/err" &&
	grep -qF "Bad message" "$WORK/err"
'

test_expect_success 'append continues the tree without changing its operations' '
	( cd "$WORK" && "$S" bpm build t7016 --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >&2 &&
	"$S" bpm tree append "$WORK/t7016-1.0.0.bee" "$TREE" \
		--keys-dir "$WORK/keys" --previous-cert "$FIXTURE/cert.der" \
		--tree-id earlier >&2 &&
	"$S" bpm tree show "$TREE" --cert "$WORK/keys/cert.der" --walk >&2 &&
	python3 - "$WORK/before" "$WORK/registry/ns/tree" <<-\PY
	import hashlib, json, pathlib, sys
	from tree_head import segment_at
	before = json.loads(pathlib.Path(sys.argv[1]).read_text())
	segment = segment_at(pathlib.Path(sys.argv[2]))
	head = segment["head"]
	assert head, "the publication at stable is not a head"
	old, new = before["document"]["operations"], segment["doc"]["operations"]
	assert new[:3] == old and len(new) == 4, new
	assert segment["doc"]["parent_manifest_digest"] == \
	    before["manifest_digest"], segment["doc"]
	def rfc8785(value):
	    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
	last = dict(new[3])
	digest = last.pop("operation_digest")
	assert digest == "sha256:" + hashlib.sha256(rfc8785(last)).hexdigest(), digest
	for raw in (segment["manifest"], head["manifest"]):
	    assert raw == rfc8785(json.loads(raw)), raw
	PY
'

test_done

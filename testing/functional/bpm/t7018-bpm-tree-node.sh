#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7018 -- a tree published for one node, by the TPM name of its
# attestation key. bpm tree create --node and bpm tree append --node sign
# it, bpm tree show prints it, the generations after it carry it in the
# segment and the head until another --node takes its place, one with
# --node alone keeps the tree's operations, and a merged tree takes no
# name from its sources.
# Needs clang, shirudo-build, python3 and an OpenSSL >= 3.5 (ML-DSA).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"

REPO=$(cd .. && pwd)
case "$SHB" in
/*) B="$SHB" ;;
*)  B="$REPO/${SHB#../}" ;;
esac
S="$REPO/shirudo"

WORK=$(mktemp -d)
SERVER_PID=
cleanup() {
	[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || :
	rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

"$S" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed"
CERT="$WORK/keys/cert.der"

export SHIRUDO_BUILD="$B" BPM_OCI_SCHEME=http
export REGISTRY_AUTH_FILE="$WORK/absent-auth.json" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
unset BPM_OCI_CA_FILE BPM_OCI_USERNAME BPM_OCI_PASSWORD

mkdir -p "$WORK/t7018" &&
ln -s "$REPO/vendor" "$WORK/t7018/vendor" &&
ln -s "$REPO/bpf" "$WORK/t7018/bpf" &&
printf '// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause\n#include "vmlinux.h"\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_tracing.h>\n\nchar _license[] SEC("license") = "Dual BSD/GPL";\n\nSEC("fentry/do_nanosleep")\nint BPF_PROG(t7018_fn)\n{\n\treturn 0;\n}\n' \
	>"$WORK/t7018/t7018.bpf.c" &&
printf '[package]\nname = "t7018"\n\n[[upatches]]\nsource = "t7018.bpf.c"\n\n[upatches.tree]\nid = "t7018"\n' \
	>"$WORK/t7018/Beefile" ||
	test_skip_all "cannot write the package sources"

test_expect_success 'bpm build packages a upatch with a tree entry' '
	( cd "$WORK" && "$S" bpm build t7018 --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >&2 &&
	test -s "$WORK/t7018-1.0.0.bee"
'
[ -s "$WORK/t7018-1.0.0.bee" ] || test_done
BEE="$WORK/t7018-1.0.0.bee"

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
REG="$WORK/registry"
python3 ./helper/test-oci-registry.py --root "$REG" --port "$PORT" --writable \
	--log "$WORK/requests.log" --ready-file "$WORK/ready" &
SERVER_PID=$!
i=0
while [ ! -e "$WORK/ready" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || test_skip_all "registry fixture did not start"
	sleep .05
done
NS="oci://127.0.0.1:$PORT/ns"

# A key of the document at the tag of the repository $1, or None.
shown() {
	"$S" bpm tree show "$NS/$1" --cert "$CERT" | python3 -c '
import json, sys
print(json.load(sys.stdin)["document"].get(sys.argv[1]))' "$2"
}

# The segment the head of the repository $1 names, checked against it.
segment() {
	python3 -c '
import json, pathlib, sys
sys.path.insert(0, "helper")
import tree_head
print(json.dumps(tree_head.segment_at(pathlib.Path(sys.argv[1]))["doc"]))' \
		"$REG/ns/$1"
}

create() {
	repo=$1
	shift
	"$S" bpm tree create "$NS/$repo" --keys-dir "$WORK/keys" "$@" \
		>"$WORK/out" 2>"$WORK/err"
}

# append <repository> <tree-id> [<option>...] [<package>]
append() {
	repo=$1 id=$2
	shift 2
	"$S" bpm tree append "$@" "$NS/$repo" --tree-id "$id" \
		--keys-dir "$WORK/keys" >"$WORK/out" 2>"$WORK/err"
}

# append takes $2 on as a usage error with the message $1.
append_usage() {
	msg=$1
	shift
	rc=0
	"$S" bpm tree append "$@" --keys-dir "$WORK/absent" \
		>/dev/null 2>"$WORK/err" || rc=$?
	[ "$rc" -eq 2 ] && grep -qF "bpm tree append: $msg" "$WORK/err"
}

# The names of two attestation keys, of a source and its clone.
SOURCE=000b$(printf %064d 1)
CLONE=000b$(printf %064d 2)

test_expect_success '--node takes the TPM name of an attestation key alone' '
	for name in 000b "${SOURCE%?}" "${SOURCE}0" "000c${SOURCE#000b}" \
		"000bG${SOURCE#000b?}" "sha256:${SOURCE#000b}"; do
		rc=0
		create none --tree-id none --node "$name" || rc=$?
		[ "$rc" -eq 2 ] || return 1
		grep -qF "bpm tree create: --node $name is not the TPM name of an attestation key" \
			"$WORK/err" || return 1
	done &&
	append_usage "--node 000b is not the TPM name of an attestation key" \
		"$NS/none" --tree-id none --node 000b &&
	[ ! -e "$REG/ns/none/manifests/stable" ]
'

test_expect_success 'tree create signs the node the tree is for' '
	create source --tree-id fleet --node "$SOURCE" &&
	"$S" bpm tree show "$NS/source" --cert "$CERT" >"$WORK/show.json" &&
	python3 - "$WORK/show.json" "$SOURCE" <<'"'"'PY'"'"'
import json, sys
document = json.load(open(sys.argv[1]))["document"]
assert document == {"schema": 1, "tree_id": "fleet", "generation": 1,
                    "node": sys.argv[2], "base": {"seq": 0},
                    "operations": [], "head": {"seq": 0}}, document
PY
'

# A clone starts from a copy of its source: its disk is on the same tree.
cp -R "$REG/ns/source" "$REG/ns/clone"

test_expect_success 'tree append --node alone names another node in a tree without operations' '
	append clone fleet --node "$CLONE" &&
	[ "$(shown clone node)" = "$CLONE" ] &&
	[ "$(shown clone generation)" = 2 ] &&
	[ "$(shown clone operations)" = "[]" ] &&
	[ "$(shown source node)" = "$SOURCE" ]
'

test_expect_success 'the generations after it carry the node in the segment and the head' '
	append source fleet "$BEE" &&
	[ "$(shown source node)" = "$SOURCE" ] &&
	segment source >"$WORK/segment.json" &&
	append source fleet --op delete "$BEE" &&
	[ "$(shown source node)" = "$SOURCE" ] &&
	segment source | python3 -c "
import json, sys
seg = json.load(sys.stdin)
assert seg[\"node\"] == sys.argv[1], seg
assert [o[\"op\"] for o in seg[\"operations\"]] == [\"add\", \"delete\"], seg" "$SOURCE"
'

test_expect_success 'and a segment started on a seal too' '
	append source fleet --segment-ops 1 "$BEE" &&
	[ "$(shown source node)" = "$SOURCE" ] &&
	segment source | python3 -c "
import json, sys
seg = json.load(sys.stdin)
assert seg[\"base\"][\"seq\"] == 2 and seg[\"node\"] == sys.argv[1], seg" "$SOURCE"
'

test_expect_success '--node alone keeps the operations of the open segment' '
	generation=$(shown source generation) &&
	parent=$("$S" bpm tree show "$NS/source" --cert "$CERT" | python3 -c "
import json, sys
print(json.load(sys.stdin)[\"manifest_digest\"])") &&
	segment source >"$WORK/before.json" &&
	append source fleet --node "$CLONE" --accept-from other &&
	[ "$(shown source node)" = "$CLONE" ] &&
	[ "$(shown source generation)" = $((generation + 2)) ] &&
	segment source >"$WORK/after.json" &&
	python3 - "$WORK/before.json" "$WORK/after.json" "$CLONE" "$parent" <<'"'"'PY'"'"'
import json, sys
before, after = (json.load(open(f)) for f in sys.argv[1:3])
assert len(before["operations"]) == 1, before
before.update(node=sys.argv[3], accepts=["other"],
              generation=before["generation"] + 2,
              parent_manifest_digest=sys.argv[4])
assert after == before, (after, before)
PY
'

test_expect_success 'an append of operations can name the node as well' '
	append source fleet --op delete --node "$SOURCE" "$BEE" &&
	[ "$(shown source node)" = "$SOURCE" ]
'

test_expect_success 'an append without a package needs --node and a tree, and takes no option of one' '
	append_usage "takes <package> and <repository>, or <repository> alone with --node" \
		"$NS/source" --tree-id fleet &&
	append_usage "takes <package> and <repository>, or <repository> alone with --node" \
		--tree-id fleet --node "$SOURCE" &&
	for option in "--op delete" "--entry t7018" "--segment-ops 1" \
		"--package-digest sha256:$(printf %064d 0)"; do
		append_usage "--op, --entry, --segment-ops and --package-digest need a <package>" \
			"$NS/source" --tree-id fleet --node "$SOURCE" $option ||
			return 1
	done &&
	! append absent fleet --node "$SOURCE" &&
	grep -q "ns/absent:stable holds no publication; bpm tree create makes a tree without operations" \
		"$WORK/err" &&
	[ ! -e "$REG/ns/absent/manifests/stable" ]
'

test_expect_success 'a merged tree takes no node from its sources and keeps its own' '
	create merged --tree-id merged --merge-from "$NS/source#fleet" &&
	append source fleet "$BEE" &&
	"$S" bpm tree merge "$NS/merged" --tree-id merged \
		--keys-dir "$WORK/keys" >/dev/null 2>"$WORK/err" &&
	[ "$(shown merged node)" = None ] &&
	[ "$(segment merged | grep -c "\"node\"")" = 0 ] &&
	append merged merged --node "$CLONE" &&
	segment merged | grep -q "\"from\"" &&
	append source fleet --op delete "$BEE" &&
	"$S" bpm tree merge "$NS/merged" --tree-id merged \
		--keys-dir "$WORK/keys" >/dev/null 2>"$WORK/err" &&
	[ "$(shown merged node)" = "$CLONE" ] &&
	segment merged | grep -q "\"node\": \"$CLONE\""
'

test_done

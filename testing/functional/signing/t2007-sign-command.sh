#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t2007 -- shirudo-build signs through SHIRUDO_SIGN_COMMAND, here openssl
# with a private key shirudo-build never reads, as a key held in a KMS
# signs: a upatch whose CMS differs from a key file's only in the
# signature, a package, a new repository index that bpm index list and
# bpm import verify against the certificate, an imported package and a
# tree. keys cert writes the certificate genkey writes for the public
# key, which the trusted set admits. A command that fails, signs with
# another key or writes another length is refused with nothing written,
# and so is --key-fd beside it.
# Needs clang, shirudo-build, python3 and an OpenSSL >= 3.5 (ML-DSA).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x ../shirudo ] || test_skip_all "shirudo not built"
[ -x ../tools/shirudo-build/shirudo-build ] ||
	test_skip_all "shirudo-build not built (make shirudo-build)"
[ -x helper/test-keys ] ||
	test_skip_all "test-keys helper not built (make test-helpers)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"

REPO=$(cd .. && pwd)
S="$REPO/shirudo"
SHB="$REPO/tools/shirudo-build/shirudo-build"
export SHIRUDO_BUILD="$SHB"
unset SHIRUDO_SIGN_COMMAND

WORK=$(mktemp -d)
SERVER_PID=
cleanup() {
	[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || :
	rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

# kms holds the private key the command signs with, file the same key as
# genkey leaves it, other a second key.
for k in kms other; do
	"$S" genkey --keys-dir "$WORK/$k" >/dev/null 2>&1 ||
		test_skip_all "genkey failed"
done
mkdir "$WORK/file" "$WORK/cert"
cp "$WORK/kms/signing_key.pem" "$WORK/kms/cert.der" "$WORK/file/"
openssl pkey -in "$WORK/kms/signing_key.pem" -pubout -outform DER \
	-out "$WORK/kms.spki" 2>/dev/null ||
	test_skip_all "cannot write the public key"

# $1 the private key: a command that signs its standard input with it.
signer() {
	printf '#!/bin/sh\ncat >"%s/tbs" &&\nexec openssl pkeyutl -sign -rawin -inkey "%s" -in "%s/tbs"\n' \
		"$WORK" "$1" "$WORK" >"$WORK/sign-$(basename "$(dirname "$1")")"
	chmod +x "$WORK/sign-$(basename "$(dirname "$1")")"
}
signer "$WORK/kms/signing_key.pem"
signer "$WORK/other/signing_key.pem"
KMS="$WORK/sign-kms"

test_expect_success 'keys cert writes the certificate genkey writes for the key' '
	SHIRUDO_SIGN_COMMAND=$KMS "$S" keys cert "$WORK/kms.spki" \
		-o "$WORK/cert/cert.der" >"$WORK/cert.fp" &&
	"$S" bpm key fingerprint "$WORK/kms/cert.der" | cmp - "$WORK/cert.fp" &&
	for c in kms cert; do
		openssl x509 -inform DER -in "$WORK/$c/cert.der" -noout -text \
			-certopt no_sigdump,no_validity >"$WORK/$c.text" || return 1
	done &&
	cmp "$WORK/kms.text" "$WORK/cert.text" &&
	openssl x509 -inform DER -in "$WORK/cert/cert.der" -noout -enddate |
		grep -qx "notAfter=Dec 31 23:59:59 9999 GMT" &&
	openssl x509 -inform DER -in "$WORK/cert/cert.der" -out "$WORK/cert.pem" &&
	openssl verify -check_ss_sig -CAfile "$WORK/cert.pem" "$WORK/cert.pem"
'

test_expect_success 'the trusted set admits the certificate and what the command vouches with it' '
	./helper/test-keys load "$WORK/cert" | grep -qx "n=1 revoked=0 unvouched=0" &&
	SHIRUDO_SIGN_COMMAND=$KMS "$S" keys vouch "$WORK/other/cert.der" \
		--keys-dir "$WORK/cert" -o "$WORK/other.vouch" >/dev/null &&
	"$S" keys add "$WORK/other/cert.der" --vouch "$WORK/other.vouch" \
		--keys-dir "$WORK/cert" >/dev/null &&
	./helper/test-keys load "$WORK/cert" | grep -qx "n=2 revoked=0 unvouched=0"
'

# The loader and data of a .upatch, which its signature covers, and the
# signature, at the offsets of its header.
split_upatch() {
	python3 - "$1" "$2" <<'PY'
import struct, sys
b = open(sys.argv[1], "rb").read()
lo, ll, so, sl = struct.unpack_from("<4I", b, 304)
do, dl = struct.unpack_from("<2I", b, 328)
open(sys.argv[2] + ".payload", "wb").write(b[lo:lo + ll] + b[do:do + dl])
open(sys.argv[2] + ".sig", "wb").write(b[so:so + sl])
PY
}

cms_verify() {
	openssl cms -verify -binary -inform DER -in "$1.sig" \
		-content "$1.payload" -certfile "$WORK/cert.pem" \
		-CAfile "$WORK/cert.pem" -purpose any -out /dev/null 2>/dev/null
}

# $1 the output; the rest goes on.
build() {
	out=$1
	shift
	"$SHB" ../testing/fixtures/basic.bpf.c -o "$out" --name shirudo-test-cmd \
		--vmlinux ../vendor/linux/vmlinux.h \
		--extra-cflags "-I../vendor/libbpf" "$@"
}

# The CMS structure without the signature value, the last line, which
# ML-DSA randomizes.
cms_shape() {
	openssl asn1parse -inform DER -in "$1" | sed '$s/OCTET STRING.*/OCTET STRING/'
}

test_expect_success 'build signs through the command as a key file signs, but for the signature' '
	SHIRUDO_SIGN_COMMAND=$KMS build "$WORK/cmd.upatch" \
		--keys-dir "$WORK/cert" >/dev/null 2>&1 &&
	build "$WORK/file.upatch" --keys-dir "$WORK/file" >/dev/null 2>&1 &&
	split_upatch "$WORK/cmd.upatch" "$WORK/cmd" &&
	split_upatch "$WORK/file.upatch" "$WORK/file" &&
	cms_verify "$WORK/cmd" &&
	./helper/test-keys verify-signature "$WORK/cert" "$WORK/cmd.payload" \
		"$WORK/cmd.sig" | grep -qx "rc=0" &&
	cmp "$WORK/cmd.payload" "$WORK/file.payload" &&
	cms_shape "$WORK/cmd.sig" >"$WORK/cmd.shape" &&
	cms_shape "$WORK/file.sig" >"$WORK/file.shape" &&
	cmp "$WORK/cmd.shape" "$WORK/file.shape" &&
	grep -q "OBJECT *:sha512" "$WORK/cmd.shape" &&
	grep -q "OBJECT *:messageDigest" "$WORK/cmd.shape" &&
	! grep -q "signingTime" "$WORK/cmd.shape"
'

mkdir -p "$WORK/pkg"
ln -s "$REPO/vendor" "$WORK/pkg/vendor"
ln -s "$REPO/bpf" "$WORK/pkg/bpf"
cat >"$WORK/pkg/t2007.bpf.c" <<'BPF'
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("fentry/do_nanosleep")
int BPF_PROG(t2007_fn)
{
	return 0;
}
BPF
cat >"$WORK/pkg/Beefile" <<'TOML'
[package]
name = "t2007"

[[upatches]]
source = "t2007.bpf.c"

[upatches.tree]
id = "t2007"
TOML
PKG="$WORK/t2007-1.0.0.bee"

test_expect_success 'bpm build signs the package through the command' '
	( cd "$WORK" && SHIRUDO_SIGN_COMMAND=$KMS "$S" bpm build pkg \
		--version 1.0.0 --keys-dir "$WORK/cert" ) >&2 &&
	mkdir "$WORK/out" && tar -xzf "$PKG" -C "$WORK/out" &&
	split_upatch "$WORK/out/t2007-1.0.0/upatches/t2007.upatch" "$WORK/load" &&
	cms_verify "$WORK/load" &&
	split_upatch "$WORK/out/t2007-1.0.0/upatches/t2007.unload.upatch" \
		"$WORK/unload" &&
	cms_verify "$WORK/unload"
'

export BPM_OCI_SCHEME=http
export REGISTRY_AUTH_FILE="$WORK/absent-auth.json" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
unset BPM_OCI_CA_FILE BPM_OCI_USERNAME BPM_OCI_PASSWORD

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
REG="$WORK/registry"
python3 ./helper/test-oci-registry.py --root "$REG" --port "$PORT" --writable \
	--ready-file "$WORK/ready" &
SERVER_PID=$!
i=0
while [ ! -e "$WORK/ready" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || test_skip_all "registry fixture did not start"
	sleep .05
done
REGISTRY="127.0.0.1:$PORT"

# The payload and signature layers of an index or tree manifest: $1 the
# repository, $2 the output prefix.
split_layers() {
	python3 - "$REG/$1" "$2" <<'PY'
import json, pathlib, sys
repo, out = pathlib.Path(sys.argv[1]), sys.argv[2]
manifest = json.loads((repo / "manifests/stable").read_bytes())
for layer in manifest["layers"]:
    kind = "sig" if layer["mediaType"].endswith(".signature.v1") else "payload"
    pathlib.Path(f"{out}.{kind}").write_bytes((repo / "blobs" / layer["digest"]).read_bytes())
PY
}

test_expect_success 'bpm push starts an index signed through the command' '
	SHIRUDO_SIGN_COMMAND=$KMS "$S" bpm push "$PKG" "oci://$REGISTRY/ns/t2007" \
		--keys-dir "$WORK/cert" --new-index >"$WORK/push.out" &&
	cut -d" " -f2 "$WORK/push.out" >"$WORK/digest" &&
	split_layers ns/bpm-index "$WORK/index" &&
	cms_verify "$WORK/index"
'

test_expect_success 'bpm index list verifies the index against the certificate' '
	"$S" bpm index list "oci://$REGISTRY/ns" --index-cert "$WORK/cert/cert.der" \
		>"$WORK/list.json" &&
	python3 -c "
import json, sys
r = json.load(open(sys.argv[1]))
assert [(p[\"name\"], p[\"version\"], p[\"manifest_digest\"]) for p in r[\"packages\"]] == \
    [(\"t2007\", \"1.0.0\", sys.argv[2])], r
" "$WORK/list.json" "$(cat "$WORK/digest")"
'

test_expect_success 'bpm import verifies the index and the package against the certificate' '
	"$S" bpm import "oci://$REGISTRY/ns/t2007:1.0.0" \
		--package-digest "$(cat "$WORK/digest")" \
		--index-cert "$WORK/cert/cert.der" --signer-cert "$WORK/cert/cert.der" \
		--keys-dir "$WORK/other" -o "$WORK/imported.bee" >&2 &&
	test -s "$WORK/imported.bee"
'

test_expect_success 'bpm import signs the package again through the command' '
	SHIRUDO_SIGN_COMMAND=$KMS "$S" bpm import "oci://$REGISTRY/ns/t2007:1.0.0" \
		--package-digest "$(cat "$WORK/digest")" \
		--index-cert "$WORK/cert/cert.der" --signer-cert "$WORK/cert/cert.der" \
		--keys-dir "$WORK/cert" -o "$WORK/again.bee" >&2 &&
	mkdir "$WORK/again" && tar -xzf "$WORK/again.bee" -C "$WORK/again" &&
	split_upatch "$WORK/again/t2007-1.0.0/upatches/t2007.upatch" "$WORK/again" &&
	cms_verify "$WORK/again"
'

test_expect_success 'bpm tree append signs the tree through the command' '
	SHIRUDO_SIGN_COMMAND=$KMS "$S" bpm tree append "$PKG" \
		"oci://$REGISTRY/ns/tree" --keys-dir "$WORK/cert" >&2 &&
	split_layers ns/tree "$WORK/tree" &&
	cms_verify "$WORK/tree"
'

# $1 the case, $2 the command, $3 what the refusal says.
refused() {
	! SHIRUDO_SIGN_COMMAND=$2 build "$WORK/$1.upatch" \
		--keys-dir "$WORK/cert" >/dev/null 2>"$WORK/$1.err" &&
	grep -q "$3" "$WORK/$1.err" &&
	test ! -e "$WORK/$1.upatch"
}

test_expect_success 'a command that fails is refused and nothing is written' '
	refused fails "cat >/dev/null; exit 3" "SHIRUDO_SIGN_COMMAND exited with status 3"
'

test_expect_success 'a signature by another key is refused' '
	refused other "$WORK/sign-other" \
		"the signature SHIRUDO_SIGN_COMMAND wrote does not verify"
'

test_expect_success 'a signature of another length is refused' '
	refused short "cat >/dev/null; head -c 4626 /dev/zero" \
		"wrote fewer bytes, not the 4627 of an ML-DSA-87 signature" &&
	refused long "cat >/dev/null; head -c 70000 /dev/zero" \
		"wrote more bytes, not the 4627 of an ML-DSA-87 signature"
'

test_expect_success 'keys cert refuses without a command, and another key algorithm' '
	! "$S" keys cert "$WORK/kms.spki" -o "$WORK/none.der" 2>"$WORK/none.err" &&
	grep -q "set SHIRUDO_SIGN_COMMAND" "$WORK/none.err" &&
	openssl genpkey -algorithm ED25519 2>/dev/null |
		openssl pkey -pubout -outform DER -out "$WORK/ed.spki" &&
	! SHIRUDO_SIGN_COMMAND=$KMS "$S" keys cert "$WORK/ed.spki" \
		-o "$WORK/ed.der" 2>"$WORK/ed.err" &&
	grep -q "accepts only ML-DSA-87" "$WORK/ed.err" &&
	test ! -e "$WORK/none.der" && test ! -e "$WORK/ed.der"
'

test_expect_success '--key-fd beside the command is refused' '
	! SHIRUDO_SIGN_COMMAND=$KMS build "$WORK/both.upatch" \
		--cert "$WORK/cert/cert.der" --key-fd 3 \
		3<"$WORK/kms/signing_key.pem" >/dev/null 2>"$WORK/both.err" &&
	grep -q -- "--key-fd and SHIRUDO_SIGN_COMMAND name two signers" \
		"$WORK/both.err" &&
	test ! -e "$WORK/both.upatch"
'

test_done

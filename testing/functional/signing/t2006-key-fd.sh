#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t2006 -- shirudo-build takes the signing key on an inherited descriptor
# (--key-fd), from a file or a pipe, so that the key need not lie in a
# file: what it signs verifies under the certificate, and a descriptor
# that is not open, not readable or holds no key is refused.

cd "$(dirname "$0")/../.."
. ./test-lib.sh
S=../shirudo
SHB=../tools/shirudo-build/shirudo-build
H=helper/test-keys
GEN=../tools/gen-image/shirudo-gen-image
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -x "$H" ] || test_skip_all "test-keys helper not built (make test-helpers)"
command -v openssl >/dev/null || test_skip_all "openssl not installed"
SHB=$(cd "$(dirname "$SHB")" && pwd)/shirudo-build
export SHIRUDO_BUILD=$SHB
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
for k in a b; do
	$S genkey --keys-dir "$W/$k" >/dev/null 2>&1 ||
		test_skip_all "genkey failed (OpenSSL without ML-DSA?)"
done
KEY=$W/a/signing_key.pem
CERT=$W/a/cert.der
mkdir "$W/certonly"
cp "$CERT" "$W/certonly/cert.der"
openssl x509 -inform DER -in "$CERT" -out "$W/cert.pem"

# The loader and data of a .upatch, which its signature covers, and the
# signature, at the offsets of its header.
upatch_split() {
	python3 - "$1" "$2" <<'PY'
import struct, sys
b = open(sys.argv[1], "rb").read()
lo, ll, so, sl = struct.unpack_from("<4I", b, 304)
do, dl = struct.unpack_from("<2I", b, 328)
open(sys.argv[2] + ".content", "wb").write(b[lo:lo + ll] + b[do:do + dl])
open(sys.argv[2] + ".sig", "wb").write(b[so:so + sl])
PY
}

cms_verify() {
	openssl cms -verify -binary -inform DER -in "$1" -content "$2" \
		-certfile "$W/cert.pem" -CAfile "$W/cert.pem" -purpose any \
		-out /dev/null 2>/dev/null
}

build_fd() {
	out=$1
	shift
	"$SHB" ../testing/fixtures/basic.bpf.c -o "$out" --name shirudo-test-fd \
		--vmlinux ../vendor/linux/vmlinux.h \
		--extra-cflags "-I../vendor/libbpf" --cert "$CERT" "$@"
}

test_expect_success 'build signs with the key on a descriptor and the signature verifies' '
	build_fd "$W/fd.upatch" --key-fd 3 3<"$KEY" >/dev/null 2>&1 &&
	upatch_split "$W/fd.upatch" "$W/fd" &&
	cms_verify "$W/fd.sig" "$W/fd.content"
'

test_expect_success 'keys vouch reads the key from a pipe, and the vouch admits the certificate' '
	cat "$KEY" | "$SHB" keys vouch "$W/b/cert.der" --key-fd 0 \
		--cert "$CERT" -o "$W/b.vouch" >/dev/null 2>&1 &&
	mkdir -p "$W/set" && cp "$CERT" "$W/set/cert.der" &&
	$S keys add "$W/b/cert.der" --vouch "$W/b.vouch" \
		--keys-dir "$W/set" >/dev/null 2>&1 &&
	./$H load "$W/set" | grep -qx "n=2 revoked=0 unvouched=0"
'

test_expect_success 'a config image signs with the key on a descriptor and no key file' '
	mkdir -p "$W/root/etc/shirudo" &&
	printf "eventlog.max_bytes = 0\n" >"$W/root/etc/shirudo/shirudo.conf" &&
	"$GEN" --source "$W/root" --output "$W/config" \
		--keys-dir "$W/certonly" --key-fd 3 --builder "$SHB" \
		3<"$KEY" >/dev/null 2>&1 &&
	$S image verify "$W/config" --cert "$CERT" >/dev/null 2>&1
'

test_expect_success 'a descriptor that is not open is refused and nothing is written' '
	! "$SHB" keys vouch "$W/b/cert.der" --key-fd 9 --cert "$CERT" \
		-o "$W/closed.vouch" >/dev/null 2>"$W/err" &&
	grep -q "read the signing key from descriptor 9: Bad file descriptor" \
		"$W/err" &&
	[ ! -e "$W/closed.vouch" ]
'

test_expect_success 'a descriptor open only for writing is refused' '
	! "$SHB" keys vouch "$W/b/cert.der" --key-fd 3 --cert "$CERT" \
		-o "$W/wronly.vouch" 3>"$W/wronly" >/dev/null 2>"$W/err" &&
	grep -q "read the signing key from descriptor 3" "$W/err" &&
	[ ! -e "$W/wronly.vouch" ]
'

test_expect_success 'a descriptor that holds no private key is refused' '
	! "$SHB" keys vouch "$W/b/cert.der" --key-fd 3 --cert "$CERT" \
		-o "$W/empty.vouch" 3</dev/null >/dev/null 2>"$W/err" &&
	grep -q "descriptor 3 holds no PEM private key" "$W/err" &&
	! "$SHB" keys vouch "$W/b/cert.der" --key-fd 3 --cert "$CERT" \
		-o "$W/cert.vouch" 3<"$W/cert.pem" >/dev/null 2>"$W/err" &&
	grep -q "descriptor 3 holds no PEM private key" "$W/err" &&
	[ ! -e "$W/empty.vouch" ] && [ ! -e "$W/cert.vouch" ]
'

test_expect_success '--key and --key-fd together are a usage error' '
	rc=0 &&
	{ build_fd "$W/both.upatch" --key "$KEY" --key-fd 3 3<"$KEY" \
		>/dev/null 2>"$W/err" || rc=$?; } &&
	[ "$rc" = 2 ] &&
	grep -q -- "--key and --key-fd name the same key" "$W/err" &&
	[ ! -e "$W/both.upatch" ]
'

test_done

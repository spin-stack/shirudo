#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t1013 -- make target-deps only builds sources that match their hashes
# and signatures. Fake download and signature tools serve stand-ins, so
# nothing is downloaded. Each stand-in configure script creates a marker
# file, which shows whether the build got that far. The patches carried
# for tpm2-tss do not apply to its stand-in, so the cases that reach its
# configure pass their own.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

command -v sha256sum >/dev/null 2>&1 || test_skip_all "no sha256sum"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
D=$WORK/deps
printf 'show:\n\t@echo $(OPENSSL_VERSION) $(CURL_VERSION) $(TSS_VERSION)\n' \
	>"$WORK/show.mk"
read -r openssl_v curl_v tss_v <<EOF
$(make -s -f ../Makefile.target-deps -f "$WORK/show.mk" show)
EOF

deps() {
	PATH="$WORK/bin:$PATH" make -s -C .. -f Makefile.target-deps \
		TARGET_DEPS_DIR="$D" "$@" >"$WORK/out" 2>&1
}

# standin <directory> <script> <mark>: a tarball of <directory>/<script>.
standin() {
	mkdir -p "$WORK/tree/$1" &&
	printf '#!/bin/sh\ntrue >"%s"\nexit 1\n' "$WORK/$3" >"$WORK/tree/$1/$2" &&
	chmod +x "$WORK/tree/$1/$2" &&
	tar -C "$WORK/tree" -czf "$WORK/$1.tar" "$1"
}

mkdir -p "$WORK/bin" "$D/src"
cat >"$WORK/bin/curl" <<EOF
#!/bin/sh
url=
while [ \$# -gt 0 ]; do
	case \$1 in
	-o) out=\$2; shift 2 ;;
	-*) shift ;;
	*) url=\$1; shift ;;
	esac
done
case \$url in
*openssl*) cp "$WORK/openssl-$openssl_v.tar" "\$out" ;;
*curl-*) cp "$WORK/curl-$curl_v.tar" "\$out" ;;
*tpm2-tss*.tar.gz.asc) printf 'valid\n' >"\$out" ;;
*tpm2-tss*.tar.gz) cp "$WORK/tss.tar" "\$out" ;;
*moritzbuhl.gpg) printf 'fake key\n' >"\$out" ;;
*) exit 1 ;;
esac
EOF
chmod +x "$WORK/bin/curl"
standin "openssl-$openssl_v" Configure ran-openssl
standin "curl-$curl_v" configure ran-curl
standin "tpm2-tss-$tss_v" configure ran-tss
tar -C "$WORK/tree" -czf "$WORK/tss.tar" "tpm2-tss-$tss_v"

tss_fingerprint=$(sed -n 's/^TSS_SIGNER_FINGERPRINT ?= //p' \
	../Makefile.target-deps)
cat >"$WORK/bin/gpg" <<EOF
#!/bin/sh
case " \$* " in
*--show-keys*) printf 'fpr:::::::::%s:\\n' "$tss_fingerprint" ;;
*--dearmor*)
	while [ \$# -gt 0 ]; do
		[ "\$1" = --output ] && { printf 'key\\n' >"\$2"; exit 0; }
		shift
	done
	exit 1
	;;
*) exit 1 ;;
esac
EOF
cat >"$WORK/bin/gpgv" <<'EOF'
#!/bin/sh
[ "$1" = --keyring ] && [ -s "$2" ] &&
[ -s "$4" ] && [ "$(cat "$3")" = valid ] || {
	printf 'gpgv: BAD signature\n' >&2
	exit 1
}
printf 'gpgv: Good signature\n'
EOF
chmod +x "$WORK/bin/gpg" "$WORK/bin/gpgv"

test_expect_success 'a downloaded tarball with another hash is neither kept nor unpacked' '
	! deps "$D/openssl/.built" &&
	grep -q "FAILED" "$WORK/out" &&
	! test -e "$D/src/openssl-$openssl_v.tar.gz" &&
	! test -e "$D/src/openssl-$openssl_v" &&
	! test -e "$WORK/ran-openssl"
'

test_expect_success 'a tarball an earlier run left is checked again' '
	cp "$WORK/openssl-$openssl_v.tar" "$D/src/openssl-$openssl_v.tar.gz" &&
	! deps "$D/openssl/.built" &&
	! test -e "$D/src/openssl-$openssl_v" &&
	! test -e "$WORK/ran-openssl"
'

test_expect_success 'a tarball with the hash passed for it is unpacked and configured' '
	sum=$(sha256sum <"$WORK/openssl-$openssl_v.tar") &&
	! deps "$D/openssl/.built" OPENSSL_SHA256="${sum%% *}" &&
	test -e "$WORK/ran-openssl"
'

test_expect_success 'a curl tarball with another hash is not unpacked' '
	mkdir -p "$D/openssl" && true >"$D/openssl/.built" &&
	cp "$WORK/curl-$curl_v.tar" "$D/src/curl-$curl_v.tar.xz" &&
	! deps "$D/curl/.built" &&
	! test -e "$D/src/curl-$curl_v" &&
	! test -e "$WORK/ran-curl"
'

TSS_TARBALL="$D/src/tpm2-tss-$tss_v.tar.gz"
TSS_SIGNATURE="$TSS_TARBALL.asc"
sum=$(sha256sum "$WORK/tss.tar")
TSS_TEST_SHA256=${sum%% *}

test_expect_success 'a tpm2-tss tarball with another hash is not unpacked' '
	! deps "$D/lib/.tpm2-tss-built" &&
	grep -q "FAILED" "$WORK/out" &&
	! test -e "$WORK/ran-tss"
'

test_expect_success 'a tpm2-tss key with another fingerprint is not trusted' '
	! deps "$D/lib/.tpm2-tss-built" \
		TSS_SHA256="$TSS_TEST_SHA256" \
		TSS_SIGNER_FINGERPRINT=0000000000000000000000000000000000000000 &&
	grep -q "expected 0000000000000000000000000000000000000000" "$WORK/out" &&
	! test -e "$WORK/ran-tss"
'

test_expect_success 'an invalid tpm2-tss signature is not built' '
	printf "invalid\\n" >"$TSS_SIGNATURE" &&
	! deps "$D/lib/.tpm2-tss-built" \
		TSS_SHA256="$TSS_TEST_SHA256" &&
	grep -q "BAD signature" "$WORK/out" &&
	! test -e "$WORK/ran-tss"
'

test_expect_success 'the matching tpm2-tss hash and signature reach configure' '
	printf "valid\\n" >"$TSS_SIGNATURE" &&
	! deps "$D/lib/.tpm2-tss-built" TSS_SHA256="$TSS_TEST_SHA256" \
		TSS_PATCHES= &&
	test -e "$WORK/ran-tss"
'

printf '%s\n' '--- /dev/null' '+++ b/carried' '@@ -0,0 +1 @@' '+carried' \
	>"$WORK/carried.patch"

test_expect_success 'the carried patches are applied before tpm2-tss is configured' '
	rm -f "$WORK/ran-tss" &&
	! deps "$D/lib/.tpm2-tss-built" TSS_SHA256="$TSS_TEST_SHA256" \
		TSS_PATCHES="$WORK/carried.patch" &&
	test "$(cat "$D/src/tpm2-tss-$tss_v/carried")" = carried &&
	test -e "$WORK/ran-tss"
'

test_done

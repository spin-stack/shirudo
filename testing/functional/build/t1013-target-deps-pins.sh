#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t1013 -- make target-deps only builds sources that match its pins. A
# fake curl in PATH serves stand-in tarballs, so nothing is downloaded.
# The Configure, configure or bootstrap script of each stand-in creates
# a marker file, which shows whether the build got that far. The patches
# carried for tpm2-tss do not apply to its stand-in, so the case that
# bootstraps it without testing them passes none.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

command -v sha256sum >/dev/null 2>&1 || test_skip_all "no sha256sum"
command -v git >/dev/null 2>&1 || test_skip_all "no git"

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
while [ \$# -gt 0 ]; do
	[ "\$1" = -o ] && out=\$2
	shift
done
cp "$WORK/openssl-$openssl_v.tar" "\$out"
EOF
chmod +x "$WORK/bin/curl"
standin "openssl-$openssl_v" Configure ran-openssl
standin "curl-$curl_v" configure ran-curl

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

tss=$D/src/tpm2-tss-$tss_v
mkdir -p "$tss"
printf '#!/bin/sh\ntrue >"%s"\nexit 1\n' "$WORK/ran-tss" >"$tss/bootstrap"
chmod +x "$tss/bootstrap"
git -C "$tss" init -q
git -C "$tss" add bootstrap
git -C "$tss" -c user.name=test -c user.email=test@example.invalid \
	commit -q -m 'stand in for tpm2-tss'
git -C "$tss" checkout -q --detach

test_expect_success 'a tpm2-tss checkout at another commit is not bootstrapped' '
	! deps "$D/lib/.tpm2-tss-built" &&
	grep -q "is not at the pinned commit" "$WORK/out" &&
	! test -e "$WORK/ran-tss"
'

test_expect_success 'a tpm2-tss checkout at the commit passed for it is bootstrapped' '
	! deps "$D/lib/.tpm2-tss-built" TSS_PATCHES= \
		TSS_COMMIT="$(git -C "$tss" rev-parse HEAD)" &&
	test -e "$WORK/ran-tss"
'

printf 'carried\n' >"$tss/carried"
git -C "$tss" add -N carried
git -C "$tss" diff >"$WORK/carried.patch"
rm "$tss/carried"
git -C "$tss" reset -q

test_expect_success 'the carried patches are applied before tpm2-tss is bootstrapped' '
	rm -f "$WORK/ran-tss" &&
	! deps "$D/lib/.tpm2-tss-built" TSS_PATCHES="$WORK/carried.patch" \
		TSS_COMMIT="$(git -C "$tss" rev-parse HEAD)" &&
	test -e "$tss/carried" &&
	test -e "$WORK/ran-tss"
'

test_expect_success 'a patch already applied is not applied again' '
	rm -f "$WORK/ran-tss" &&
	! deps "$D/lib/.tpm2-tss-built" TSS_PATCHES="$WORK/carried.patch" \
		TSS_COMMIT="$(git -C "$tss" rev-parse HEAD)" &&
	test "$(cat "$tss/carried")" = carried &&
	test -e "$WORK/ran-tss"
'

test_done

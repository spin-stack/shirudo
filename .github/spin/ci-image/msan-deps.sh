#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Build the libraries the MemorySanitizer suite links, each instrumented:
# MemorySanitizer takes what code it did not instrument writes as never
# written, so a library left as the distribution ships it makes every read
# of its output a report. LuaJIT is left out, its interpreter being
# assembly, and with it the decoder tests. The libraries go to
# MSAN_PREFIX, /tmp/shirudo-msan by default.
#
# A copy of .github/scripts/msan-deps.sh, without its cache, so that the
# CI image takes its pins from a file of the fork's own.

set -eu

ZLIB_VERSION=1.4
ZLIB_SHA256=02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584
OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
ELFUTILS_VERSION=0.197
ELFUTILS_SHA256=1fdf525f22dcf796d99a99ba3ea00a1f7b1ae5421bc62e8443a708920b99b904
CURL_VERSION=8.24.0
CURL_SHA256=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174
TSS_VERSION=4.2.1
TSS_SHA256=d4aadbc1610876385a370494bbfd7d994356f446dff60cd09eea5933befb1471
TSS_SIGNER_FINGERPRINT=DF46949295D2AA0F3479BF4A965B305B2BFAB54E

CC=${CC:-clang-23}
prefix=${MSAN_PREFIX:-/tmp/shirudo-msan}
work=${MSAN_WORK:-/tmp/msan-src}
jobs=$(nproc)

msan="-fsanitize=memory -fsanitize-memory-track-origins=2 -fno-omit-frame-pointer -g -O1"
export CC
export CFLAGS="$msan"
export LDFLAGS="-fsanitize=memory -L$prefix/lib -Wl,-rpath,$prefix/lib"
export CPPFLAGS="-I$prefix/include"
export PKG_CONFIG_PATH="$prefix/lib/pkgconfig"

fetch() {
	url=$1 sum=$2
	file="$work/${url##*/}"
	[ -f "$file" ] || curl -fsSL --retry 3 -o "$file" "$url"
	printf '%s  %s\n' "$sum" "$file" | sha256sum -c --quiet
	tar -C "$work" -xf "$file"
}

rm -rf "$prefix"
mkdir -p "$work" "$prefix"

fetch "https://github.com/madler/zlib/releases/download/v$ZLIB_VERSION/zlib-$ZLIB_VERSION.tar.gz" \
	"$ZLIB_SHA256"
(cd "$work/zlib-$ZLIB_VERSION" &&
	./configure --prefix="$prefix" &&
	make -j"$jobs" && make install)

# No assembly, which the sanitizer cannot see into either.
fetch "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz" \
	"$OPENSSL_SHA256"
(cd "$work/openssl-$OPENSSL_VERSION" &&
	CFLAGS='' LDFLAGS='' CPPFLAGS='' ./Configure linux-x86_64-clang \
		--prefix="$prefix" --openssldir=/etc/ssl --libdir=lib \
		enable-msan no-asm no-docs no-tests \
		-fsanitize-memory-track-origins=2 -Wl,-rpath,"$prefix/lib" &&
	make -j"$jobs" && make install_sw)

# libelf alone, the part libbpf links.
fetch "https://sourceware.org/elfutils/ftp/$ELFUTILS_VERSION/elfutils-$ELFUTILS_VERSION.tar.bz2" \
	"$ELFUTILS_SHA256"
(cd "$work/elfutils-$ELFUTILS_VERSION" &&
	./configure --prefix="$prefix" --enable-sanitize-memory \
		--disable-debuginfod --disable-libdebuginfod --without-bzlib \
		--without-lzma --without-zstd &&
	make -j"$jobs" -C lib && make -j"$jobs" -C libelf &&
	make -C libelf install && make -C config install-pkgconfigDATA)

fetch "https://curl.se/download/curl-$CURL_VERSION.tar.xz" "$CURL_SHA256"
(cd "$work/curl-$CURL_VERSION" &&
	./configure --prefix="$prefix" --with-openssl="$prefix" \
		--with-zlib="$prefix" \
		--with-ca-bundle=/etc/ssl/certs/ca-certificates.crt \
		--with-ca-path=/etc/ssl/certs \
		--disable-alt-svc --disable-bearer-auth --disable-digest-auth \
		--disable-kerberos-auth --disable-negotiate-auth --disable-cookies \
		--disable-dateparse --disable-doh \
		--disable-form-api --disable-get-easy-options --disable-headers-api \
		--disable-hsts --disable-ipfs --disable-mime --disable-netrc \
		--disable-websockets --disable-ares --enable-threaded-resolver \
		--without-libpsl --without-brotli --without-zstd \
		--without-nghttp2 --without-nghttp3 --without-ngtcp2 \
		--without-libidn2 --without-librtmp --without-libssh2 \
		--without-libssh --without-libgsasl \
		--disable-ldap --disable-ldaps --disable-rtsp --disable-dict \
		--disable-telnet --disable-tftp --disable-pop3 --disable-imap \
		--disable-smtp --disable-gopher --disable-mqtt \
		--disable-ftp --disable-file --disable-manual --disable-docs &&
	make -j"$jobs" && make install)

TSS_TARBALL="$work/tpm2-tss-$TSS_VERSION.tar.gz"
TSS_SIGNATURE="$TSS_TARBALL.asc"
TSS_SIGNER_KEY="$work/tpm2-tss-release-key.asc"
TSS_KEYRING="$work/tpm2-tss-release-key.gpg"
[ -f "$TSS_TARBALL" ] ||
	curl -fsSL --retry 3 \
		"https://github.com/tpm2-software/tpm2-tss/releases/download/$TSS_VERSION/tpm2-tss-$TSS_VERSION.tar.gz" \
		-o "$TSS_TARBALL"
printf '%s  %s\n' "$TSS_SHA256" "$TSS_TARBALL" |
	sha256sum -c --quiet
[ -f "$TSS_SIGNATURE" ] ||
	curl -fsSL --retry 3 \
		"https://github.com/tpm2-software/tpm2-tss/releases/download/$TSS_VERSION/tpm2-tss-$TSS_VERSION.tar.gz.asc" \
		-o "$TSS_SIGNATURE"
[ -f "$TSS_SIGNER_KEY" ] ||
	curl -fsSL --retry 3 https://github.com/moritzbuhl.gpg \
		-o "$TSS_SIGNER_KEY"
fingerprint=$(gpg --batch --with-colons --show-keys "$TSS_SIGNER_KEY" |
	awk -F: '$1 == "fpr" { print $10; exit }')
[ "$fingerprint" = "$TSS_SIGNER_FINGERPRINT" ] || {
	printf 'tpm2-tss signing key has fingerprint %s, not the pinned key\n' \
		"$fingerprint" >&2
	exit 1
}
gpg --batch --yes --dearmor --output "$TSS_KEYRING" "$TSS_SIGNER_KEY"
gpgv --keyring "$TSS_KEYRING" "$TSS_SIGNATURE" "$TSS_TARBALL"
tar -C "$work" -xf "$TSS_TARBALL"
(cd "$work/tpm2-tss-$TSS_VERSION" &&
	./configure --prefix="$prefix" --libdir="$prefix/lib" \
		--disable-defaultflags --disable-fapi --disable-policy \
		--disable-doxygen-doc \
		--disable-tcti-i2c-ftdi --disable-tcti-spi-ftdi \
		--disable-tcti-spi-ltt2go --disable-tcti-libtpms \
		--disable-tcti-pcap &&
	make -j"$jobs" && make install)

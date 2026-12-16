#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/spin/ci-image/build.sh -- install, in the fork's CI image, what
# the Sanitizers jobs would otherwise fetch and build on every run: sid's
# packages at a fixed snapshot with clang 23, OpenSSL and libtpms built
# from source, the MemorySanitizer builds of the libraries shirudo links,
# and the BTF of the test kernel. Every pin is in this directory, which
# upstream never touches, so what goes into the image is ours to change.
#
#   sh build.sh    (as root, in the Containerfile beside it)

set -eu

SNAPSHOT=20261119T120000Z
LLVM=23
OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
LIBTPMS_COMMIT=165c303ccc4784fb3d8cadbb3d71205641ba380b
LIBTPMS_SHA256=b5b4917ab5f9360377a93f74b406fbc2e5ee0a1a0b6d18018762793d03f48741
# The test kernel of testing/vm/kernel-artifact.sh, for its BTF alone.
KERNEL_RUN_ID=45212180772
KERNEL_SHA256=f3e660ce7b1e0cea8d3d1c19d8f3a75097c8aa9cf1dbc10b7ad81abfa2134a9b

src=$(cd "$(dirname "$0")" && pwd)
opt=/opt/shirudo-ci
work=/tmp/ci-image
jobs=$(nproc)
export DEBIAN_FRONTEND=noninteractive

fetch() {
	curl -fsSL --retry 3 -o "$work/$1" "$2"
	printf '%s  %s\n' "$3" "$work/$1" | sha256sum -c --quiet
}

# The base image has no certificates; apt checks the signature of what it
# fetches over HTTP all the same.
rm -f /etc/apt/sources.list.d/*
echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/$SNAPSHOT/ sid main" \
	>/etc/apt/sources.list
apt-get update
apt-get install -y --no-install-recommends \
	autoconf \
	autoconf-archive \
	automake \
	bison \
	build-essential \
	ca-certificates \
	ccache \
	"clang-$LLVM" \
	coccinelle \
	cryptsetup-bin \
	curl \
	e2fsprogs \
	flex \
	gawk \
	git \
	gnupg \
	gpgv \
	jq \
	libclang-rt-$LLVM-dev \
	libcurl4-openssl-dev \
	libelf-dev \
	libltdl-dev \
	libluajit-5.1-dev \
	libpython3-dev \
	libssl-dev \
	libtool \
	libtpms-dev \
	libtss2-dev \
	"llvm-$LLVM" \
	pkg-config \
	python3 \
	unzip \
	xz-utils \
	zlib1g-dev
sed -i 's|http://snapshot|https://snapshot|' /etc/apt/sources.list
for tool in clang llvm-strip llvm-objcopy llvm-symbolizer; do
	ln -sf "/usr/lib/llvm-$LLVM/bin/$tool" "/usr/bin/$tool"
done
update-ccache-symlinks
mkdir -p "$work" "$opt"

# OpenSSL >= 3.5, which sid's snapshot predates, for the ASan and UBSan
# build and the fuzz targets alike.
fetch openssl.tar.gz \
	"https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz" \
	"$OPENSSL_SHA256"
tar -C "$work" -xf "$work/openssl.tar.gz"
(cd "$work/openssl-$OPENSSL_VERSION" &&
	./Configure --prefix="$opt/openssl" --openssldir=/etc/ssl --libdir=lib \
		no-docs no-tests &&
	make -j"$jobs" && make install_sw)

# libtpms against it, which the fuzz targets of the TPM code link.
fetch libtpms.tar.gz \
	"https://github.com/stefanberger/libtpms/archive/$LIBTPMS_COMMIT.tar.gz" \
	"$LIBTPMS_SHA256"
tar -C "$work" -xf "$work/libtpms.tar.gz"
(cd "$work/libtpms-$LIBTPMS_COMMIT" &&
	export PKG_CONFIG_PATH="$opt/openssl/lib/pkgconfig" &&
	./autogen.sh &&
	./configure --prefix="$opt/libtpms" --with-tpm2 --with-openssl &&
	make -j"$jobs" && make install)

MSAN_PREFIX="$opt/msan" MSAN_WORK="$work/msan" sh "$src/msan-deps.sh"

# make takes the BTF the BPF programs are built against from
# artifacts/bpf-next-kernel-debs/vmlinux.btf; the job copies it there.
fetch kernel.zip \
	"https://github.com/shirudo-dev/shirudo/releases/download/test-kernel-$KERNEL_RUN_ID/kernel-packages-x86-64-ci.zip" \
	"$KERNEL_SHA256"
unzip -q -d "$work/kernel" "$work/kernel.zip" '*/vmlinux-*.btf'
set -- "$work"/kernel/*/vmlinux-*.btf
[ $# -eq 1 ] && [ -s "$1" ] || {
	echo 'build.sh: the kernel artifact holds no single vmlinux-*.btf' >&2
	exit 1
}
cp "$1" "$opt/vmlinux.btf"

rm -rf "$work" /var/lib/apt/lists/*

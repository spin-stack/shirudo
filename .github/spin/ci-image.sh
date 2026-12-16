#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/spin/ci-image.sh -- the fork's CI image, named after a hash of
# the files that build it, so that a change to them names another image.
# The workflow keeps it in the Actions cache as build/ci-image.tar.zst:
#
#   tag                     print the image's name
#   run <arg>...            load the image from build/ci-image.tar.zst, or
#                           build it and write the file when there is
#                           none, and run .github/spin/sanitizers.sh in it
#                           with the checkout at /host
#
# Run from the top of the checkout.

set -eu

dir=.github/spin/ci-image
archive=build/ci-image.tar.zst
hash=$(find "$dir" -type f | LC_ALL=C sort | xargs sha256sum |
	sha256sum | cut -c1-16)
tag=shirudo-ci:$hash

# MemorySanitizer's runtime refuses the 32 bits of mmap randomness of
# GitHub's Ubuntu runners, in the image's build and in the jobs; 28 is
# the kernel's default. Only root reads the setting.
mmap_bits() {
	bits=$(sudo -n sysctl -n vm.mmap_rnd_bits 2>/dev/null) || return 0
	[ "$bits" -le 28 ] || sudo -n sysctl -qw vm.mmap_rnd_bits=28
}

case ${1:-} in
tag)
	echo "$tag"
	;;
run)
	shift
	mmap_bits
	if [ -s "$archive" ]; then
		zstd -dcq "$archive" | docker load -q
	else
		echo "ci-image: no $archive; building $tag" >&2
		docker build -f "$dir/Containerfile" -t "$tag" "$dir"
		mkdir -p "$(dirname "$archive")"
		docker save "$tag" | zstd -q -T0 -3 -o "$archive"
	fi
	docker run --rm --privileged -v "$PWD:/host" \
		-e CC -e SHIRUDO_SKIP_TREE_CHECKS \
		"$tag" sh /host/.github/spin/sanitizers.sh "$@"
	;;
*)
	echo 'usage: ci-image.sh tag | run <arg>...' >&2
	exit 2
	;;
esac

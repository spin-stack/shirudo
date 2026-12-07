# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# shellcheck shell=bash

# A script run through a shirudo command sets prog to that command.
die()
{
	printf '%s: %s\n' "${prog:-${0##*/}}" "$*" >&2
	exit 1
}

require_command()
{
	command -v "$1" >/dev/null || die "$2"
}

# A target takes only ML-DSA-87 certificates and refuses any other at
# boot, when it no longer comes up protected: have the helper find one
# among the certificates while the image is still being made.
check_certificates()
{
	local builder=$1

	shift
	[ $# -eq 0 ] || "$builder" keys check "$@" ||
		die 'an image takes only ML-DSA-87 certificates'
}

require_new_output()
{
	[ ! -e "$1" ] && [ ! -L "$1" ] ||
		die "${2:-output} already exists: $1"
}

check_image_options()
{
	local output=$1 keys_dir=$2 size=$3 suffix

	[ -n "$output" ] || die '--output is required'
	[ -n "$keys_dir" ] && [ -d "$keys_dir" ] ||
		die '--keys-dir needs a directory'
	case "$size" in ''|*[!0-9]*) die '--size must be an integer in MiB' ;; esac
	[ "${#size}" -le 7 ] && [ "$size" -ge 1 ] && [ "$size" -le 1048576 ] ||
		die '--size must be between 1 and 1048576 MiB'
	for suffix in .img .verity .roothash .p7s; do
		require_new_output "$output$suffix"
	done
}

escape_sed_replacement()
{
	printf '%s' "$1" | sed 's/[\\&|]/\\&/g'
}

image_digest()
{
	sha256sum <"$1" | cut -d ' ' -f 1
}

# The values an image would otherwise draw at random, from a digest of
# what the image holds: the dm-verity salt and UUID from the file system,
# the file system's own UUID and directory hash seed from the file system
# built under a fixed pair. The same source then gives the same image and
# the same root hash, so whoever keeps the root hash alone, an operator
# or a control plane that published the image, builds it again instead of
# storing its bytes. $1 names what is derived and separates one value
# from another; $2 is the digest it comes from.
#
# A derived value is as public as the image. dm-verity keeps the salt and
# the UUID in the hash tree's superblock, which ships beside the image,
# and the digest covers only bytes the image itself carries. The private
# key never enters the image, and no derived value comes from it.
derive_hex()
{
	printf 'shirudo image %s\n%s\n' "$1" "$2" | sha256sum | cut -d ' ' -f 1
}

# The same derivation as a UUID, RFC 9562 version 8, which leaves every
# bit but its version and variant to the scheme that sets them.
derive_uuid()
{
	local hex variant

	hex=$(derive_hex "$1" "$2")
	variant=$(printf '%x' "$((8 + 0x${hex:16:1} % 4))")
	printf '%s-%s-8%s-%s%s-%s\n' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" \
		"$variant" "${hex:17:3}" "${hex:20:12}"
}

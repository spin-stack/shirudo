#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5011 -- the image generators build the same bytes from the same
# source. Two runs over one source directory give the same file system,
# the same hash tree and the same root hash, whenever they run and
# whoever runs them, so an operator who kept the root hash alone builds
# the image again instead of storing it.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=${SHIRUDO_IMAGE_TEST_SHIRUDO:-../shirudo}
B=${SHIRUDO_IMAGE_TEST_BUILDER:-../tools/shirudo-build/shirudo-build}
G=../tools/gen-image
SALT=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
W=$(mktemp -d) || exit 1
trap 'rm -rf "$W"' EXIT

test_expect_success 'operator image tools are available' '
	[ -x "$S" ] && [ -x "$B" ] &&
	command -v mkfs.ext4 >/dev/null 2>&1 &&
	command -v debugfs >/dev/null 2>&1 &&
	command -v veritysetup >/dev/null 2>&1
'
if [ ! -x "$S" ] || [ ! -x "$B" ] ||
   ! command -v mkfs.ext4 >/dev/null 2>&1 ||
   ! command -v debugfs >/dev/null 2>&1 ||
   ! command -v veritysetup >/dev/null 2>&1; then
	test_done
fi
"$S" genkey --keys-dir "$W/keys" >/dev/null 2>&1 || exit 1

mkdir -p "$W/source/etc/shirudo" "$W/source/keys/trusted"
printf 'eventlog.max_bytes = 12345\n' >"$W/source/etc/shirudo/shirudo.conf"
cp "$W/keys/cert.der" "$W/source/keys/trusted/signer.der"

build()
{
	"$G/shirudo-gen-image" --source "$2" --output "$W/$1" \
		--keys-dir "$W/keys" --builder "$B" --size 4 >/dev/null
}

runtime()
{
	"$G/shirudo-gen-runtime" --binary "$W/static-probe" \
		--bootstrap-binary "$W/static-probe" \
		--bootstrap-conf "$W/bootstrap.conf" \
		--cert "$W/keys/cert.der" --config-cert "$W/keys/cert.der" \
		--keys-dir "$W/keys" --builder "$B" --output "$W/$1" --size 128
}

filesystem_uuid()
{
	debugfs -R "show_super_stats -h" "$1" 2>/dev/null |
		sed -n 's/^Filesystem UUID: *//p'
}

# The two times the superblock keeps, both at the epoch, which is
# midnight where this reads them: an image that carries no time of its
# build. Fails on a superblock that holds another time, and on one that
# names neither time, where an answer of nothing would hold nothing.
epoch_times()
{
	TZ=UTC0 debugfs -R "show_super_stats -h" "$1" 2>/dev/null |
		sed -n 's/^Last \(write time\|checked\): *//p' >"$W/times" &&
	[ "$(wc -l <"$W/times")" -eq 2 ] &&
	! grep -v "^Thu Jan  1 00:00:00 1970$" "$W/times"
}

# A second passes between the two builds: both runs of the first version
# of this test finished inside one second, and so held nothing against a
# time the build reads from the clock.
test_expect_success 'two runs over one source give the same image' '
	build first "$W/source" &&
	sleep 1 &&
	build second "$W/source" &&
	cmp "$W/first.img" "$W/second.img" &&
	cmp "$W/first.verity" "$W/second.verity" &&
	cmp "$W/first.roothash" "$W/second.roothash"
'

test_expect_success 'an image carries no time of its build' '
	epoch_times "$W/first.img"
'

test_expect_success 'a copy of the source staged later gives the same image' '
	cp -R "$W/source" "$W/restaged" &&
	find "$W/restaged" -exec touch {} + &&
	build restaged "$W/restaged" &&
	cmp "$W/first.img" "$W/restaged.img" &&
	cmp "$W/first.roothash" "$W/restaged.roothash"
'

test_expect_success 'the image holds every file as root' '
	for path in /etc /etc/shirudo /etc/shirudo/shirudo.conf \
		/keys /keys/trusted /keys/trusted/signer.der; do
		debugfs -R "stat $path" "$W/first.img" 2>/dev/null >"$W/stat" &&
		grep -Eq "User: +0 +Group: +0" "$W/stat" || exit 1
	done
'

test_expect_success 'another source gives another root hash and another UUID' '
	printf "eventlog.max_bytes = 12346\n" >"$W/source/etc/shirudo/shirudo.conf" &&
	build changed "$W/source" &&
	! cmp -s "$W/first.roothash" "$W/changed.roothash" &&
	! cmp -s "$W/first.img" "$W/changed.img" &&
	[ -n "$(filesystem_uuid "$W/first.img")" ] &&
	[ "$(filesystem_uuid "$W/first.img")" != \
		"$(filesystem_uuid "$W/changed.img")" ]
'

test_expect_success 'a given salt still sets the hash tree salt' '
	"$G/shirudo-gen-verity" --builder "$B" "$W/first.img" -o "$W/salted" \
		--keys-dir "$W/keys" --salt "$SALT" >/dev/null &&
	veritysetup dump "$W/salted.verity" >"$W/dump" &&
	grep -q "$SALT" "$W/dump" &&
	! cmp -s "$W/first.verity" "$W/salted.verity"
'

test_expect_success 'a source name with a quote is refused' '
	mkdir -p "$W/quoted/etc" && touch "$W/quoted/etc/a\"b" &&
	! "$G/shirudo-gen-image" --source "$W/quoted" --output "$W/quoted-image" \
		--keys-dir "$W/keys" --builder "$B" 2>"$W/quoted.err" &&
	grep -q "carries no quote, backslash or control character" "$W/quoted.err" &&
	[ ! -e "$W/quoted-image.img" ]
'

if command -v llvm-strip >/dev/null 2>&1 && command -v readelf >/dev/null 2>&1; then
	# The generator says on its standard error where a target runs the
	# image from, which the harness keeps for a failure to show, and
	# cmp names the byte where two images part on its standard output.
	test_expect_success 'two runtime images from one binary are the same' '
		cp fixtures/image-runtime.conf "$W/bootstrap.conf" &&
		${CC:-cc} -static fixtures/image-static-probe.c -o "$W/static-probe" &&
		runtime first-runtime &&
		sleep 1 &&
		runtime second-runtime &&
		cmp "$W/first-runtime.img" "$W/second-runtime.img" >&2 &&
		cmp "$W/first-runtime.verity" "$W/second-runtime.verity" >&2 &&
		cmp "$W/first-runtime.roothash" "$W/second-runtime.roothash" >&2 &&
		epoch_times "$W/first-runtime.img"
	'
fi

test_done

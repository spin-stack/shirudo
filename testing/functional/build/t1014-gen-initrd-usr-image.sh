#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t1014 -- shirudo-gen-initrd --usr-image splits an initrd: its /usr goes
# to an EROFS image followed by its dm-verity hash tree, and the archive
# keeps the rest, with shirudo-usr-init as /init and usr.verity naming
# the image's root hash. A stand-in dracut writes the archive of a small
# tree, compressed unless it is asked for --no-compress.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

for tool in mkfs.erofs fsck.erofs veritysetup cpio; do
	command -v "$tool" >/dev/null 2>&1 || test_skip_all "no $tool"
done
G=../tools/gen-initrd/shirudo-gen-initrd
INIT=../tools/gen-initrd/shirudo-usr-init
[ -x "$INIT" ] || test_skip_all "no $INIT; make usr-init builds it"

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
T=$W/tree
mkdir -p "$W/bin" "$W/dracut/modules.d" "$T/etc/shirudo/keys" \
	"$T/etc/systemd/system/initrd.target.wants" "$T/usr/bin" \
	"$T/usr/lib/systemd/system"
printf 'systemd\n' >"$T/usr/lib/systemd/systemd"
printf 'shirudo\n' >"$T/usr/bin/shirudo"
# Enough data blocks for a hash tree of two levels.
seq 1 100000 >"$T/usr/lib/data"
for f in shirudo-initrd.service systemd-pcrphase-initrd.service; do
	printf '[Unit]\n' >"$T/usr/lib/systemd/system/$f"
done
for l in libtss2-esys.so.0 libtss2-mu.so.0 libtss2-rc.so.0 \
	libtss2-tcti-device.so.0 libcrypto.so.3; do
	printf '%s\n' "$l" >"$T/usr/lib/$l"
done
printf 'cert\n' >"$T/etc/shirudo/keys/cert.der"
printf 'conf\n' >"$T/etc/shirudo/shirudo.conf"
printf 'NAME=initrd\n' >"$T/etc/initrd-release"
ln -s ../../../../usr/lib/systemd/system/shirudo-initrd.service \
	"$T/etc/systemd/system/initrd.target.wants/shirudo-initrd.service"
ln -s usr/lib/systemd/systemd "$T/init"
ln -s usr/bin "$T/bin"
printf '[Unit]\n' >"$W/unit"

# dracut writes the archive of the tree to its last argument.
cat >"$W/bin/dracut" <<STANDIN
#!/bin/sh
for out; do :; done
compress=gzip
for arg; do
	[ "\$arg" != --no-compress ] || compress=cat
done
cd "$T" && find . -mindepth 1 | LC_ALL=C sort |
	cpio -o -H newc --quiet | \$compress >"\$out"
STANDIN
printf '#!/bin/sh\ncpio -it --quiet <"$1"\n' >"$W/bin/lsinitrd"
chmod +x "$W/bin/dracut" "$W/bin/lsinitrd"

# split <archive> <image>
split() {
	PATH="$W/bin:$PATH" dracutbasedir="$W/dracut" bash $G --no-kernel \
		--unit "$W/unit" --output "$1" --usr-image "$2" >"$W/out" 2>&1
}

# verity_param <key> <usr.verity>
verity_param() {
	sed -n "s/^$1=//p" "$2"
}

test_expect_success 'the generator refuses --usr-image without --output' '
	! PATH="$W/bin:$PATH" bash $G --usr-image "$W/none.usr" >"$W/err" 2>&1 &&
	grep -q -- "--usr-image needs --output" "$W/err"
'

test_expect_success 'the archive keeps the rest of the initrd, shirudo-usr-init as /init and /usr empty' '
	split "$W/initrd.img" "$W/initrd.usr" &&
	mkdir "$W/root" &&
	(cd "$W/root" && cpio -idm --quiet) <"$W/initrd.img" &&
	cmp "$W/root/init" "$INIT" &&
	[ -d "$W/root/usr" ] && [ -z "$(ls -A "$W/root/usr")" ] &&
	! cpio -it --quiet <"$W/initrd.img" | grep -q "^usr/." &&
	[ "$(readlink "$W/root/bin")" = usr/bin ] &&
	cmp "$W/root/etc/shirudo/keys/cert.der" "$T/etc/shirudo/keys/cert.der"
'

test_expect_success 'usr.verity names the data blocks of the EROFS image and its root hash' '
	v=$W/root/usr.verity &&
	[ "$(wc -l <"$v")" = 2 ] &&
	blocks=$(verity_param data_blocks "$v") &&
	[ "$(od -An -tx4 -j1024 -N4 "$W/initrd.usr" | tr -d " ")" = e0f5e1e2 ] &&
	[ "$(od -An -tu4 -j1060 -N4 "$W/initrd.usr" | tr -d " ")" = "$blocks" ] &&
	[ "$(stat -c %s "$W/initrd.usr")" -gt $((blocks * 4096)) ] &&
	verity_param root_hash "$v" | grep -q -x "[0-9a-f]\{64\}"
'

test_expect_success 'veritysetup verifies the image by that root hash, the tree right after the data' '
	v=$W/root/usr.verity &&
	blocks=$(verity_param data_blocks "$v") &&
	veritysetup verify --no-superblock --format=1 --hash=sha256 --salt=- \
		--data-block-size=4096 --hash-block-size=4096 \
		--data-blocks="$blocks" --hash-offset=$((blocks * 4096)) \
		"$W/initrd.usr" "$W/initrd.usr" "$(verity_param root_hash "$v")"
'

test_expect_success 'the image holds the /usr of the initrd' '
	fsck.erofs --extract="$W/usr" "$W/initrd.usr" >/dev/null &&
	diff -r "$T/usr" "$W/usr"
'

test_expect_success 'the same tree at another time gives the same archive and image' '
	touch -d @86400 "$T/etc/initrd-release" "$T/usr/bin/shirudo" &&
	split "$W/again.img" "$W/again.usr" &&
	cmp "$W/initrd.img" "$W/again.img" &&
	cmp "$W/initrd.usr" "$W/again.usr"
'

test_expect_success 'the check passes the archive with its image' '
	bash $G --check "$W/initrd.img" --usr-image "$W/initrd.usr" >"$W/out" 2>&1 &&
	grep -q "root hash $(verity_param root_hash "$W/root/usr.verity")" "$W/out"
'

test_expect_success 'the check refuses the image with one data byte changed' '
	cp "$W/initrd.usr" "$W/bad.usr" &&
	printf x | dd of="$W/bad.usr" bs=1 seek=$((10 * 4096 + 7)) \
		conv=notrunc 2>/dev/null &&
	! cmp -s "$W/initrd.usr" "$W/bad.usr" &&
	! bash $G --check "$W/initrd.img" --usr-image "$W/bad.usr" >"$W/out" 2>&1 &&
	grep -q "does not match root hash" "$W/out"
'

test_expect_success 'the check of the archive alone names --usr-image' '
	! PATH="$W/bin:$PATH" bash $G --check "$W/initrd.img" >"$W/out" 2>&1 &&
	grep -q "keeps its /usr in an image; name it with --usr-image" "$W/out"
'

test_done

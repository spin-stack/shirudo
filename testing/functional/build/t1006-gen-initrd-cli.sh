#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t1006 -- the initrd generator and the installer: the parts that need
# neither root nor dracut, which is their option handling, the check of
# an initrd's members, the plan the installer prints for --dry-run and
# the parameter they agree on.

cd "$(dirname "$0")/../.."
. ./test-lib.sh
G=../tools/gen-initrd/shirudo-gen-initrd
I=../tools/gen-initrd/install.sh
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
printf 'not a certificate\n' >"$W/cert.der"
: >"$W/shirudo-target_0_amd64.deb"
test_expect_success 'the generator always enables boot enrollment in both keyrings' '
	[ "$(bash $G --print-cmdline)" = "bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1" ]
'

test_expect_success 'the generator refuses an unknown option' '
	! bash $G --bogus >/dev/null 2>&1 &&
	bash $G --help | grep -q -- "--binary-path"
'

test_expect_success 'the generator check refuses a missing initrd' '
	! bash $G --check "$W/none.img" >/dev/null 2>&1
'

# lsinitrd stands in for dracut's: it lists what the check looks for.
mkdir "$W/bin"
printf '#!/bin/sh\ncat "%s"\n' "$W/listing" >"$W/bin/lsinitrd"
chmod +x "$W/bin/lsinitrd"
printf 'an archive\n' >"$W/initrd.img"
printf '%s\n' usr/bin/shirudo etc/shirudo/keys/cert.der \
	etc/shirudo/shirudo.conf usr/lib/systemd/system/shirudo-initrd.service \
	etc/systemd/system/initrd.target.wants/shirudo-initrd.service \
	usr/lib/systemd/system/systemd-pcrphase-initrd.service \
	etc/initrd-release >"$W/listing"
test_expect_success 'the generator check refuses an initrd without the TPM libraries systemd-pcrextend loads' '
	! PATH="$W/bin:$PATH" bash $G --check "$W/initrd.img" >"$W/out" 2>&1 &&
	grep -q "missing from $W/initrd.img: libtss2-esys, which systemd-pcrextend loads" "$W/out" &&
	grep -q "missing from $W/initrd.img: libcrypto," "$W/out"
'

test_expect_success 'the generator check passes an initrd with them' '
	for l in libtss2-esys.so.0 libtss2-mu.so.0 libtss2-rc.so.0 \
		libtss2-tcti-device.so.0 libcrypto.so.3; do
		printf "usr/lib/x86_64-linux-gnu/%s\n" "$l" >>"$W/listing"
	done &&
	PATH="$W/bin:$PATH" bash $G --check "$W/initrd.img" >"$W/out" 2>&1 &&
	grep -q "holds shirudo, the certificate and shirudo-initrd.service" "$W/out"
'

if [ "$(id -u)" != 0 ]; then
	test_expect_success 'the generator needs root only to replace the host initrd' '
		! bash $G --kver 0 >/dev/null 2>"$W/err" &&
		grep -q "run as root, or name an --output" "$W/err"
	'
fi

test_expect_success 'the installer plans the package, the certificate and the initrd' '
	bash $I --dry-run --package "$W/shirudo-target_0_amd64.deb" \
		--cert "$W/cert.der" --no-cmdline --no-initrd >"$W/plan" &&
	grep -q "dpkg -i $W/shirudo-target_0_amd64.deb" "$W/plan" &&
	grep -q "install -m 0644 $W/cert.der /var/lib/shirudo/keys/cert.der" "$W/plan" &&
	grep -q "reboot\|production configuration" "$W/plan"
'

test_expect_success 'the installer refuses to start the removed root-only mode' '
	! bash $I --dry-run --now >"$W/now" 2>&1 &&
	grep -q "unknown option" "$W/now"
'

test_expect_success 'the installer refuses an unknown option' '
	! bash $I --dry-run --bogus >/dev/null 2>&1
'

test_done

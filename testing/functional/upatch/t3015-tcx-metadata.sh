#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3015 -- tcx sections sign their direction and device class mask, and
# every other tc section is refused.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

SHB="$(pwd)/../tools/shirudo-build/shirudo-build"
CHECK=helper/test-upatch-prog-metadata
[ -x "$SHB" ] || test_skip_all "shirudo-build not built"
[ -x "$CHECK" ] || test_skip_all "metadata helper not built"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj /CN=t3015 \
	>/dev/null 2>&1 || test_skip_all "OpenSSL ML-DSA unavailable"

build_tc() {
	cat >"$WORK/tc.bpf.c" <<-EOF
	// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
	#include "vmlinux.h"
	#include <bpf/bpf_helpers.h>
	char _license[] SEC("license") = "Dual BSD/GPL";
	SEC("$1")
	int pass(struct __sk_buff *skb) { return TCX_NEXT; }
	EOF
	(cd .. && "$SHB" "$WORK/tc.bpf.c" -o "$WORK/tc.upatch" \
		--name tc --emit-artifacts --vmlinux vendor/linux/vmlinux.h \
		--key "$WORK/k.pem" --cert "$WORK/c.der") >"$WORK/log" 2>&1
}

check_masks() {
	for dir in ingress egress; do
		for mask in $(seq 1 31); do
			if [ $((mask & 4)) -ne 0 ]; then
				! build_tc "tcx/$dir/$mask" || return 1
				continue
			fi
			build_tc "tcx/$dir/$mask" &&
			"$CHECK" "$WORK/tc.upatch" "tcx-$dir" "$mask" || return 1
		done
	done
}

check_rejections() {
	for section in tc tc/ingress tc/egress classifier action tcx/ingress \
		tcx/egress tcx/egress/ tcx/egress/0 tcx/egress/32 \
		tcx/egress/0x8 tcx/egress/eth0 tcx/ingress/+1 tcx/other/8; do
		if build_tc "$section"; then
			return 1
		fi
		grep -q "unsupported tc section\|invalid tcx device class mask" \
			"$WORK/log" || return 1
	done
}

test_expect_success 'every class mask of either direction survives signing and parsing, and bit 4 fails' '
	check_masks
'

test_expect_success 'an object input keeps the signed tcx selection' '
	build_tc tcx/egress/8 &&
	(cd .. && "$SHB" "$WORK/tc.o" -o "$WORK/object.upatch" \
		--name tc --key "$WORK/k.pem" --cert "$WORK/c.der") &&
	"$CHECK" "$WORK/object.upatch" tcx-egress 8
'

test_expect_success 'tc sections without tcx, a direction or a mask fail' '
	check_rejections
'

test_done

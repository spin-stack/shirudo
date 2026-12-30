#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3017 -- fentry, fexit, fmod_ret, lsm and tp_btf programs sign the
# name their loader looks up in the kernel's BTF, the function, the LSM
# hook or the tracepoint, which bpm import reports and the target holds
# the link to. A module's function is signed with its module, and looked
# up without it. A name the metadata cannot hold is refused at build time,
# and so is a module where the kernel looks up none.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

SHB="$(pwd)/../tools/shirudo-build/shirudo-build"
CHECK=helper/test-upatch-prog-metadata
[ -x "$SHB" ] || test_skip_all "shirudo-build not built"
[ -x "$CHECK" ] || test_skip_all "metadata helper not built"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj /CN=t3017 \
	>/dev/null 2>&1 || test_skip_all "OpenSSL ML-DSA unavailable"

# Builds one program in SEC("$1") into $WORK/hook.upatch; the log is $WORK/log.
build_hook() {
	cat >"$WORK/hook.bpf.c" <<-EOF
	// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
	#include "vmlinux.h"
	#include <bpf/bpf_helpers.h>
	char _license[] SEC("license") = "Dual BSD/GPL";
	SEC("$1")
	int hook(void *ctx) { return 0; }
	EOF
	(cd .. && "$SHB" "$WORK/hook.bpf.c" -o "$WORK/hook.upatch" \
		--name hook --vmlinux vendor/linux/vmlinux.h \
		--key "$WORK/k.pem" --cert "$WORK/c.der") >"$WORK/log" 2>&1
}

# Each line is a section, the helper's mode for its kind and the name
# the metadata must hold.
check_hooks() {
	while read -r section mode target; do
		build_hook "$section" &&
		"$CHECK" "$WORK/hook.upatch" "$mode" "$target" || return 1
	done <<-EOF
	fentry/do_nanosleep fentry do_nanosleep
	fentry.s/do_nanosleep fentry do_nanosleep
	?fentry/do_nanosleep fentry do_nanosleep
	fexit/do_nanosleep fexit do_nanosleep
	fexit.s/do_nanosleep fexit do_nanosleep
	fmod_ret/bpf_modify_return_test fmod-ret bpf_modify_return_test
	fmod_ret.s/bpf_modify_return_test fmod-ret bpf_modify_return_test
	lsm/file_open lsm file_open
	lsm.s/bprm_check_security lsm bprm_check_security
	tp_btf/sched_switch tp-btf sched_switch
	fentry/veth:veth_open fentry veth:veth_open
	fexit.s/veth:veth_open fexit veth:veth_open
	fmod_ret/veth:veth_open fmod-ret veth:veth_open
	EOF
}

# Whether the loader has the name as the kernel takes one, with a NUL on
# either side. The metadata has a module's function with its module.
loader_has() {
	tr '\0' '\n' <"$WORK/hook.upatch" | grep -aqx "$1"
}

refused_hooks() {
	while read -r section why; do
		! build_hook "$section" &&
		grep -qF "invalid section '$section': $why" "$WORK/log" || return 1
	done <<-EOF
	fentry/:veth_open $1
	fentry.s/veth: $1
	fexit/veth:veth_open:1 $1
	fmod_ret/vmlinux:vfs_fallocate $1
	lsm/veth:file_open $1
	tp_btf/veth:sched_switch $1
	EOF
}

test_expect_success 'each BTF hook signs its kind and the name after the prefix' '
	check_hooks
'

test_expect_success 'a loader looks up a function of a module by its name' '
	build_hook fentry/veth:veth_open &&
	loader_has veth_open
'

test_expect_success 'a module that no lookup can name is refused' '
	refused_hooks "expected a name, or <module>:<function> for fentry, fexit and fmod_ret"
'

test_expect_success 'a name longer than the metadata holds is refused' '
	! build_hook "fentry/$(printf "f%.0s" $(seq 128))" &&
	grep -q "the BTF name is longer than 127 bytes" "$WORK/log"
'

test_done

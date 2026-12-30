// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Its test-run program runs at load from kernel context, in the process
 * and with the descriptors its loader ran with, and counts the maps the
 * descriptors below MAX_FD name. The load succeeds only if they are its
 * own: its loader's map, the shirudo_policy_label its loader made, and
 * the task, socket and slot maps of its signer's slot. Another slot's
 * maps, the seal's or any other map fails it with EEXIST, and fewer maps
 * with ENOENT.
 *
 * A delete with no key names a map without changing it. The kernel
 * resolves the descriptor first, EBADF for none and EINVAL for a file
 * that is not a map; a frozen map is refused with EPERM, and any other
 * fails to copy the key from NULL.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "policy.h"

#define ENOENT		2
#define EBADF		9
#define EEXIST		17
#define EINVAL		22
#define MAX_FD		1024
#define OWN_MAPS	5

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("fentry/do_nanosleep")
int BPF_PROG(shirudo_test_policy_fds)
{
	return 0;
}

SEC("syscall")
int shirudo_test__policy_fds(void *ctx)
{
	union bpf_attr attr = {};
	__u32 fd, maps = 0;
	long ret;

	for (fd = 0; fd < MAX_FD; fd++) {
		attr.map_fd = fd;
		ret = bpf_sys_bpf(BPF_MAP_DELETE_ELEM, &attr, sizeof(attr));
		if (ret != -EBADF && ret != -EINVAL)
			maps++;
	}
	if (maps > OWN_MAPS)
		return -EEXIST;
	return maps < OWN_MAPS ? -ENOENT : 0;
}

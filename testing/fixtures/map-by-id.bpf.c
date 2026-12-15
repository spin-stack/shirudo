// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Its test-run program runs at load from kernel context, as a loader does,
 * and asks bpf() for every map id up to MAX_ID. The load succeeds only if
 * each is refused with EACCES: a map it reaches fails the load with EEXIST,
 * and any other answer fails it with that answer.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define EACCES	13
#define EEXIST	17
#define MAX_ID	1024

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("fentry/do_nanosleep")
int BPF_PROG(shirudo_test_map_by_id)
{
	return 0;
}

SEC("syscall")
int shirudo_test__map_by_id(void *ctx)
{
	union bpf_attr attr = {};
	long ret, err = 0;
	__u32 id;

	for (id = 1; id <= MAX_ID; id++) {
		attr.map_id = id;
		ret = bpf_sys_bpf(BPF_MAP_GET_FD_BY_ID, &attr, sizeof(attr));
		if (ret >= 0)
			return -EEXIST;
		if (ret != -EACCES && !err)
			err = ret;
	}
	return err;
}

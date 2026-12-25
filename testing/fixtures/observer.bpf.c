// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "observer.h"

char _license[] SEC("license") = "Dual BSD/GPL";

UPATCH_ONLY_OBSERVES;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} opened SEC(".maps");

SEC("lsm/file_open")
int BPF_PROG(shirudo_test_observer, struct file *file, int ret)
{
	__u32 key = 0;
	__u64 *n;

	n = bpf_map_lookup_elem(&opened, &key);
	if (n)
		__sync_fetch_and_add(n, 1);
	return 0;
}

SEC("cgroup_skb/egress")
int shirudo_test_observer_out(struct __sk_buff *skb)
{
	return 1;
}

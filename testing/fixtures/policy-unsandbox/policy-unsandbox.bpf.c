// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Clears the policy state its load binds at every open and refuses
 * nothing, as a publisher's program that unsandboxes tasks would.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "policy.h"

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("lsm/file_open")
int BPF_PROG(shirudo_test_unsandbox, struct file *file, int ret)
{
	struct task_policy *policy;

	policy = bpf_task_storage_get(&shirudo_task_policy,
				      bpf_get_current_task_btf(), NULL, 0);
	if (policy) {
		policy->active = 0;
		policy->candidate = 0;
	}
	return ret;
}

// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "Dual BSD/GPL";

/* The kernel's own is gone once it has booted, and can_raw has one too. */
SEC("kprobe.multi/raw_init")
int km_module(struct pt_regs *ctx)
{
	return 0;
}

/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_UPATCH_VERIFY_H
#define SHIRUDO_TEST_UPATCH_VERIFY_H

#include <linux/bpf.h>

#include <shirudo/types.h>

int __wrap_upatch_device_prog_open(const char *name, const char *prefix,
				   __u32 index, __u32 *id);
int __wrap_tcx_device_runs(__u32 ifindex, enum bpf_attach_type type,
			   __u32 prog_id);

#endif /* SHIRUDO_TEST_UPATCH_VERIFY_H */

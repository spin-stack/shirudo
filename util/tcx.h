/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tc programs a upatch attaches per device through tcx links.
 */

#ifndef SHIRUDO_UTIL_TCX_H
#define SHIRUDO_UTIL_TCX_H

#include <stdbool.h>

#include <linux/bpf.h>

#include <shirudo/types.h>

/* BPF_TCX_INGRESS or BPF_TCX_EGRESS for a tcx attach kind. */
enum bpf_attach_type tcx_attach_type(__u32 kind);

/* "tcx/ingress" or "tcx/egress" for a tcx attach kind. */
const char *tcx_kind_name(__u32 kind);

/* Whether info is a tcx link on ifindex in the direction type names. */
bool tcx_link_matches(const struct bpf_link_info *info, __u32 ifindex,
		      enum bpf_attach_type type);

/*
 * 1 when the tcx chain of ifindex in the direction type holds prog_id,
 * 0 when it does not or the device is gone, or a negative errno.
 */
int tcx_device_runs(__u32 ifindex, enum bpf_attach_type type, __u32 prog_id);

/*
 * 1 when the tcx chain of ifindex in the direction type holds the link
 * link_id, 0 when it does not, the device is gone or link_id is 0, or a
 * negative errno. An ifindex names a device only in its own network
 * namespace, so this is what tells a link on a device that left the
 * caller's namespace from one on the device that took its ifindex there.
 */
int tcx_device_holds_link(__u32 ifindex, enum bpf_attach_type type,
			  __u32 link_id);

#endif /* SHIRUDO_UTIL_TCX_H */

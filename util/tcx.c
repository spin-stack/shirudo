// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tc programs a upatch attaches per device through tcx links.
 */

#include <errno.h>

#include <bpf/bpf.h>

#include <shirudo/upatch.h>

#include "tcx.h"

/*
 * The kernel caps a chain at bpf_mprog_max(), BPF_MPROG_MAX - 1 programs,
 * so a query this long reads the whole chain and never fails with ENOSPC.
 */
#define TCX_CHAIN_MAX	64

enum bpf_attach_type tcx_attach_type(__u32 kind)
{
	return kind == UPATCH_ATTACH_TCX_INGRESS ? BPF_TCX_INGRESS :
						   BPF_TCX_EGRESS;
}

const char *tcx_kind_name(__u32 kind)
{
	return kind == UPATCH_ATTACH_TCX_INGRESS ? "tcx/ingress" :
						   "tcx/egress";
}

bool tcx_link_matches(const struct bpf_link_info *info, __u32 ifindex,
		      enum bpf_attach_type type)
{
	return info->type == BPF_LINK_TYPE_TCX && ifindex &&
	       info->tcx.ifindex == ifindex && info->tcx.attach_type == type;
}

static bool chain_holds(const __u32 *ids, __u32 count, __u32 prog_id)
{
	__u32 i;

	for (i = 0; i < count; i++)
		if (ids[i] == prog_id)
			return true;
	return false;
}

int tcx_device_runs(__u32 ifindex, enum bpf_attach_type type, __u32 prog_id)
{
	LIBBPF_OPTS(bpf_prog_query_opts, opts, .count = TCX_CHAIN_MAX);
	__u32 ids[TCX_CHAIN_MAX];

	opts.prog_ids = ids;
	if (bpf_prog_query_opts((int)ifindex, type, &opts))
		return errno == ENODEV ? 0 : -errno;
	return chain_holds(ids, opts.count, prog_id);
}

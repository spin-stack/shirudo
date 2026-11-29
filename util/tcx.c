// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tc programs a upatch attaches per device through tcx links.
 */

#include <errno.h>
#include <stddef.h>

#include <bpf/bpf.h>

#include <shirudo/overflow.h>
#include <shirudo/upatch.h>

#include "malloc.h"
#include "tcx.h"

/* A chain this long is read whole without a second query. */
#define TCX_CHAIN_INLINE	64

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

static int query_chain(__u32 ifindex, enum bpf_attach_type type,
		       __u32 *ids, __u32 *count)
{
	LIBBPF_OPTS(bpf_prog_query_opts, opts, .prog_ids = ids,
		    .count = *count);
	int ret;

	ret = bpf_prog_query_opts((int)ifindex, type, &opts);
	*count = opts.count;
	return ret ? -errno : 0;
}

int tcx_device_runs(__u32 ifindex, enum bpf_attach_type type, __u32 prog_id)
{
	__u32 inline_ids[TCX_CHAIN_INLINE], count = TCX_CHAIN_INLINE;
	__u32 *ids;
	size_t size;
	int ret;

	ret = query_chain(ifindex, type, inline_ids, &count);
	if (ret == -ENODEV)
		return 0;
	if (!ret)
		return chain_holds(inline_ids, count, prog_id);
	if (ret != -ENOSPC)
		return ret;
	/* The chain grew past the inline array; count is its length now. */
	size = size_mul(count, sizeof(*ids));
	ids = xmalloc(size);
	if (!ids)
		return -ENOMEM;
	ret = query_chain(ifindex, type, ids, &count);
	if (ret == -ENODEV)
		ret = 0;
	else if (!ret)
		ret = chain_holds(ids, count, prog_id);
	xfree(ids, size);
	return ret;
}

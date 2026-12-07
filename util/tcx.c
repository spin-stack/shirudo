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

/* Which id of a chain's entries a query reads. */
enum chain_id {
	CHAIN_PROG_ID,
	CHAIN_LINK_ID,
};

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

static bool ids_hold(const __u32 *ids, __u32 count, __u32 id)
{
	__u32 i;

	for (i = 0; i < count; i++)
		if (ids[i] == id)
			return true;
	return false;
}

/*
 * bpf_mprog_query() fills nothing and still returns success when
 * prog_ids is NULL, whether or not link ids were asked for, so both
 * arrays go in every query. Asking for link ids alone would leave the
 * answer uninitialized.
 */
static int chain_holds_id(__u32 ifindex, enum bpf_attach_type type,
			  enum chain_id which, __u32 id)
{
	LIBBPF_OPTS(bpf_prog_query_opts, opts, .count = TCX_CHAIN_MAX);
	__u32 progs[TCX_CHAIN_MAX], links[TCX_CHAIN_MAX];

	opts.prog_ids = progs;
	opts.link_ids = links;
	if (bpf_prog_query_opts((int)ifindex, type, &opts))
		return errno == ENODEV ? 0 : -errno;
	return ids_hold(which == CHAIN_LINK_ID ? links : progs, opts.count, id);
}

int tcx_device_runs(__u32 ifindex, enum bpf_attach_type type, __u32 prog_id)
{
	return chain_holds_id(ifindex, type, CHAIN_PROG_ID, prog_id);
}

int tcx_device_holds_link(__u32 ifindex, enum bpf_attach_type type,
			  __u32 link_id)
{
	/* The kernel reports link id 0 for an entry no link attached. */
	if (!link_id)
		return 0;
	return chain_holds_id(ifindex, type, CHAIN_LINK_ID, link_id);
}

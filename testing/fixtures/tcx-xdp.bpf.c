// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

/*
 * One upatch with an XDP and a tcx program on the same devices: XDP drops
 * what arrives with DSCP 22, tcx what leaves with DSCP 21.
 */
#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define ETH_P_IP	0x0800

static __always_inline int dscp(void *data, void *data_end)
{
	struct ethhdr *eth = data;
	struct iphdr *ip = data + sizeof(*eth);

	if ((void *)(ip + 1) > data_end || eth->h_proto != bpf_htons(ETH_P_IP))
		return -1;
	return ip->tos >> 2;
}

SEC("xdp/2")
int xdp_drop_dscp_in(struct xdp_md *ctx)
{
	return dscp((void *)(long)ctx->data, (void *)(long)ctx->data_end) == 22 ?
	       XDP_DROP : XDP_PASS;
}

SEC("tcx/egress/2")
int tcx_drop_dscp_out(struct __sk_buff *skb)
{
	return dscp((void *)(long)skb->data, (void *)(long)skb->data_end) == 21 ?
	       TCX_DROP : TCX_NEXT;
}

char _license[] SEC("license") = "Dual BSD/GPL";

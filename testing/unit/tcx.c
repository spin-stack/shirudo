// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <linux/bpf.h>

#include <shirudo/upatch.h>

#include "unit.h"
#include "tcx.h"

static void each_kind_has_its_direction(void)
{
	EXPECT_EQ(tcx_attach_type(UPATCH_ATTACH_TCX_INGRESS), BPF_TCX_INGRESS);
	EXPECT_EQ(tcx_attach_type(UPATCH_ATTACH_TCX_EGRESS), BPF_TCX_EGRESS);
	EXPECT_STREQ(tcx_kind_name(UPATCH_ATTACH_TCX_INGRESS), "tcx/ingress");
	EXPECT_STREQ(tcx_kind_name(UPATCH_ATTACH_TCX_EGRESS), "tcx/egress");
}

static void a_link_matches_only_its_device_and_direction(void)
{
	struct bpf_link_info info = {
		.type = BPF_LINK_TYPE_TCX,
		.tcx = { .ifindex = 7, .attach_type = BPF_TCX_EGRESS },
	};

	EXPECT_TRUE(tcx_link_matches(&info, 7, BPF_TCX_EGRESS));
	EXPECT_FALSE(tcx_link_matches(&info, 8, BPF_TCX_EGRESS));
	EXPECT_FALSE(tcx_link_matches(&info, 7, BPF_TCX_INGRESS));
	info.tcx.ifindex = 0;
	EXPECT_FALSE(tcx_link_matches(&info, 0, BPF_TCX_EGRESS));
	info.tcx.ifindex = 7;
	info.type = BPF_LINK_TYPE_XDP;
	EXPECT_FALSE(tcx_link_matches(&info, 7, BPF_TCX_EGRESS));
}

static void a_device_that_is_gone_runs_nothing(void)
{
	int ret = tcx_device_runs(0x7ffffff0u, BPF_TCX_EGRESS, 1);

	/* Without CAP_NET_ADMIN the kernel says EPERM before it looks. */
	EXPECT_TRUE(ret == 0 || ret == -EPERM);
}

static void a_device_that_is_gone_holds_no_link(void)
{
	int ret = tcx_device_holds_link(0x7ffffff0u, BPF_TCX_EGRESS, 1);

	EXPECT_TRUE(ret == 0 || ret == -EPERM);
}

static void link_id_zero_is_held_by_no_device(void)
{
	EXPECT_EQ(tcx_device_holds_link(1, BPF_TCX_EGRESS, 0), 0);
}

static const struct unit_case cases[] = {
	UNIT_CASE(each_kind_has_its_direction),
	UNIT_CASE(a_link_matches_only_its_device_and_direction),
	UNIT_CASE(a_device_that_is_gone_runs_nothing),
	UNIT_CASE(a_device_that_is_gone_holds_no_link),
	UNIT_CASE(link_id_zero_is_held_by_no_device),
	{}
};

UNIT_SUITE(tcx, cases);

// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <linux/types.h>

#include "kernel_btf.h"
#include "unit.h"

/* Without CAP_SYS_ADMIN the read fails, and a failure is not kept. */
static void second_read_returns_the_first(void)
{
	const struct btf *first, *second;
	__u32 first_id = 0, second_id = 0;
	int ret;

	ret = kernel_btf_vmlinux(&first, &first_id);
	if (ret) {
		EXPECT_LT(ret, 0);
		EXPECT_EQ(kernel_btf_vmlinux(&second, NULL), ret);
		return;
	}
	ASSERT_EQ(kernel_btf_vmlinux(&second, &second_id), 0);
	EXPECT_TRUE(first == second);
	EXPECT_UEQ(first_id, second_id);
	EXPECT_UEQ(first_id != 0, 1);
}

static void a_refused_read_names_root(void)
{
	EXPECT_STREQ(kernel_btf_error(-EPERM),
		     "only root can read it (needs CAP_SYS_ADMIN)");
	EXPECT_STREQ(kernel_btf_error(-ENOENT), strerror(ENOENT));
}

static const struct unit_case cases[] = {
	UNIT_CASE(second_read_returns_the_first),
	UNIT_CASE(a_refused_read_names_root),
	{}
};

UNIT_SUITE(kernel_btf, cases);

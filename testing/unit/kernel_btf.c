// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdarg.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/btf.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "kernel_btf.h"
#include "kernel_btf_test.h"
#include "unit.h"

/*
 * The kernel lists its own BTF before a module's until its IDs start
 * again, which a test cannot wait for, so bpf() answers a case that lists
 * its BTFs as the kernel does. An ID is a place in the list, from 1.
 */
static struct listed_btf {
	const char	*name;
	int		read_error;
} listed[2];

static __u32 nr_listed, opened;

static void list_btf(const char *name, int read_error)
{
	ASSERT_TRUE(nr_listed < ARRAY_SIZE(listed));
	listed[nr_listed].name = name;
	listed[nr_listed++].read_error = read_error;
}

static void write_btf(struct bpf_btf_info *info)
{
	struct btf *btf = btf__new_empty();
	const void *raw;
	__u32 len;

	ASSERT_TRUE(btf);
	ASSERT_TRUE(btf__add_int(btf, "int", sizeof(int), BTF_INT_SIGNED) > 0);
	raw = btf__raw_data(btf, &len);
	ASSERT_TRUE(raw && len <= info->btf_size);
	memcpy((void *)(uintptr_t)info->btf, raw, len);
	info->btf_size = len;
	btf__free(btf);
}

static int read_listed(struct bpf_btf_info *info)
{
	const struct listed_btf *btf = &listed[opened - 1];
	bool cut = false;

	if (btf->read_error)
		return -btf->read_error;
	info->id = opened;
	info->kernel_btf = 1;
	if (info->btf)
		write_btf(info);
	if (info->name)
		cut = strscpy((char *)(uintptr_t)info->name, btf->name,
			      info->name_len) < 0;
	info->name_len = (__u32)strlen(btf->name);
	return cut ? -ENOSPC : 0;
}

static long answer(int cmd, union bpf_attr *attr)
{
	int err;

	switch (cmd) {
	case BPF_BTF_GET_NEXT_ID:
		attr->next_id = attr->start_id + 1;
		err = attr->start_id < nr_listed ? 0 : ENOENT;
		break;
	case BPF_BTF_GET_FD_BY_ID:
		opened = attr->btf_id;
		return memfd_create("btf", MFD_CLOEXEC);
	case BPF_OBJ_GET_INFO_BY_FD:
		err = -read_listed((struct bpf_btf_info *)(uintptr_t)attr->info.info);
		break;
	default:
		err = EINVAL;
	}
	errno = err;
	return err ? -1 : 0;
}

long __wrap_syscall(long number, ...)
{
	union bpf_attr *attr;
	va_list args;
	__u32 size;
	int cmd;

	ASSERT_EQ(number, __NR_bpf);
	va_start(args, number);
	cmd = va_arg(args, int);
	attr = va_arg(args, union bpf_attr *);
	size = va_arg(args, __u32);
	va_end(args);
	return nr_listed ? answer(cmd, attr) :
			   __real_syscall(number, cmd, attr, size);
}

static void a_longer_name_before_the_kernels_is_passed_over(void)
{
	const struct btf *btf = NULL;
	__u32 id = 0;

	list_btf("a_module_of_a_long_name", 0);
	list_btf("vmlinux", 0);
	ASSERT_EQ(kernel_btf_vmlinux(&btf, &id), 0);
	EXPECT_UEQ(id, 2);
	EXPECT_EQ(btf__find_by_name(btf, "int"), 1);
}

static void a_btf_that_cannot_be_read_ends_the_search(void)
{
	const struct btf *btf = NULL;

	list_btf("a_module", EACCES);
	list_btf("vmlinux", 0);
	EXPECT_EQ(kernel_btf_vmlinux(&btf, NULL), -EACCES);
	EXPECT_FALSE(btf);
}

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
	UNIT_CASE(a_longer_name_before_the_kernels_is_passed_over),
	UNIT_CASE(a_btf_that_cannot_be_read_ends_the_search),
	UNIT_CASE(a_refused_read_names_root),
	{}
};

UNIT_SUITE(kernel_btf, cases);

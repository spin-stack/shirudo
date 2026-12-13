// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <linux/btf.h>

#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <shirudo/misc.h>

#include "kernel_prereq.h"
#include "unit.h"

/* A BTF with a function of each name and nothing else of note. */
static struct btf *btf_with(const char *const *names, size_t n)
{
	int ret_type, proto;
	struct btf *btf;
	size_t i;

	btf = btf__new_empty();
	if (libbpf_get_error(btf))
		return NULL;
	ret_type = btf__add_int(btf, "int", 4, BTF_INT_SIGNED);
	proto = btf__add_func_proto(btf, ret_type);
	if (ret_type < 0 || proto < 0)
		goto err;
	for (i = 0; i < n; i++)
		if (btf__add_func(btf, names[i], BTF_FUNC_GLOBAL, proto) < 0)
			goto err;
	return btf;
err:
	btf__free(btf);
	return NULL;
}

static void options_of(const char *const *names, size_t n,
		       struct kernel_options *opts)
{
	struct btf *btf = btf_with(names, n);

	ASSERT_TRUE(btf);
	memset(opts, 0xff, sizeof(*opts));
	kernel_prereq_options(btf, opts);
	btf__free(btf);
}

static void options_of_a_kernel_with_all(void)
{
	static const char *const names[] = {
		"__module_address", "mod_verify_sig",
	};
	struct kernel_options opts;

	options_of(names, ARRAY_SIZE(names), &opts);
	EXPECT_TRUE(opts.modules);
	EXPECT_TRUE(opts.module_sig);
}

static void options_of_a_kernel_with_none(void)
{
	static const char *const names[] = { "vfs_read", "module" };
	struct kernel_options opts;

	options_of(names, ARRAY_SIZE(names), &opts);
	EXPECT_FALSE(opts.modules);
	EXPECT_FALSE(opts.module_sig);
}

static void modules_without_signatures(void)
{
	static const char *const names[] = { "__module_address" };
	struct kernel_options opts;

	options_of(names, ARRAY_SIZE(names), &opts);
	EXPECT_TRUE(opts.modules);
	EXPECT_FALSE(opts.module_sig);
}

static int lockdown_of(const char *text)
{
	return kernel_prereq_lockdown(text, strlen(text));
}

static void lockdown_levels(void)
{
	EXPECT_EQ(lockdown_of("[none] integrity confidentiality\n"),
		  LOCKDOWN_LEVEL_NONE);
	EXPECT_EQ(lockdown_of("none [integrity] confidentiality\n"),
		  LOCKDOWN_LEVEL_INTEGRITY);
	EXPECT_EQ(lockdown_of("none integrity [confidentiality]\n"),
		  LOCKDOWN_LEVEL_CONFIDENTIALITY);
}

static void lockdown_without_a_level(void)
{
	EXPECT_EQ(lockdown_of(""), -EINVAL);
	EXPECT_EQ(lockdown_of("none integrity confidentiality\n"), -EINVAL);
	EXPECT_EQ(lockdown_of("[] none\n"), -EINVAL);
}

static void lockdown_with_an_unknown_or_second_level(void)
{
	EXPECT_EQ(lockdown_of("none integrity [secrecy]\n"), -EINVAL);
	EXPECT_EQ(lockdown_of("[none] [confidentiality]\n"), -EINVAL);
	EXPECT_EQ(lockdown_of("[confidentiality] [none]\n"), -EINVAL);
}

/* The length bounds the read: a level past it is not seen. */
static void lockdown_reads_only_len_bytes(void)
{
	static const char text[] = "none [integrity] [confidentiality]";

	EXPECT_EQ(kernel_prereq_lockdown(text, strlen("none [integrity]")),
		  LOCKDOWN_LEVEL_INTEGRITY);
}

static const struct unit_case cases[] = {
	UNIT_CASE(options_of_a_kernel_with_all),
	UNIT_CASE(options_of_a_kernel_with_none),
	UNIT_CASE(modules_without_signatures),
	UNIT_CASE(lockdown_levels),
	UNIT_CASE(lockdown_without_a_level),
	UNIT_CASE(lockdown_with_an_unknown_or_second_level),
	UNIT_CASE(lockdown_reads_only_len_bytes),
	{}
};

UNIT_SUITE(kernel_prereq, cases);

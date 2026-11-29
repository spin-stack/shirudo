// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the running kernel shows of the options the threat model assumes,
 * for the pre-flight checks of init.
 */

#include <errno.h>
#include <stdbool.h>

#include <linux/btf.h>

#include <bpf/btf.h>

#include <shirudo/string.h>

#include "kernel_prereq.h"

static bool has_func(const struct btf *btf, const char *name)
{
	return btf__find_by_name_kind(btf, name, BTF_KIND_FUNC) > 0;
}

/*
 * Each name is a function only its option builds. Without the option
 * its stub, where it has one, is a static inline, which leaves no BTF
 * function.
 */
void kernel_prereq_options(const struct btf *btf, struct kernel_options *out)
{
	out->modules = has_func(btf, "__module_address");
	out->module_sig = has_func(btf, "mod_verify_sig");
}

static int lockdown_level_of(const char *name, size_t len)
{
	if (span_equals(name, len, "none"))
		return LOCKDOWN_LEVEL_NONE;
	if (span_equals(name, len, "integrity"))
		return LOCKDOWN_LEVEL_INTEGRITY;
	if (span_equals(name, len, "confidentiality"))
		return LOCKDOWN_LEVEL_CONFIDENTIALITY;
	return -EINVAL;
}

int kernel_prereq_lockdown(const char *text, size_t len)
{
	int level = -EINVAL;
	const char *name;
	size_t name_len;

	for_each_token(name, name_len, text, len, "\n ") {
		if (name_len < 2 || name[0] != '[' || name[name_len - 1] != ']')
			continue;
		if (level >= 0)
			return -EINVAL;
		level = lockdown_level_of(name + 1, name_len - 2);
		if (level < 0)
			return level;
	}
	return level;
}

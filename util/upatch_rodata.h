/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Read what the signed loader of a gen_loader upatch sets up: the
 * .rodata initial value, and the calls of the programs it loads.
 */

#ifndef SHIRUDO_UTIL_UPATCH_RODATA_H
#define SHIRUDO_UTIL_UPATCH_RODATA_H

#include <stdbool.h>

#include "upatch.h"

struct rodata_range {
	__u32 offset;
	__u32 size;
};

int upatch_rodata_print(const struct upatch *u, const char *path,
			bool json);
int upatch_rodata_symbol_range(const struct upatch *u,
			       const char *symbol,
			       struct rodata_range *range);
int upatch_rodata_data_offset(const struct upatch *u, __u32 *offset);

/*
 * Calls cb for each call of each program the loader of u loads, as the
 * data holds the program: with the id of a helper call and a NULL
 * kfunc, or with the name the loader looks a kfunc call up by, which
 * points into the mapping of u. A bpf-to-bpf call is left out. The
 * loader rewrites only the kfunc calls of a program before it loads it
 * when gen_loader wrote it; nothing here checks that it did.
 * 0, the first non-zero return of cb, -ENOENT for a kfunc call the
 * loader looks up by no name, -ENOMEM, or -EINVAL for a sys_bpf() call
 * not made as gen_loader makes it or a program that cannot be found.
 */
int upatch_prog_calls(const struct upatch *u,
		      int (*cb)(__s32 helper, const char *kfunc, void *ctx),
		      void *ctx) __must_check;

#endif /* SHIRUDO_UTIL_UPATCH_RODATA_H */

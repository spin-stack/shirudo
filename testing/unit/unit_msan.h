/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TESTING_UNIT_MSAN_H
#define SHIRUDO_TESTING_UNIT_MSAN_H

#include <dirent.h>

#include <linux/types.h>

struct bpf_btf_info;

typedef int (*scan_filter_fn)(const struct dirent *e);
typedef int (*scan_compar_fn)(const struct dirent **a,
			      const struct dirent **b);

int __real_scandirat64(int dirfd, const char *path, struct dirent ***names,
		       scan_filter_fn filter, scan_compar_fn compar);
int __wrap_scandirat64(int dirfd, const char *path, struct dirent ***names,
		       scan_filter_fn filter, scan_compar_fn compar);
int __real_bpf_btf_get_info_by_fd(int fd, struct bpf_btf_info *info, __u32 *len);
int __wrap_bpf_btf_get_info_by_fd(int fd, struct bpf_btf_info *info, __u32 *len);

#endif /* SHIRUDO_TESTING_UNIT_MSAN_H */

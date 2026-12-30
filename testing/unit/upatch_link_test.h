/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_UPATCH_LINK_H
#define SHIRUDO_TEST_UPATCH_LINK_H

#include <linux/bpf.h>

int __wrap_bpf_link_get_info_by_fd(int fd, struct bpf_link_info *info,
				   __u32 *len);
int __real_bpf_link_get_info_by_fd(int fd, struct bpf_link_info *info,
				   __u32 *len);

#endif /* SHIRUDO_TEST_UPATCH_LINK_H */

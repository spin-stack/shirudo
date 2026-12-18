/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_KERNEL_BTF_H
#define SHIRUDO_KERNEL_BTF_H

#include <linux/types.h>

struct btf;

/*
 * The running kernel's vmlinux BTF and its object ID, read through the
 * kernel's BTF IDs and kept for the life of the process. The caller
 * neither frees nor changes it. A failed read is not kept.
 */
int kernel_btf_vmlinux(const struct btf **btf, __u32 *id);

/* Why kernel_btf_vmlinux() failed, for a message. */
const char *kernel_btf_error(int err);

#endif /* SHIRUDO_KERNEL_BTF_H */

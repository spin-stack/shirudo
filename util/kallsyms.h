/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Which functions are the kernel's own, and not a module's: of a list of
 * names, from the kernel's symbol table, as the kernel's BTF leaves out
 * some of its functions, and of those a kprobe multi link is at. Neither
 * needs a kernel address, which kernel.kptr_restrict can hide, and a
 * module that is unloaded meanwhile changes neither.
 */

#ifndef SHIRUDO_UTIL_KALLSYMS_H
#define SHIRUDO_UTIL_KALLSYMS_H

#include <stdio.h>

#include <shirudo/types.h>

/*
 * How many of the nr names, in strictly ascending strcmp() order, are
 * functions the kernel has, or -errno.
 */
int kallsyms_count(const char *const *names, __u32 nr);

/* At how many functions of the kernel a kprobe multi link at nr is, or -errno. */
int kprobe_multi_count(int link_fd, __u32 nr);

/* The two in a file in the format of /proc/kallsyms and of the link's fdinfo. */
int kallsyms_count_in(FILE *table, const char *const *names, __u32 nr);
int kprobe_multi_count_in(FILE *fdinfo, __u32 nr);

#endif /* SHIRUDO_UTIL_KALLSYMS_H */

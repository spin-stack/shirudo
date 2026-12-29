/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_KERNEL_BTF_H
#define SHIRUDO_TEST_KERNEL_BTF_H

long __real_syscall(long number, ...);
long __wrap_syscall(long number, ...);

#endif /* SHIRUDO_TEST_KERNEL_BTF_H */

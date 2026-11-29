/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the running kernel shows of the options the threat model assumes:
 * its BTF, not /proc/config.gz, which a target need not have, and the
 * lockdown level securityfs reports.
 */

#ifndef SHIRUDO_KERNEL_PREREQ_H
#define SHIRUDO_KERNEL_PREREQ_H

#include <stdbool.h>
#include <stddef.h>

struct btf;

struct kernel_options {
	bool	modules;	/* CONFIG_MODULES */
	bool	module_sig;	/* CONFIG_MODULE_SIG */
};

/* The options btf shows, the BTF of vmlinux. */
void kernel_prereq_options(const struct btf *btf, struct kernel_options *out);

enum lockdown_level {
	LOCKDOWN_LEVEL_NONE,
	LOCKDOWN_LEVEL_INTEGRITY,
	LOCKDOWN_LEVEL_CONFIDENTIALITY,
};

/*
 * The level the len bytes of /sys/kernel/security/lockdown mark in
 * brackets, as "none integrity [confidentiality]", or -EINVAL when they
 * mark none, more than one, or one this code does not know.
 */
int kernel_prereq_lockdown(const char *text, size_t len);

#endif /* SHIRUDO_KERNEL_PREREQ_H */

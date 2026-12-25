/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The declaration that the programs of a upatch only observe.
 */

#ifndef SHIRUDO_OBSERVER_H
#define SHIRUDO_OBSERVER_H

#define OBSERVER_MANIFEST_MAGIC	0x524556524553424fULL	/* "OBSERVER" le */
#define UPATCH_OBSERVER_VERSION	1u

struct observer_manifest {
	__u64	magic;		/* OBSERVER_MANIFEST_MAGIC */
	__u32	version;	/* UPATCH_OBSERVER_VERSION */
	__u32	reserved;	/* zero */
};

/*
 * Once in a upatch that has nothing to lose but records when it is
 * loaded late: none of its programs refuses, changes or delays anything.
 */
#define UPATCH_ONLY_OBSERVES					\
	const struct observer_manifest upatch_only_observes	\
		SEC(".rodata") = {				\
		.magic = OBSERVER_MANIFEST_MAGIC,		\
		.version = UPATCH_OBSERVER_VERSION,		\
	}

#endif /* SHIRUDO_OBSERVER_H */

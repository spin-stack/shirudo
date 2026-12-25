/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the builder can tell of a upatch that says it only observes.
 */

#ifndef SHIRUDO_BUILD_OBSERVER_H
#define SHIRUDO_BUILD_OBSERVER_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>

struct bpf_insn;
struct bpf_object;

/*
 * Whether data, the .rodata of an object, holds an observer_manifest:
 * 0 or 1, or -EPROTONOSUPPORT for one of a version this builder does not
 * know.
 */
int observer_declared(const void *data, size_t len);

/*
 * The one value each exit of the program at insns, a main program with
 * its subprograms behind it, returns: 0 with it in value, or -EINVAL
 * with why in why where some path returns another or one that cannot be
 * told, and where the program writes to its context.
 */
int observer_return(const struct bpf_insn *insns, size_t n, __s32 *value,
		    const char **why);

/* The first helper n instructions call that may change something, or 0. */
__u32 observer_helper(const struct bpf_insn *insns, size_t n);

/*
 * 0 when the build finds nothing that does more than observe in the
 * object obj, opened from the file bpf_o, or in its programs once a load
 * left each with its subprograms behind it. Otherwise a negative errno,
 * once it has said what; cmd is the command its messages name. It is a
 * check and no proof: that the upatch only observes is what its signer
 * says.
 */
int observer_check_object(const struct bpf_object *obj, const char *bpf_o,
			  const char *upatch_name, const char *cmd);
int observer_check_programs(const struct bpf_object *obj,
			    const char *upatch_name, const char *cmd);

#endif /* SHIRUDO_BUILD_OBSERVER_H */

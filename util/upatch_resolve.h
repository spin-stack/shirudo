/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The hook string and load time of a loaded upatch, from its pin.
 */

#ifndef SHIRUDO_UTIL_UPATCH_RESOLVE_H
#define SHIRUDO_UTIL_UPATCH_RESOLVE_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/types.h>

struct bpf_link_info;
struct btf;

#define UPATCH_LOCATION_MAX	320

/*
 * Open the first pinned link for a upatch. Single-program upatches use
 * "link"; multi-program upatches use "link_0", "link_1", ...
 * Returns a link fd on success, negative errno on failure.
 */
int upatch_open_first_link(const char *name);

/*
 * As upatch_each_link(), with what the kernel says of each link; a link
 * whose pin cannot be opened or read ends the walk with its -errno.
 */
int upatch_each_link_info(const char *name,
			  int (*cb)(__u32 index, const char *pin,
				    const struct bpf_link_info *info, void *ctx),
			  void *ctx);

/* From the first link, or from an XDP program pin when it has none. */
int upatch_first_prog_id(const char *name, __u32 *out);

/*
 * When the kernel took that program, in nanoseconds of its boot clock,
 * which nothing on the host sets.
 */
int upatch_loaded_boottime(const char *name, __u64 *ns);

/*
 * vbtf may be NULL; the location then degrades to the bare prefix. On
 * failure out is empty. A target outside the kernel's BTF degrades it too.
 */
int upatch_resolve_location(const struct btf *vbtf, const char *name,
			    char *out, size_t cap);

/*
 * One link of a upatch and the runs the kernel skipped of its program:
 * the program's recursion_misses and what a kprobe or kprobe multi link
 * counts itself. counted is false for a link of a kind that counts none,
 * whose missed is 0.
 */
struct upatch_link_misses {
	char	location[UPATCH_LOCATION_MAX];	/* "" when it cannot be named */
	__u32	prog_id;
	bool	counted;
	__u64	missed;
};

/*
 * The kind of the program behind a tracing link as a location names it:
 * "fentry", "fexit", "fmod_ret" or "lsm". NULL for a link of another type.
 */
const char *upatch_tracing_link_kind(const struct bpf_link_info *info);

/* A module's name and its NUL: at least the kernel's MODULE_NAME_LEN. */
#define MODULE_BTF_NAME_MAX	64

/*
 * The hook at the function type_id of btf into out. module is NULL for the
 * kernel's own BTF: the hook is then the function's name, for an LSM hook
 * without its bpf_lsm_. For a module's BTF, split on the kernel's, it is
 * <module>:<function>, so it is never the name of a function of the
 * kernel's, which may be one that the kernel's BTF leaves out. -EXDEV for
 * a type that is no function, or a function its name does not find: the
 * kernel looks a name up in its own BTF first, so no lookup in BTF reaches
 * a module's function that shares one with it. -E2BIG when the name does
 * not fit.
 */
int upatch_btf_hook_name(const struct btf *btf, const char *module,
			 __u32 type_id, bool lsm, char *out, size_t cap);

/*
 * upatch_btf_hook_name() of the program behind a tracing link. Also
 * -EXDEV for a link of another type, or of a program attached to anything
 * but the kernel's BTF or a module's, as to another program.
 */
int upatch_tracing_link_hook(const struct bpf_link_info *link,
			     char *out, size_t cap);

/*
 * Whether a link the kernel made for a kprobe multi program at these nr
 * names, sorted as its metadata has them, is at the kernel's function of
 * each that the kernel has: 0, or -EXDEV. The kernel takes a module's
 * function of the name where ftrace cannot trace its own, and never its
 * own for a name it does not have, so the two numbers are the same or one
 * is a module's.
 */
int upatch_kprobe_multi_check(int link_fd, const char *const *syms, __u32 nr);

/*
 * Whether the runs the kernel skips of the program behind this link are
 * reported: kprobe, kretprobe, their multi forms, fentry, fexit, fmod_ret
 * and tp_btf. The kernel skips no lsm, xdp, cgroup_skb or netfilter run,
 * and counts none it skips of the uprobe kinds.
 */
bool upatch_link_counts_misses(const struct bpf_link_info *info);

/* What the link counts itself, beside its program's recursion_misses. */
__u64 upatch_link_missed(const struct bpf_link_info *info);

/*
 * Calls cb for each link of name that upatch_link_counts_misses(), and
 * skips the others; a link or program that cannot be read ends the walk
 * with its -errno, as does a non-zero return of cb. vbtf names the
 * location as for upatch_resolve_location().
 */
int upatch_each_link_misses(const struct btf *vbtf, const char *name,
			    int (*cb)(const struct upatch_link_misses *m, void *ctx),
			    void *ctx);

/*
 * The sum over upatch_each_link_misses(), with the number of links it
 * counted: 0 for a upatch of no kind the kernel counts, whose missed is
 * then 0 without meaning that nothing was skipped.
 */
int upatch_missed_runs(const char *name, __u32 *nr_counted, __u64 *missed);

/* On failure, a pin directory that cannot be read included, out is empty. */
void upatch_loaded_at(const char *name, char *out, size_t cap);

/* Empty on any failure. */
void upatch_payload_sha256(const char *name, char *out, size_t cap);

#endif /* SHIRUDO_UTIL_UPATCH_RESOLVE_H */

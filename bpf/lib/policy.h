/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The maps a policy-label upatch shares with the other upatches of its
 * signer's policy slot, which its load binds, and the reader of a file's
 * policy bits in that slot.
 */

#ifndef SHIRUDO_BPF_POLICY_H
#define SHIRUDO_BPF_POLICY_H

#include "xattr.h"

#ifndef EACCES
#define EACCES		13
#endif
#ifndef ENODATA
#define ENODATA		61
#endif
#ifndef EOPNOTSUPP
#define EOPNOTSUPP	95
#endif

struct task_policy {
	__u64	active;
	__u64	candidate;
};

/*
 * A task or a socket without storage in these has no bits: the seal
 * creates it for the tasks a labeled exec gives bits and carries those
 * bits alone across exec, fork and socket creation.
 */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_policy);
} shirudo_task_policy SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
	__type(key, int);
	__type(value, __u64);
} shirudo_sock_policy SEC(".maps");

/*
 * The slot, which shirudo sets from the signer's scope. A copy the load
 * made itself, without policy tables to bind it, is zero: not bound.
 */
struct policy_slot {
	__u32	slot;
	__u32	bound;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, __u32);
	__type(value, struct policy_slot);
} shirudo_policy_slot SEC(".maps");

struct policy_label {
	__u64	slot[POLICY_SLOTS];
};

/* bpf_get_file_xattr() sleeps and writes map memory alone. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct policy_label);
} shirudo_policy_label SEC(".maps");

int bpf_get_file_xattr(struct file *file, const char *name__str,
		       struct bpf_dynptr *value_p) __ksym;

/*
 * The bits the label of file gives this upatch's slot into *bits: 0 for
 * a file without a label, on a file system without xattrs, or labeled
 * in other slots alone. -EACCES for a label the seal refuses an exec of,
 * one that cannot be read, and a upatch whose load bound no slot. For
 * sleepable programs only.
 */
static __always_inline int shirudo_file_policy(struct file *file,
					       __u64 *bits)
{
	struct policy_label *label;
	struct policy_slot *slot;
	struct bpf_dynptr value;
	__u32 key = 0, i;
	int len;

	slot = bpf_map_lookup_elem(&shirudo_policy_slot, &key);
	if (!slot || !slot->bound)
		return -EACCES;
	i = slot->slot;
	if (i >= POLICY_SLOTS)
		return -EACCES;
	label = bpf_task_storage_get(&shirudo_policy_label,
				     bpf_get_current_task_btf(), NULL,
				     BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!label ||
	    bpf_dynptr_from_mem(label->slot, sizeof(label->slot), 0, &value))
		return -EACCES;
	len = bpf_get_file_xattr(file, XATTR_POLICY, &value);
	if (len == -ENODATA || len == -EOPNOTSUPP) {
		*bits = 0;
		return 0;
	}
	if (len <= 0 || len % sizeof(__u64))
		return -EACCES;
	*bits = i < len / sizeof(__u64) ? label->slot[i] : 0;
	return 0;
}

#endif /* SHIRUDO_BPF_POLICY_H */

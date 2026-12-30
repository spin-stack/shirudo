// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A program that calls the kfunc LABEL_KFUNC names, one of those that
 * write security.bpf.* xattrs past the seal's hooks: 1 for
 * bpf_set_dentry_xattr, 2 for bpf_remove_dentry_xattr, 3 for
 * bpf_inode_init_xattr. lsm/bpf_prog_load refuses it, and its loader fails.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "Dual BSD/GPL";

#define XATTR_TARGET "security.bpf.shirudo.policy"

/* In .data, a map value: the verifier takes no stack slot for the data. */
__u64 label_bits = ~0ULL;

#if LABEL_KFUNC == 1
SEC("lsm.s/inode_getxattr")
int BPF_PROG(shirudo_test_label_kfunc, struct dentry *dentry,
	     const char *name)
{
	struct bpf_dynptr value;

	bpf_dynptr_from_mem(&label_bits, sizeof(label_bits), 0, &value);
	bpf_set_dentry_xattr(dentry, XATTR_TARGET, &value, 0);
	return 0;
}
#elif LABEL_KFUNC == 2
SEC("lsm.s/inode_getxattr")
int BPF_PROG(shirudo_test_label_kfunc, struct dentry *dentry,
	     const char *name)
{
	bpf_remove_dentry_xattr(dentry, XATTR_TARGET);
	return 0;
}
#elif LABEL_KFUNC == 3
SEC("lsm/inode_init_security")
int BPF_PROG(shirudo_test_label_kfunc, struct inode *inode,
	     struct inode *dir, const struct qstr *qstr, struct xattr *xattrs,
	     int *xattr_count)
{
	struct bpf_dynptr value;

	bpf_dynptr_from_mem(&label_bits, sizeof(label_bits), 0, &value);
	bpf_inode_init_xattr(xattrs, xattr_count, XATTR_TARGET, &value);
	return 0;
}
#else
#error "LABEL_KFUNC selects the kfunc, 1 to 3"
#endif

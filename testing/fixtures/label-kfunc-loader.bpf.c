// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A loader written by hand. Its test-run program runs at load from kernel
 * context, as a signed loader does, writes an LSM program that calls
 * bpf_remove_dentry_xattr() and loads it with bpf_sys_bpf(). The signed
 * data holds neither that program nor a call of the kfunc, so a check of
 * the signed data in userspace sees nothing; lsm/bpf_prog_load sees the
 * instructions. The test-run program fails the load with the error the
 * inner load returns, or with EEXIST when the inner program loads.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define EEXIST			17
/* include/uapi/linux/bpf.h; #defines, so not in BTF. */
#define F_SLEEPABLE		(1U << 4)
#define F_RDONLY_PROG		(1U << 7)
#define PSEUDO_MAP_VALUE	2
#define PSEUDO_KFUNC_CALL	2
#define INNER_INSNS		6

char _license[] SEC("license") = "Dual BSD/GPL";

char inner_license[] = "GPL";
char kfunc_name[] = "bpf_remove_dentry_xattr";
char hook_name[] = "bpf_lsm_inode_getxattr";
char xattr_name[32] = "security.bpf.shirudo.policy";
__u32 zero;
struct bpf_insn inner[INNER_INSNS];

SEC("fentry/do_nanosleep")
int BPF_PROG(shirudo_test_label_kfunc_loader)
{
	return 0;
}

/* A read-only, frozen map that holds the name, as a __str argument needs. */
static long name_map(void)
{
	union bpf_attr attr = {};
	long fd, ret;

	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = sizeof(zero);
	attr.value_size = sizeof(xattr_name);
	attr.max_entries = 1;
	attr.map_flags = F_RDONLY_PROG;
	fd = bpf_sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
	if (fd < 0)
		return fd;
	__builtin_memset(&attr, 0, sizeof(attr));
	attr.map_fd = fd;
	attr.key = (__u64)(long)&zero;
	attr.value = (__u64)(long)xattr_name;
	ret = bpf_sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
	if (ret < 0)
		return ret;
	__builtin_memset(&attr, 0, sizeof(attr));
	attr.map_fd = fd;
	ret = bpf_sys_bpf(BPF_MAP_FREEZE, &attr, sizeof(attr));
	return ret < 0 ? ret : fd;
}

/*
 * r1 = the dentry; r2 = the name; bpf_remove_dentry_xattr(r1, r2);
 * return 0.
 */
static void inner_write(__s32 map_fd, __s32 kfunc)
{
	inner[0] = (struct bpf_insn){ .code = 0x79, .dst_reg = 1,
				      .src_reg = 1 };
	inner[1] = (struct bpf_insn){ .code = 0x18, .dst_reg = 2,
				      .src_reg = PSEUDO_MAP_VALUE,
				      .imm = map_fd };
	inner[2] = (struct bpf_insn){};
	inner[3] = (struct bpf_insn){ .code = 0x85,
				      .src_reg = PSEUDO_KFUNC_CALL,
				      .imm = kfunc };
	inner[4] = (struct bpf_insn){ .code = 0xb7 };
	inner[5] = (struct bpf_insn){ .code = 0x95 };
}

SEC("syscall")
int shirudo_test__label_kfunc_loader(void *ctx)
{
	union bpf_attr attr = {};
	long kfunc, hook, map_fd, fd;

	kfunc = bpf_btf_find_by_name_kind(kfunc_name, sizeof(kfunc_name),
					  BTF_KIND_FUNC, 0);
	if (kfunc < 0)
		return kfunc;
	hook = bpf_btf_find_by_name_kind(hook_name, sizeof(hook_name),
					 BTF_KIND_FUNC, 0);
	if (hook < 0)
		return hook;
	map_fd = name_map();
	if (map_fd < 0)
		return map_fd;
	inner_write(map_fd, kfunc);

	attr.prog_type = BPF_PROG_TYPE_LSM;
	attr.expected_attach_type = BPF_LSM_MAC;
	attr.attach_btf_id = hook;
	attr.prog_flags = F_SLEEPABLE;
	attr.insn_cnt = INNER_INSNS;
	attr.insns = (__u64)(long)inner;
	attr.license = (__u64)(long)inner_license;
	fd = bpf_sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
	return fd < 0 ? fd : -EEXIST;
}

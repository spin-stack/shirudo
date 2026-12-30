// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "config_test.h"
#include "io.h"
#include "malloc.h"
#include "unit.h"
#include "upatch.h"

#define ONE_PROG_LEN \
	(sizeof(struct upatch_prog_metadata) + sizeof(struct upatch_prog_entry))

static void one_raw_tracepoint(__u8 *buf, __u32 nr_maps)
{
	struct upatch_prog_metadata md = {};
	struct upatch_prog_entry prog = {};

	md.magic = cpu_to_le32(UPATCH_PROG_MAGIC);
	md.version = cpu_to_le32(UPATCH_PROG_VERSION);
	md.nr_progs = cpu_to_le32(1);
	md.nr_maps = cpu_to_le32(nr_maps);
	prog.role = cpu_to_le32(UPATCH_PROG_ROLE_ATTACH);
	prog.kind = cpu_to_le32(UPATCH_ATTACH_RAW_TRACEPOINT);
	memcpy(buf, &md, sizeof(md));
	memcpy(buf + sizeof(md), &prog, sizeof(prog));
}

static void prog_specs_take_the_signed_counts(void)
{
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];

	one_raw_tracepoint(buf, 3);
	ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 3, 1, &specs), 0);
	ASSERT_TRUE(specs);
	EXPECT_UEQ(specs[0].role, UPATCH_PROG_ROLE_ATTACH);
	EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_RAW_TRACEPOINT);
	EXPECT_EQ(specs[0].target_fd, -1);
	prog_specs_free(specs, 1);
}

static void prog_specs_refuse_another_header_count(void)
{
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];

	one_raw_tracepoint(buf, 3);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 4, 1, &specs), -EINVAL);
	EXPECT_FALSE(specs);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 2, 1, &specs), -EINVAL);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 3, 2, &specs), -EINVAL);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 3, 0, &specs), -EINVAL);
	EXPECT_FALSE(specs);
}

/* Metadata of one program of kind, at a target shorter than its field. */
static void one_attach(__u8 *buf, __u32 kind, const char *target,
		       __u64 offset)
{
	struct upatch_prog_entry prog;

	one_raw_tracepoint(buf, 0);
	memcpy(&prog, buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.kind = cpu_to_le32(kind);
	prog.offset = cpu_to_le64(offset);
	memcpy(prog.target, target, strlen(target));
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
}

static void btf_hooks_carry_their_name(void)
{
	static const __u32 kinds[] = {
		UPATCH_ATTACH_FENTRY, UPATCH_ATTACH_FEXIT,
		UPATCH_ATTACH_FMOD_RET, UPATCH_ATTACH_LSM,
		UPATCH_ATTACH_TP_BTF,
	};
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(kinds); i++) {
		one_attach(buf, kinds[i], "do_nanosleep", 0);
		ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), 0);
		EXPECT_UEQ(specs[0].kind, kinds[i]);
		EXPECT_STREQ(specs[0].target, "do_nanosleep");
		prog_specs_free(specs, 1);
		specs = NULL;
	}
}

static void btf_hooks_refuse_no_name_and_an_offset(void)
{
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];

	one_attach(buf, UPATCH_ATTACH_FENTRY, "", 0);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
	one_attach(buf, UPATCH_ATTACH_LSM, "file_open", 8);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
	one_attach(buf, UPATCH_ATTACH_FMOD_RET, "", 0);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
	one_attach(buf, UPATCH_ATTACH_FMOD_RET, "vfs_fallocate", 8);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
	one_attach(buf, UPATCH_ATTACH_TP_BTF, "", 0);
	memset(buf + sizeof(struct upatch_prog_metadata) +
	       offsetof(struct upatch_prog_entry, target), 'a',
	       UPATCH_ATTACH_TARGET_MAX);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
	EXPECT_FALSE(specs);
}

static int parse_one(const __u8 *buf, __u32 len)
{
	struct prog_spec *specs = NULL;
	int ret;

	ret = prog_specs_parse(buf, len, 0, 1, &specs);
	if (!ret)
		prog_specs_free(specs, 1);
	else
		EXPECT_FALSE(specs);
	return ret;
}

static void btf_hooks_name_a_module_where_one_is_looked_up(void)
{
	static const struct {
		__u32 kind;
		const char *target;
		int ret;
	} hooks[] = {
		{ UPATCH_ATTACH_FENTRY, "veth:veth_open", 0 },
		{ UPATCH_ATTACH_FEXIT, "veth:veth_open", 0 },
		{ UPATCH_ATTACH_FMOD_RET, "veth:veth_open", 0 },
		{ UPATCH_ATTACH_FENTRY, "vmlinux_:f", 0 },
		{ UPATCH_ATTACH_LSM, "veth:file_open", -EINVAL },
		{ UPATCH_ATTACH_TP_BTF, "veth:sched_switch", -EINVAL },
		{ UPATCH_ATTACH_FENTRY, "vmlinux:vfs_read", -EINVAL },
		{ UPATCH_ATTACH_FEXIT, ":veth_open", -EINVAL },
		{ UPATCH_ATTACH_FMOD_RET, "veth:", -EINVAL },
		{ UPATCH_ATTACH_FENTRY, "veth:veth_open:1", -EINVAL },
	};
	__u8 buf[ONE_PROG_LEN];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(hooks); i++) {
		one_attach(buf, hooks[i].kind, hooks[i].target, 0);
		UNIT_CHECK(0, parse_one(buf, sizeof(buf)) == hooks[i].ret, "%s %s",
			   upatch_attach_kind_name(hooks[i].kind), hooks[i].target);
	}
}

/* An archived upatch is restored with the numbers it was signed with. */
static void earlier_kind_numbers_still_parse(void)
{
	static const struct {
		const char *target;
		__u64 offset;
		__u32 number, kind;
	} earlier[] = {
		{ "", UPATCH_XDP_VIRTUAL, 14, UPATCH_ATTACH_TCX_INGRESS },
		{ "", UPATCH_XDP_VM, 15, UPATCH_ATTACH_TCX_EGRESS },
		{ "do_nanosleep", 0, 16, UPATCH_ATTACH_FENTRY },
		{ "do_nanosleep", 0, 17, UPATCH_ATTACH_FEXIT },
		{ "file_open", 0, 18, UPATCH_ATTACH_LSM },
		{ "sched_switch", 0, 19, UPATCH_ATTACH_TP_BTF },
	};
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(earlier); i++) {
		one_attach(buf, earlier[i].number, earlier[i].target, earlier[i].offset);
		ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), 0);
		EXPECT_UEQ(specs[0].kind, earlier[i].kind);
		EXPECT_STREQ(specs[0].target, earlier[i].target);
		prog_specs_free(specs, 1);
		specs = NULL;
	}
	/* A usdt entry without its record, and a number neither set has. */
	one_attach(buf, UPATCH_ATTACH_USDT, "libc:setjmp", 0);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
	one_attach(buf, 14, "", 0);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
	one_attach(buf, 20, "do_nanosleep", 0);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
}

/* What a build that recorded no BTF name wrote still parses, as it did. */
static void earlier_btf_hooks_name_none(void)
{
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];

	one_attach(buf, UPATCH_ATTACH_RAW_TRACEPOINT, "", 0);
	ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), 0);
	EXPECT_STREQ(specs[0].target, "");
	prog_specs_free(specs, 1);
	specs = NULL;
	one_attach(buf, UPATCH_ATTACH_RAW_TRACEPOINT, "do_nanosleep", 0);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
}

#define KPROBE_BLOCK_LEN \
	(sizeof(struct upatch_kprobe_targets) + \
	 sizeof(struct upatch_kprobe_target))
#define KPROBE_NAMES_MAX	16

/* Metadata of one program whose UPKS block holds the given names. */
static __u32 one_kprobe_multi(__u8 *buf, __u32 kind, const char *names,
			      __u32 names_len, __u32 nr_syms)
{
	struct upatch_kprobe_targets targets = {};
	struct upatch_kprobe_target record = {};
	struct upatch_prog_entry prog;
	__u8 *cursor = buf + ONE_PROG_LEN;

	one_raw_tracepoint(buf, 0);
	memcpy(&prog, buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.kind = cpu_to_le32(kind);
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	targets.magic = cpu_to_le32(UPATCH_KPROBE_TARGET_MAGIC);
	targets.version = cpu_to_le32(UPATCH_KPROBE_TARGET_VERSION);
	targets.nr_targets = cpu_to_le32(1);
	record.nr_syms = cpu_to_le32(nr_syms);
	record.syms_len = cpu_to_le32(names_len);
	memcpy(cursor, &targets, sizeof(targets));
	cursor += sizeof(targets);
	memcpy(cursor, &record, sizeof(record));
	cursor += sizeof(record);
	memcpy(cursor, names, names_len);
	return (__u32)(ONE_PROG_LEN + KPROBE_BLOCK_LEN + names_len);
}

static void kprobe_multi_names_are_parsed_in_order(void)
{
	__u8 buf[ONE_PROG_LEN + KPROBE_BLOCK_LEN + KPROBE_NAMES_MAX];
	struct prog_spec *specs = NULL;
	__u32 len;

	len = one_kprobe_multi(buf, UPATCH_ATTACH_KRETPROBE_MULTI, "vfs_a\0vfs_b", 12, 2);
	ASSERT_EQ(prog_specs_parse(buf, len, 0, 1, &specs), 0);
	EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_KRETPROBE_MULTI);
	ASSERT_UEQ(specs[0].nr_kprobe_syms, 2);
	EXPECT_STREQ(specs[0].kprobe_syms[0], "vfs_a");
	EXPECT_STREQ(specs[0].kprobe_syms[1], "vfs_b");
	prog_specs_free(specs, 1);
}

static void kprobe_multi_refuses_a_malformed_list(void)
{
	__u8 buf[ONE_PROG_LEN + KPROBE_BLOCK_LEN + KPROBE_NAMES_MAX];
	const __u32 k = UPATCH_ATTACH_KPROBE_MULTI;
	__u32 len;

	len = one_kprobe_multi(buf, k, "b\0a", 4, 2);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a\0a", 4, 2);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a\0b", 4, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a", 2, 0);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a*", 3, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "\0a", 3, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "abc", 3, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
}

static void kprobe_multi_block_is_exact(void)
{
	__u8 buf[ONE_PROG_LEN + KPROBE_BLOCK_LEN + KPROBE_NAMES_MAX];
	struct upatch_prog_entry prog;
	__u32 len;

	len = one_kprobe_multi(buf, UPATCH_ATTACH_KPROBE_MULTI, "a", 2, 1);
	EXPECT_EQ(parse_one(buf, len), 0);
	EXPECT_EQ(parse_one(buf, ONE_PROG_LEN), -EINVAL);
	EXPECT_EQ(parse_one(buf, len - 1), -EINVAL);
	EXPECT_EQ(parse_one(buf, len + 1), -EINVAL);

	buf[ONE_PROG_LEN] ^= 1;
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	buf[ONE_PROG_LEN] ^= 1;

	memcpy(&prog, buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.target[0] = 'a';
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	prog.target[0] = '\0';
	prog.offset = cpu_to_le64(1);
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
}

/*
 * One usdt program at /b with two sites, 0x10 and 0x20, the first taking
 * spec 1 and a semaphore at 0x3000, the second spec 0; spec 0 has no
 * args and spec 1 reads x86-64's rdi.
 */
struct usdt_md {
	__u8	buf[1024];
	__u32	len;
	__u32	block;		/* where the UPUS block starts */
	__u32	arg;		/* where the arg of spec 1 starts */
	__u32	site;		/* where the first site starts */
};

static void put(struct usdt_md *md, const void *p, size_t n)
{
	memcpy(md->buf + md->len, p, n);
	md->len += (__u32)n;
}

static void one_usdt(struct usdt_md *md)
{
	struct upatch_uprobe_targets uput = {
		.magic = cpu_to_le32(UPATCH_UPROBE_TARGET_MAGIC),
		.version = cpu_to_le32(UPATCH_UPROBE_TARGET_VERSION),
		.nr_targets = cpu_to_le32(1),
	};
	struct upatch_uprobe_target record = {
		.path_len = cpu_to_le32(2),
		.build_id_len = cpu_to_le32(1),
		.nr_offsets = cpu_to_le32(2),
	};
	struct upatch_usdt_specs header = {
		.magic = cpu_to_le32(UPATCH_USDT_MAGIC),
		.version = cpu_to_le32(UPATCH_USDT_VERSION),
		.machine = cpu_to_le32(USDT_EM_X86_64),
		.nr_specs = cpu_to_le32(2),
		.nr_targets = cpu_to_le32(1),
	};
	struct upatch_usdt_spec none = {}, one = { .nr_args = cpu_to_le32(1) };
	struct upatch_usdt_arg rdi = {
		.type = USDT_ARG_REG, .size = 8, .reg = USDT_X86_RDI,
	};
	struct upatch_usdt_target target = { .nr_sites = cpu_to_le32(2) };
	struct upatch_usdt_site first = {
		.spec_id = cpu_to_le32(1), .ref_ctr_offset = cpu_to_le64(0x3000),
	};
	struct upatch_usdt_site second = {};
	__le64 off0 = cpu_to_le64(0x10), off1 = cpu_to_le64(0x20);
	struct upatch_prog_entry prog;

	memset(md, 0, sizeof(*md));
	one_raw_tracepoint(md->buf, 0);
	memcpy(&prog, md->buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.kind = cpu_to_le32(UPATCH_ATTACH_USDT);
	memcpy(prog.target, "app:req", sizeof("app:req"));
	memcpy(md->buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	md->len = ONE_PROG_LEN;
	put(md, &uput, sizeof(uput));
	put(md, &record, sizeof(record));
	put(md, "/b", 2);
	put(md, "\xab", 1);
	put(md, &off0, sizeof(off0));
	put(md, &off1, sizeof(off1));
	md->block = md->len;
	put(md, &header, sizeof(header));
	put(md, &none, sizeof(none));
	put(md, &one, sizeof(one));
	md->arg = md->len;
	put(md, &rdi, sizeof(rdi));
	put(md, &target, sizeof(target));
	md->site = md->len;
	put(md, &first, sizeof(first));
	put(md, &second, sizeof(second));
}

static void set_prog(struct usdt_md *md, __u32 kind, __u64 offset)
{
	struct upatch_prog_entry prog;

	memcpy(&prog, md->buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.kind = cpu_to_le32(kind);
	prog.offset = cpu_to_le64(offset);
	memcpy(md->buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
}

static void usdt_specs_and_sites_are_parsed(void)
{
	struct prog_spec *specs = NULL;
	struct usdt_md md;

	one_usdt(&md);
	ASSERT_EQ(prog_specs_parse(md.buf, md.len, 0, 1, &specs), 0);
	EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_USDT);
	EXPECT_STREQ(specs[0].target, "app:req");
	EXPECT_STREQ(specs[0].uprobe_path, "/b");
	ASSERT_UEQ(specs[0].nr_uprobe_offsets, 2);
	EXPECT_UEQ(specs[0].usdt_machine, USDT_EM_X86_64);
	ASSERT_UEQ(specs[0].nr_usdt_specs, 2);
	EXPECT_UEQ(specs[0].usdt_specs[0].nr_args, 0);
	ASSERT_UEQ(specs[0].usdt_specs[1].nr_args, 1);
	EXPECT_UEQ(specs[0].usdt_specs[1].args[0].type, USDT_ARG_REG);
	EXPECT_UEQ(specs[0].usdt_specs[1].args[0].reg, USDT_X86_RDI);
	EXPECT_UEQ(specs[0].usdt_specs[1].args[0].size, 8);
	EXPECT_UEQ(specs[0].usdt_spec_ids[0], 1);
	EXPECT_UEQ(specs[0].usdt_ref_ctr_offsets[0], 0x3000);
	EXPECT_UEQ(specs[0].usdt_spec_ids[1], 0);
	EXPECT_UEQ(specs[0].usdt_ref_ctr_offsets[1], 0);
	prog_specs_free(specs, 1);
}

static void usdt_block_is_exact(void)
{
	struct usdt_md md;

	one_usdt(&md);
	EXPECT_EQ(parse_one(md.buf, md.len), 0);
	EXPECT_EQ(parse_one(md.buf, md.block), -EINVAL);
	EXPECT_EQ(parse_one(md.buf, md.len - 1), -EINVAL);
	EXPECT_EQ(parse_one(md.buf, md.len + 1), -EINVAL);
}

/* Each field of the block, changed, refuses the whole metadata. */
static void usdt_block_refuses_what_it_does_not_know(void)
{
	enum { BLOCK, ARG, SITE };
	static const struct {
		size_t	off;
		int	from;
		__u8	value;
	} edits[] = {
		{ offsetof(struct upatch_usdt_specs, magic), BLOCK, 0 },
		{ offsetof(struct upatch_usdt_specs, version), BLOCK, 2 },
		{ offsetof(struct upatch_usdt_specs, machine), BLOCK, 40 },	/* EM_ARM */
		{ offsetof(struct upatch_usdt_specs, nr_specs), BLOCK, 0 },
		{ offsetof(struct upatch_usdt_specs, nr_targets), BLOCK, 2 },
		{ offsetof(struct upatch_usdt_specs, reserved), BLOCK, 1 },
		{ offsetof(struct upatch_usdt_arg, type), ARG, 4 },
		{ offsetof(struct upatch_usdt_arg, size), ARG, 3 },
		{ offsetof(struct upatch_usdt_arg, is_signed), ARG, 2 },
		{ offsetof(struct upatch_usdt_arg, scale_shift), ARG, 1 },
		{ offsetof(struct upatch_usdt_arg, reg), ARG, USDT_X86_NR_REGS },
		{ offsetof(struct upatch_usdt_arg, idx_reg), ARG, 1 },
		{ offsetof(struct upatch_usdt_arg, reserved), ARG, 1 },
		{ offsetof(struct upatch_usdt_arg, val_off), ARG, 1 },
		{ offsetof(struct upatch_usdt_site, spec_id), SITE, 2 },
		{ offsetof(struct upatch_usdt_site, reserved), SITE, 1 },
	};
	struct usdt_md md;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(edits); i++) {
		__u32 base;

		one_usdt(&md);
		base = edits[i].from == BLOCK ? md.block : edits[i].from == ARG ? md.arg : md.site;
		md.buf[base + edits[i].off] = edits[i].value;
		EXPECT_EQ(parse_one(md.buf, md.len), -EINVAL);
	}
}

/* Only x86-64 has a scaled index. */
static void usdt_scaled_index_is_x86_alone(void)
{
	struct upatch_usdt_arg sib = {
		.type = USDT_ARG_SIB, .size = 8, .scale_shift = 3,
		.reg = USDT_X86_RBP, .idx_reg = USDT_X86_RAX,
	};
	struct usdt_md md;

	one_usdt(&md);
	memcpy(md.buf + md.arg, &sib, sizeof(sib));
	EXPECT_EQ(parse_one(md.buf, md.len), 0);
	md.buf[md.block + offsetof(struct upatch_usdt_specs, machine)] = (__u8)USDT_EM_AARCH64;
	EXPECT_EQ(parse_one(md.buf, md.len), -EINVAL);
}

/* A UPUS block is there for usdt programs, and always with one. */
static void usdt_block_belongs_to_usdt_programs(void)
{
	struct usdt_md md;

	one_usdt(&md);
	set_prog(&md, UPATCH_ATTACH_UPROBE_MULTI, 0);
	EXPECT_EQ(parse_one(md.buf, md.len), -EINVAL);
	EXPECT_EQ(parse_one(md.buf, md.block), 0);

	one_usdt(&md);
	EXPECT_EQ(parse_one(md.buf, md.block), -EINVAL);
	set_prog(&md, UPATCH_ATTACH_USDT, 1);
	EXPECT_EQ(parse_one(md.buf, md.len), -EINVAL);
}

static bool path_valid(const char *path)
{
	return policy_path_valid(path, strlen(path) + 1);
}

static void policy_path_takes_a_wildcard_in_its_last_component(void)
{
	EXPECT_TRUE(path_valid("/usr/sbin/httpd"));
	EXPECT_TRUE(path_valid("/httpd"));
	EXPECT_TRUE(path_valid("/usr/sbin/php-fpm*"));
	EXPECT_TRUE(path_valid("/usr/sbin/*fpm?.?"));
	EXPECT_TRUE(path_valid("/*"));
	EXPECT_FALSE(path_valid(""));
	EXPECT_FALSE(path_valid("usr/sbin/httpd"));
	EXPECT_FALSE(path_valid("/"));
	EXPECT_FALSE(path_valid("/usr/sbin/"));
	EXPECT_FALSE(path_valid("/usr/sbin/php-fpm*/"));
	EXPECT_FALSE(path_valid("/opt/*/bin/app"));
	EXPECT_FALSE(path_valid("/opt/app?/bin/app"));
	EXPECT_FALSE(path_valid("/*/*"));
}

static void policy_path_ends_within_its_field_and_its_limit(void)
{
	char path[UPATCH_POLICY_PATH_MAX];

	memset(path, 'a', sizeof(path));
	path[0] = '/';
	EXPECT_FALSE(policy_path_valid(path, sizeof(path)));
	EXPECT_FALSE(policy_path_valid(path, 0));
	path[UPATCH_POLICY_PATH_LEN_MAX] = '\0';
	EXPECT_TRUE(policy_path_valid(path, sizeof(path)));
	EXPECT_FALSE(policy_path_valid(path, UPATCH_POLICY_PATH_LEN_MAX));
	path[UPATCH_POLICY_PATH_LEN_MAX] = 'a';
	path[UPATCH_POLICY_PATH_LEN_MAX + 1] = '\0';
	EXPECT_FALSE(policy_path_valid(path, sizeof(path)));
}

static void policy_path_pattern_is_the_last_component_with_a_wildcard(void)
{
	static const char literal[] = "/usr/sbin/httpd";
	static const char pattern[] = "/usr/sbin/php-fpm*";
	static const char in_root[] = "/v?";

	EXPECT_TRUE(!policy_path_pattern(literal));
	EXPECT_STREQ(policy_path_pattern(pattern), "php-fpm*");
	EXPECT_TRUE(policy_path_pattern(pattern) == pattern + 10);
	EXPECT_STREQ(policy_path_pattern(in_root), "v?");
}

static void kprobe_sym_is_one_plain_name(void)
{
	char name[UPATCH_KPROBE_SYM_MAX + 1];

	EXPECT_TRUE(kprobe_sym_valid("vfs_read", 8));
	EXPECT_TRUE(kprobe_sym_valid("foo.cold.1", 10));
	EXPECT_FALSE(kprobe_sym_valid("", 0));
	EXPECT_FALSE(kprobe_sym_valid("a,b", 3));
	EXPECT_FALSE(kprobe_sym_valid("a*", 2));
	EXPECT_FALSE(kprobe_sym_valid("a?", 2));
	EXPECT_FALSE(kprobe_sym_valid("a|b", 3));
	EXPECT_FALSE(kprobe_sym_valid("a b", 3));
	EXPECT_FALSE(kprobe_sym_valid("a\n", 2));
	EXPECT_FALSE(kprobe_sym_valid("a\x7f", 2));
	EXPECT_FALSE(kprobe_sym_valid("a\xc3", 2));
	memset(name, 'a', sizeof(name));
	EXPECT_TRUE(kprobe_sym_valid(name, UPATCH_KPROBE_SYM_MAX - 1));
	EXPECT_FALSE(kprobe_sym_valid(name, UPATCH_KPROBE_SYM_MAX));
}

static void header_name_is_terminated(void)
{
	char out[UPATCH_NAME_MAX + 1];
	struct upatch u = {};

	memcpy(u.hdr.name, "kernel-obs", 10);
	upatch_header_name(&u, out);
	EXPECT_STREQ(out, "kernel-obs");
	memset(u.hdr.name, 'a', sizeof(u.hdr.name));
	upatch_header_name(&u, out);
	EXPECT_EQ(strlen(out), UPATCH_NAME_MAX);
}

static void prog_name_is_what_the_kernel_takes(void)
{
	char out[16];
	struct upatch u = {};

	memcpy(u.hdr.name, "fix-cve.2026", 12);
	upatch_prog_name(&u, out, sizeof(out));
	EXPECT_STREQ(out, "fix_cve.2026");
	memset(u.hdr.name, 'a', sizeof(u.hdr.name));
	upatch_prog_name(&u, out, sizeof(out));
	EXPECT_EQ(strlen(out), 15);
}

static void name_signed_is_the_header_name(void)
{
	char signed_name[UPATCH_NAME_MAX] = "fix";
	struct upatch u = {};

	memcpy(u.hdr.name, "fix", 3);
	u.map = (const __u8 *)signed_name;
	EXPECT_FALSE(upatch_name_signed(&u));
	u.signed_name = signed_name;
	EXPECT_TRUE(upatch_name_signed(&u));
	u.hdr.name[2] = 'y';
	EXPECT_FALSE(upatch_name_signed(&u));
}

#define PAYLOAD "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

static void member_is_a_name_and_a_payload(void)
{
	EXPECT_TRUE(upatch_member_valid("fix", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("a\nb", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("../fix", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("fix", PAYLOAD "0"));
	EXPECT_FALSE(upatch_member_valid("fix", "00"));
	EXPECT_FALSE(upatch_member_valid("fix", NULL));
}

/* A name's pin directory spells each dot in two bytes, within NAME_MAX. */
static void name_fits_its_pin_directory(void)
{
	char name[NAME_MAX + 2];

	memset(name, 'a', NAME_MAX);
	name[NAME_MAX] = '\0';
	EXPECT_TRUE(upatch_name_valid(name));
	name[NAME_MAX - 1] = '.';
	EXPECT_FALSE(upatch_name_valid(name));
	name[NAME_MAX - 1] = '\0';
	name[NAME_MAX - 2] = '.';
	EXPECT_TRUE(upatch_name_valid(name));
	memset(name, 'a', NAME_MAX + 1);
	name[NAME_MAX + 1] = '\0';
	EXPECT_FALSE(upatch_name_valid(name));
}

static void xdp_classes_come_from_xdp_programs_alone(void)
{
	struct prog_spec specs[] = {
		{ .kind = UPATCH_ATTACH_XDP, .device_classes = 1 },
		{ .kind = UPATCH_ATTACH_RAW_TRACEPOINT, .device_classes = 16 },
		{ .kind = UPATCH_ATTACH_XDP, .device_classes = 8 },
		{ .kind = UPATCH_ATTACH_TCX_EGRESS, .device_classes = 2 },
	};

	EXPECT_UEQ(prog_specs_xdp_classes(specs, 4), 9);
	EXPECT_UEQ(prog_specs_xdp_classes(specs + 1, 1), 0);
	EXPECT_UEQ(prog_specs_xdp_classes(specs, 0), 0);
}

static void device_masks_are_signed_and_bounded_for(__u32 kind)
{
	struct upatch_prog_entry prog = {};
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];
	__u32 mask;

	EXPECT_UEQ(sizeof(prog), 160);
	for (mask = 1; mask <= 31; mask++) {
		one_raw_tracepoint(buf, 0);
		prog.kind = cpu_to_le32(kind);
		prog.device.device_classes = cpu_to_le32(mask);
		memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
		if (mask & ~(__u32)UPATCH_XDP_ALL) {
			EXPECT_TRUE(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs) < 0);
			continue;
		}
		ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), 0);
		EXPECT_UEQ(specs[0].kind, kind);
		EXPECT_UEQ(specs[0].device_classes, mask);
		EXPECT_UEQ(specs[0].offset, 0);
		prog_specs_free(specs, 1);
	}
	for (mask = 0; mask < 7; mask++) {
		memset(&prog, 0, sizeof(prog));
		prog.kind = cpu_to_le32(kind);
		prog.device.device_classes = cpu_to_le32(UPATCH_XDP_ALL);
		if (mask == 0)
			prog.device.device_classes = 0;
		else if (mask == 1)
			prog.device.device_classes = cpu_to_le32(32);
		else if (mask == 2)
			prog.device.reserved = cpu_to_le32(1);
		else if (mask == 3)
			prog.target[0] = 'x';
		else if (mask == 4)
			prog.map[0] = 'x';
		else if (mask == 5)
			prog.target[sizeof(prog.target) - 1] = 'x';
		else
			prog.map[sizeof(prog.map) - 1] = 'x';
		memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
		EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
		EXPECT_FALSE(specs);
	}
}

static void device_masks_are_signed_and_bounded(void)
{
	device_masks_are_signed_and_bounded_for(UPATCH_ATTACH_XDP);
	device_masks_are_signed_and_bounded_for(UPATCH_ATTACH_TCX_INGRESS);
	device_masks_are_signed_and_bounded_for(UPATCH_ATTACH_TCX_EGRESS);
}

static int parse_two_device(__u32 kind, __u32 first, __u32 second,
			    struct prog_spec **specs)
{
	__u8 buf[sizeof(struct upatch_prog_metadata) +
		 2 * sizeof(struct upatch_prog_entry)];
	struct upatch_prog_metadata md = {};
	struct upatch_prog_entry prog = {};

	md.magic = cpu_to_le32(UPATCH_PROG_MAGIC);
	md.version = cpu_to_le32(UPATCH_PROG_VERSION);
	md.nr_progs = cpu_to_le32(2);
	memcpy(buf, &md, sizeof(md));
	prog.role = cpu_to_le32(UPATCH_PROG_ROLE_ATTACH);
	prog.kind = cpu_to_le32(kind);
	prog.device.device_classes = cpu_to_le32(first);
	memcpy(buf + sizeof(md), &prog, sizeof(prog));
	prog.device.device_classes = cpu_to_le32(second);
	memcpy(buf + sizeof(md) + sizeof(prog), &prog, sizeof(prog));
	return prog_specs_parse(buf, sizeof(buf), 0, 2, specs);
}

static void xdp_programs_select_disjoint_classes(void)
{
	struct prog_spec *specs = NULL;

	ASSERT_EQ(parse_two_device(UPATCH_ATTACH_XDP, UPATCH_XDP_NETWORK,
				   UPATCH_XDP_VIRTUAL, &specs), 0);
	prog_specs_free(specs, 2);
	specs = NULL;
	EXPECT_EQ(parse_two_device(UPATCH_ATTACH_XDP,
				   UPATCH_XDP_NETWORK | UPATCH_XDP_VIRTUAL,
				   UPATCH_XDP_VIRTUAL, &specs), -EINVAL);
	EXPECT_FALSE(specs);
}

static void tcx_programs_may_share_classes(void)
{
	struct prog_spec *specs = NULL;

	ASSERT_EQ(parse_two_device(UPATCH_ATTACH_TCX_EGRESS, UPATCH_XDP_ALL,
				   UPATCH_XDP_VIRTUAL, &specs), 0);
	EXPECT_UEQ(specs[1].device_classes, UPATCH_XDP_VIRTUAL);
	prog_specs_free(specs, 2);
}

struct java_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 jar[8];
	char name[UPATCH_NAME_MAX];
	__le32 type;
	__u8 pad[4];
	struct upatch_signed_section dir[3];
	struct upatch_signed_trailer trailer;
};

#define JAVA_DATA_OFF	offsetof(struct java_fixture, jar)

static void java_section(struct java_fixture *f, __u32 i, __u32 tag,
			 size_t off, __u32 len)
{
	f->dir[i].tag = cpu_to_le32(tag);
	f->dir[i].off = cpu_to_le32(off - JAVA_DATA_OFF);
	f->dir[i].len = cpu_to_le32(len);
}

static void java_load(struct java_fixture *f, __u32 signed_type)
{
	memset(f, 0, sizeof(*f));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_JAVA);
	memcpy(f->header.name, "agent", sizeof("agent"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct java_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.data_off = cpu_to_le32(JAVA_DATA_OFF);
	f->header.data_len = cpu_to_le32(sizeof(*f) - JAVA_DATA_OFF);
	memcpy(f->jar, "PK\x03\x04jar", sizeof(f->jar));
	memcpy(f->name, "agent", sizeof("agent"));
	f->type = cpu_to_le32(signed_type);
	java_section(f, 0, UPATCH_SECTION_NAME,
		     offsetof(struct java_fixture, name), sizeof(f->name));
	java_section(f, 1, UPATCH_SECTION_JAR,
		     offsetof(struct java_fixture, jar), sizeof(f->jar));
	java_section(f, 2, UPATCH_SECTION_TYPE,
		     offsetof(struct java_fixture, type), sizeof(f->type));
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off =
		cpu_to_le32(offsetof(struct java_fixture, dir) - JAVA_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(3);
}

/* The name, then a mark tag of len bytes that starts with version. */
static void marked_load(struct config_fixture *f, __u32 tag, __u32 version,
			__u32 len)
{
	config_load(f);
	f->binding.magic = cpu_to_le32(version);
	config_section(f, 1, tag, offsetof(struct config_fixture, binding),
		       len);
}

static void a_mark_makes_a_load_confidential(void)
{
	struct config_fixture f;
	struct upatch u;

	config_load(&f);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_FALSE(upatch_signed_confidential(&u));
	upatch_close(&u);
	marked_load(&f, UPATCH_SECTION_CONFIDENTIAL,
		    UPATCH_CONFIDENTIAL_VERSION, sizeof(__le32));
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(upatch_signed_confidential(&u));
	EXPECT_TRUE(upatch_name_signed(&u));
	upatch_close(&u);
}

/* What this shirudo cannot read of a mark leaves no name to load. */
static void a_mark_of_another_shape_leaves_no_sections(void)
{
	struct config_fixture f;
	struct upatch u;

	marked_load(&f, UPATCH_SECTION_CONFIDENTIAL,
		    UPATCH_CONFIDENTIAL_VERSION + 1, sizeof(__le32));
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_FALSE(upatch_signed_confidential(&u));
	EXPECT_FALSE(upatch_name_signed(&u));
	upatch_close(&u);
	marked_load(&f, UPATCH_SECTION_CONFIDENTIAL,
		    UPATCH_CONFIDENTIAL_VERSION, 2 * sizeof(__le32));
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_FALSE(upatch_signed_confidential(&u));
	EXPECT_FALSE(upatch_name_signed(&u));
	upatch_close(&u);
}

static void a_config_is_not_confidential(void)
{
	const __le32 mark = cpu_to_le32(UPATCH_CONFIDENTIAL_VERSION);
	struct upatch_config binding;
	struct config_fixture f;
	struct upatch u;

	config_load(&f);
	memcpy(f.name, &mark, sizeof(mark));
	config_section(&f, 0, UPATCH_SECTION_CONFIDENTIAL,
		       offsetof(struct config_fixture, name), sizeof(mark));
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_FALSE(upatch_signed_confidential(&u));
	EXPECT_FALSE(upatch_signed_config(&u, &binding));
	upatch_close(&u);
}

static void a_mark_makes_a_load_an_observer(void)
{
	struct config_fixture f;
	struct upatch u;

	config_load(&f);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_FALSE(upatch_signed_observer(&u));
	upatch_close(&u);
	marked_load(&f, UPATCH_SECTION_OBSERVER, UPATCH_OBSERVER_VERSION,
		    sizeof(__le32));
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(upatch_signed_observer(&u));
	EXPECT_FALSE(upatch_signed_confidential(&u));
	EXPECT_TRUE(upatch_name_signed(&u));
	upatch_close(&u);
}

/* A later kind of observer is not taken for this one. */
static void an_observer_of_another_shape_leaves_no_sections(void)
{
	struct config_fixture f;
	struct upatch u;

	marked_load(&f, UPATCH_SECTION_OBSERVER, UPATCH_OBSERVER_VERSION + 1,
		    sizeof(__le32));
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_FALSE(upatch_signed_observer(&u));
	EXPECT_FALSE(upatch_name_signed(&u));
	upatch_close(&u);
	marked_load(&f, UPATCH_SECTION_OBSERVER, UPATCH_OBSERVER_VERSION,
		    2 * sizeof(__le32));
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_FALSE(upatch_signed_observer(&u));
	EXPECT_FALSE(upatch_name_signed(&u));
	upatch_close(&u);
}

static void a_config_is_no_observer(void)
{
	const __le32 mark = cpu_to_le32(UPATCH_OBSERVER_VERSION);
	struct upatch_config binding;
	struct config_fixture f;
	struct upatch u;

	config_load(&f);
	memcpy(f.name, &mark, sizeof(mark));
	config_section(&f, 0, UPATCH_SECTION_OBSERVER,
		       offsetof(struct config_fixture, name), sizeof(mark));
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_FALSE(upatch_signed_observer(&u));
	EXPECT_FALSE(upatch_signed_config(&u, &binding));
	upatch_close(&u);
}

static void java_load_opens_with_its_jar(void)
{
	struct java_fixture f;
	struct upatch u;
	const void *jar;
	__u32 len;

	java_load(&f, UPATCH_TYPE_JAVA);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_STREQ(upatch_type_str(&u), "java");
	EXPECT_UEQ(upatch_signed_type(&u), UPATCH_TYPE_JAVA);
	EXPECT_TRUE(upatch_name_signed(&u));
	jar = upatch_signed_jar(&u, &len);
	EXPECT_UEQ(len, sizeof(f.jar));
	EXPECT_TRUE(jar && !memcmp(jar, f.jar, sizeof(f.jar)));
	upatch_close(&u);
}

static void java_header_needs_the_signed_type(void)
{
	struct java_fixture f;
	struct upatch u;

	java_load(&f, UPATCH_TYPE_SIGNED_BPF);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.trailer.nr_sections = cpu_to_le32(2);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.type = cpu_to_le32(4);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.type = cpu_to_le32(UPATCH_TYPE_PLAIN_BPF);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -ENOEXEC);
}

static void java_header_carries_no_loader(void)
{
	struct java_fixture f;
	struct upatch u;

	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.loader_insns_off = f.header.signature_off;
	f.header.loader_insns_len = cpu_to_le32(8);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.nr_progs = cpu_to_le32(1);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.signature_len = 0;
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
}

/*
 * A BPF upatch whose signed bytes, the loader and then the data, hold a
 * second directory where a split 16 bytes earlier looks for one.
 */
struct split_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 insns[32];
	char name[UPATCH_NAME_MAX];
	struct upatch_signed_section other_dir;
	struct upatch_signed_section dir;
	struct upatch_signed_trailer trailer;
};

#define SPLIT_DATA_OFF	offsetof(struct split_fixture, name)

/* The header gives the last shift bytes of the loader to the data. */
static void split_load(struct split_fixture *f, __u32 shift)
{
	memset(f, 0, sizeof(*f));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_SIGNED_BPF);
	memcpy(f->header.name, "fix", sizeof("fix"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct split_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.loader_insns_off =
		cpu_to_le32(offsetof(struct split_fixture, insns));
	f->header.loader_insns_len = cpu_to_le32(sizeof(f->insns) - shift);
	f->header.data_off = cpu_to_le32(SPLIT_DATA_OFF - shift);
	f->header.data_len = cpu_to_le32(sizeof(*f) - SPLIT_DATA_OFF + shift);
	memset(f->insns, 'x', sizeof(f->insns));
	memcpy(f->name, "fix", sizeof("fix"));
	f->other_dir.tag = cpu_to_le32(UPATCH_SECTION_NAME);
	f->other_dir.len = cpu_to_le32(sizeof(f->name));
	f->dir = f->other_dir;
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off =
		cpu_to_le32(offsetof(struct split_fixture, dir) - SPLIT_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(1);
}

static void one_signature_keeps_its_sections_in_one_split(void)
{
	struct split_fixture f;
	struct upatch u;

	split_load(&f, 0);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(upatch_name_signed(&u));
	upatch_close(&u);
	split_load(&f, 16);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(!upatch_signed_name(&u));
	upatch_close(&u);
}

static bool config_takes(const char *base, const char *map)
{
	struct upatch_config_binding b;
	struct upatch_config c;

	config_binding(&b, base, map);
	return upatch_config_parse(&b, sizeof(b), &c);
}

static void config_binding_names_a_upatch_and_a_pinned_map(void)
{
	struct upatch_config_binding b;
	struct upatch_config c;

	config_binding(&b, "policy-base", "cfg_slots");
	ASSERT_TRUE(upatch_config_parse(&b, sizeof(b), &c));
	EXPECT_STREQ(c.base, "policy-base");
	EXPECT_STREQ(c.map, "cfg_slots");
	EXPECT_UEQ(c.key, 7);
	EXPECT_FALSE(upatch_config_parse(&b, sizeof(b) - 1, &c));
	b.version = cpu_to_le32(2);
	EXPECT_FALSE(upatch_config_parse(&b, sizeof(b), &c));
	EXPECT_FALSE(config_takes(".base", "cfg_slots"));
	EXPECT_FALSE(config_takes("", "cfg_slots"));
	EXPECT_FALSE(config_takes("base", ""));
	EXPECT_FALSE(config_takes("base", "cfg.rodata"));
	EXPECT_FALSE(config_takes("base", "cfg/slots"));
	EXPECT_FALSE(config_takes("base", "obs_i_slots"));
	EXPECT_FALSE(config_takes("base", "a_sixteen_chars_"));
	EXPECT_TRUE(config_takes("base", "fifteen_chars_x"));
}

/* A section that breaks a rule leaves the upatch no signed section. */
static bool config_opens_as_config(const struct config_fixture *f)
{
	struct upatch_config c;
	struct upatch u;
	bool ret;

	if (upatch_open_memory(f, sizeof(*f), &u))
		return false;
	ret = upatch_signed_config(&u, &c) && upatch_signed_name(&u);
	upatch_close(&u);
	return ret;
}

static void config_section_names_its_own_map_and_no_program(void)
{
	struct config_fixture f;
	struct upatch_config c;
	struct upatch u;

	config_load(&f);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_TRUE(upatch_signed_config(&u, &c));
	EXPECT_STREQ(c.base, "base");
	EXPECT_UEQ(c.map_idx, 0);
	upatch_close(&u);
	config_load(&f);
	f.binding.map_idx = cpu_to_le32(1);
	EXPECT_FALSE(config_opens_as_config(&f));
	config_load(&f);
	f.header.nr_progs = cpu_to_le32(1);
	EXPECT_FALSE(config_opens_as_config(&f));
	config_load(&f);
	f.binding.map[0] = '.';
	EXPECT_FALSE(config_opens_as_config(&f));
	config_load(&f);
	f.dir[1].len = cpu_to_le32(sizeof(f.binding) - 1);
	EXPECT_FALSE(config_opens_as_config(&f));
}

static void write_archive(const char *name, const void *p, size_t len)
{
	int fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, p, len), 0);
	ASSERT_EQ(close(fd), 0);
}

static int open_read(const char *path)
{
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);

	return fd < 0 ? -errno : fd;
}

static void expect_order(struct dirent **names, int n, const char *want)
{
	char got[64] = "";
	size_t len = 0;

	for (int i = 0; i < n; i++)
		len += (size_t)strsprintf(got + len, sizeof(got) - len, "%c",
					  names[i]->d_name[0]);
	EXPECT_STREQ(got, want);
}

static void configs_go_last_to_load_and_first_to_unload(void)
{
	static const char *const files[] = {
		"a.upatch", "b.upatch", "c.upatch", "d.upatch", "e.upatch",
		"f.upatch",
	};
	static const char junk[512] = "not a upatch";
	struct unit_tmpdir tmp;
	struct dirent **names;
	int n;

	unit_tmpdir_enter(&tmp, "shirudo-unit-order");
	config_write(AT_FDCWD, "a.upatch");
	write_archive("b.upatch", junk, sizeof(junk));
	config_write(AT_FDCWD, "c.upatch");
	write_archive("d.upatch", junk, sizeof(junk));
	/* Neither is followed nor waited on, so neither is a config. */
	ASSERT_EQ(symlink("a.upatch", "e.upatch"), 0);
	ASSERT_EQ(mkfifo("f.upatch", 0600), 0);
	n = scandir(".", &names, upatch_select, alphasort);
	ASSERT_EQ(n, 6);
	ASSERT_EQ(upatch_order_configs(".", names, n, false, open_read), 0);
	expect_order(names, n, "bdefac");
	ASSERT_EQ(upatch_order_configs(".", names, n, true, open_read), 0);
	expect_order(names, n, "acbdef");
	EXPECT_EQ(upatch_order_configs(".", names, 0, true, open_read), 0);
	for (int i = 0; i < n; i++)
		libc_free(names[i]);
	libc_free(names);
	for (size_t i = 0; i < ARRAY_SIZE(files); i++)
		EXPECT_EQ(unlink(files[i]), 0);
	unit_tmpdir_leave(&tmp);
}

/* A BPF upatch with its name and the first bytes of policy labels. */
struct labels_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 insns[8];
	char name[UPATCH_NAME_MAX];
	__le32 labels[2];
	struct upatch_signed_section dir[2];
	struct upatch_signed_trailer trailer;
};

#define LABELS_DATA_OFF	offsetof(struct labels_fixture, name)

static void labels_load(struct labels_fixture *f, __u32 magic, __u32 version)
{
	memset(f, 0, sizeof(*f));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_SIGNED_BPF);
	memcpy(f->header.name, "fix", sizeof("fix"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct labels_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.loader_insns_off =
		cpu_to_le32(offsetof(struct labels_fixture, insns));
	f->header.loader_insns_len = cpu_to_le32(sizeof(f->insns));
	f->header.data_off = cpu_to_le32(LABELS_DATA_OFF);
	f->header.data_len = cpu_to_le32(sizeof(*f) - LABELS_DATA_OFF);
	memcpy(f->name, "fix", sizeof("fix"));
	f->labels[0] = cpu_to_le32(magic);
	f->labels[1] = cpu_to_le32(version);
	f->dir[0].tag = cpu_to_le32(UPATCH_SECTION_NAME);
	f->dir[0].len = cpu_to_le32(sizeof(f->name));
	f->dir[1].tag = cpu_to_le32(UPATCH_SECTION_POLICY_LABELS);
	f->dir[1].off = cpu_to_le32(sizeof(f->name));
	f->dir[1].len = cpu_to_le32(sizeof(f->labels));
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off =
		cpu_to_le32(offsetof(struct labels_fixture, dir) -
			    LABELS_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(2);
}

static void refused_labels_version(__u32 magic, __u32 version, __u32 want)
{
	struct labels_fixture f;
	struct upatch u;

	labels_load(&f, magic, version);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(!upatch_signed_name(&u));
	EXPECT_EQ(upatch_refused_policy_labels_version(&u), want);
	upatch_close(&u);
}

static void refused_labels_keep_only_their_version(void)
{
	refused_labels_version(UPATCH_POLICY_LABELS_MAGIC, 1, 1);
	refused_labels_version(UPATCH_POLICY_LABELS_MAGIC, 3, 3);
	refused_labels_version(UPATCH_POLICY_LABELS_MAGIC,
			       UPATCH_POLICY_LABELS_VERSION, 0);
	refused_labels_version(UPATCH_POLICY_LABELS_MAGIC + 1, 1, 0);
}

static void attach_kinds_have_the_names_upatch_get_prints(void)
{
	EXPECT_STREQ(upatch_attach_kind_name(UPATCH_ATTACH_RAW_TRACEPOINT),
		     "raw_tracepoint");
	EXPECT_STREQ(upatch_attach_kind_name(UPATCH_ATTACH_KPROBE_MULTI),
		     "kprobe.multi");
	EXPECT_STREQ(upatch_attach_kind_name(UPATCH_ATTACH_URETPROBE),
		     "uretprobe");
	EXPECT_STREQ(upatch_attach_kind_name(UPATCH_ATTACH_TCX_INGRESS),
		     "tcx/ingress");
	EXPECT_STREQ(upatch_attach_kind_name(UPATCH_ATTACH_TCX_EGRESS),
		     "tcx/egress");
	EXPECT_STREQ(upatch_attach_kind_name(UPATCH_ATTACH_FENTRY), "fentry");
	EXPECT_STREQ(upatch_attach_kind_name(UPATCH_ATTACH_FEXIT), "fexit");
	EXPECT_STREQ(upatch_attach_kind_name(UPATCH_ATTACH_LSM), "lsm");
	EXPECT_STREQ(upatch_attach_kind_name(UPATCH_ATTACH_TP_BTF), "tp_btf");
	EXPECT_STREQ(upatch_attach_kind_name(UPATCH_ATTACH_TP_BTF + 1),
		     "unknown");
}

static const struct unit_case cases[] = {
	UNIT_CASE(prog_specs_take_the_signed_counts),
	UNIT_CASE(prog_specs_refuse_another_header_count),
	UNIT_CASE(btf_hooks_carry_their_name),
	UNIT_CASE(btf_hooks_refuse_no_name_and_an_offset),
	UNIT_CASE(btf_hooks_name_a_module_where_one_is_looked_up),
	UNIT_CASE(earlier_kind_numbers_still_parse),
	UNIT_CASE(earlier_btf_hooks_name_none),
	UNIT_CASE(kprobe_multi_names_are_parsed_in_order),
	UNIT_CASE(kprobe_multi_refuses_a_malformed_list),
	UNIT_CASE(kprobe_multi_block_is_exact),
	UNIT_CASE(usdt_specs_and_sites_are_parsed),
	UNIT_CASE(usdt_block_is_exact),
	UNIT_CASE(usdt_block_refuses_what_it_does_not_know),
	UNIT_CASE(usdt_scaled_index_is_x86_alone),
	UNIT_CASE(usdt_block_belongs_to_usdt_programs),
	UNIT_CASE(policy_path_takes_a_wildcard_in_its_last_component),
	UNIT_CASE(policy_path_ends_within_its_field_and_its_limit),
	UNIT_CASE(policy_path_pattern_is_the_last_component_with_a_wildcard),
	UNIT_CASE(kprobe_sym_is_one_plain_name),
	UNIT_CASE(header_name_is_terminated),
	UNIT_CASE(prog_name_is_what_the_kernel_takes),
	UNIT_CASE(name_signed_is_the_header_name),
	UNIT_CASE(member_is_a_name_and_a_payload),
	UNIT_CASE(name_fits_its_pin_directory),
	UNIT_CASE(xdp_classes_come_from_xdp_programs_alone),
	UNIT_CASE(device_masks_are_signed_and_bounded),
	UNIT_CASE(xdp_programs_select_disjoint_classes),
	UNIT_CASE(tcx_programs_may_share_classes),
	UNIT_CASE(a_mark_makes_a_load_confidential),
	UNIT_CASE(a_mark_of_another_shape_leaves_no_sections),
	UNIT_CASE(a_config_is_not_confidential),
	UNIT_CASE(a_mark_makes_a_load_an_observer),
	UNIT_CASE(an_observer_of_another_shape_leaves_no_sections),
	UNIT_CASE(a_config_is_no_observer),
	UNIT_CASE(java_load_opens_with_its_jar),
	UNIT_CASE(java_header_needs_the_signed_type),
	UNIT_CASE(java_header_carries_no_loader),
	UNIT_CASE(one_signature_keeps_its_sections_in_one_split),
	UNIT_CASE(config_binding_names_a_upatch_and_a_pinned_map),
	UNIT_CASE(config_section_names_its_own_map_and_no_program),
	UNIT_CASE(configs_go_last_to_load_and_first_to_unload),
	UNIT_CASE(refused_labels_keep_only_their_version),
	UNIT_CASE(attach_kinds_have_the_names_upatch_get_prints),
	{}
};

UNIT_SUITE(upatch, cases);

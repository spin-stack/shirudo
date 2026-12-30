// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "../../builtin-upatch.c"

#include <sys/mman.h>

#include "unit.h"
#include "upatch_link_test.h"

/* The answer about every link while it is set, in the kernel's place. */
static const struct bpf_link_info *told;

int __wrap_bpf_link_get_info_by_fd(int fd, struct bpf_link_info *info,
				   __u32 *len)
{
	if (!told)
		return __real_bpf_link_get_info_by_fd(fd, info, len);
	*info = *told;
	return 0;
}

/* The hook of every tracing link while it is set, or what it fails with. */
static const char *told_hook;
static int told_hook_ret;

int __wrap_upatch_tracing_link_hook(const struct bpf_link_info *link,
				    char *out, size_t cap)
{
	if (!told_hook)
		return __real_upatch_tracing_link_hook(link, out, cap);
	if (told_hook_ret)
		return told_hook_ret;
	return strscpy(out, told_hook, cap) < 0 ? -E2BIG : 0;
}

static int kprobe_multi_prog_or_skip(void)
{
	static const struct bpf_insn return_0[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	LIBBPF_OPTS(bpf_prog_load_opts, opts,
		    .expected_attach_type = BPF_TRACE_KPROBE_MULTI);
	int fd;

	if (geteuid())
		unit_skip("needs root to attach a program");
	fd = bpf_prog_load(BPF_PROG_TYPE_KPROBE, "unit_multi", "GPL",
			   return_0, ARRAY_SIZE(return_0), &opts);
	if (fd < 0)
		unit_skip("the kernel loads no kprobe multi program");
	return fd;
}

static void a_kprobe_multi_link_is_where_its_names_say(void)
{
	const char *vfs_read = "vfs_read", *no_function = "shirudo_unit_no_such_func";
	struct prog_spec spec = {
		.kind = UPATCH_ATTACH_KPROBE_MULTI,
		.kprobe_syms = &vfs_read,
		.nr_kprobe_syms = 1,
	};
	int prog_fd = kprobe_multi_prog_or_skip(), link_fd;

	link_fd = prog_attach_for_spec(prog_fd, &spec);
	if (link_fd < 0)
		unit_skip("the kernel attaches no kprobe multi program");
	EXPECT_EQ(link_matches_spec(link_fd, &spec, 0), 0);
	spec.kprobe_syms = &no_function;
	EXPECT_EQ(link_matches_spec(link_fd, &spec, 0), -EXDEV);
	spec.kprobe_syms = &vfs_read;
	spec.kind = UPATCH_ATTACH_KRETPROBE_MULTI;
	EXPECT_EQ(link_matches_spec(link_fd, &spec, 0), -EXDEV);
	close(link_fd);
	close(prog_fd);
}

static struct bpf_link_info tracing_link(__u32 attach_type)
{
	struct bpf_link_info info = { .type = BPF_LINK_TYPE_TRACING };

	info.tracing.attach_type = attach_type;
	return info;
}

/* What link_matches_spec() answers for a link of which the kernel says info. */
static int told_matches(const struct bpf_link_info *info, __u32 kind)
{
	struct prog_spec spec = { .kind = kind };
	int ret;

	told = info;
	ret = link_matches_spec(-1, &spec, 0);
	told = NULL;
	return ret;
}

static void an_entry_without_a_name_has_the_links_that_lacked_one(void)
{
	static const __u32 lacked[] = {
		BPF_TRACE_FENTRY, BPF_TRACE_FEXIT, BPF_LSM_MAC,
	};
	static const __u32 named[] = {
		BPF_MODIFY_RETURN, BPF_TRACE_ITER, BPF_TRACE_FSESSION,
	};
	struct bpf_link_info info = { .type = BPF_LINK_TYPE_RAW_TRACEPOINT };
	size_t i;

	EXPECT_EQ(told_matches(&info, UPATCH_ATTACH_RAW_TRACEPOINT), 0);
	for (i = 0; i < ARRAY_SIZE(lacked); i++) {
		info = tracing_link(lacked[i]);
		EXPECT_EQ(told_matches(&info, UPATCH_ATTACH_RAW_TRACEPOINT), 0);
	}
	for (i = 0; i < ARRAY_SIZE(named); i++) {
		info = tracing_link(named[i]);
		EXPECT_EQ(told_matches(&info, UPATCH_ATTACH_RAW_TRACEPOINT),
			  -EXDEV);
	}
	info = (struct bpf_link_info){ .type = BPF_LINK_TYPE_KPROBE_MULTI };
	EXPECT_EQ(told_matches(&info, UPATCH_ATTACH_RAW_TRACEPOINT), -EXDEV);
}

/* Not by its attach type alone: the link's program is none that loads. */
static void an_fmod_ret_link_has_a_name(void)
{
	struct bpf_link_info info = tracing_link(BPF_MODIFY_RETURN);

	EXPECT_NE(told_matches(&info, UPATCH_ATTACH_FMOD_RET), 0);
}

/*
 * What link_matches_spec() answers for an fentry program signed for target
 * where the kernel says hook, or hook's lookup fails with hook_ret. log has
 * what it wrote.
 */
static int hook_matches(const char *target, const char *hook, int hook_ret,
			char *log, size_t cap)
{
	struct bpf_link_info info = tracing_link(BPF_TRACE_FENTRY);
	struct prog_spec spec = { .kind = UPATCH_ATTACH_FENTRY };
	int capture, saved, ret;

	memset(log, 0, cap);
	ASSERT_TRUE(strscpy(spec.target, target, sizeof(spec.target)) >= 0);
	capture = memfd_create("link-log", MFD_CLOEXEC);
	saved = dup(STDERR_FILENO);
	ASSERT_TRUE(capture >= 0 && saved >= 0);
	ASSERT_EQ(dup2(capture, STDERR_FILENO), STDERR_FILENO);
	told = &info;
	told_hook = hook;
	told_hook_ret = hook_ret;
	ret = link_matches_spec(-1, &spec, 0);
	told = NULL;
	told_hook = NULL;
	ASSERT_EQ(dup2(saved, STDERR_FILENO), STDERR_FILENO);
	ASSERT_TRUE(pread(capture, log, cap - 1, 0) >= 0);
	close(saved);
	close(capture);
	return ret;
}

static void a_link_is_at_the_hook_that_was_signed(void)
{
	char log[512];

	EXPECT_EQ(hook_matches("vfs_read", "vfs_read", 0, log, sizeof(log)), 0);
	EXPECT_STREQ(log, "");
	EXPECT_EQ(hook_matches("veth:veth_open", "veth:veth_open", 0, log,
			       sizeof(log)), 0);
	EXPECT_STREQ(log, "");
	EXPECT_EQ(hook_matches("veth_open", "veth:veth_open", 0, log,
			       sizeof(log)), -EXDEV);
	EXPECT_TRUE(str_contains(log, "fentry veth_open is linked at veth:veth_open"));
	EXPECT_EQ(hook_matches("veth:veth_open", "veth_open", 0, log,
			       sizeof(log)), -EXDEV);
	EXPECT_EQ(hook_matches("veth:veth_open", "veth:veth_open_", 0, log,
			       sizeof(log)), -EXDEV);
	EXPECT_EQ(hook_matches("veth:veth_open", "vxlan:veth_open", 0, log,
			       sizeof(log)), -EXDEV);
}

static void a_hook_with_no_name_is_told_and_refused(void)
{
	static const int nameless[] = { -E2BIG, -EXDEV };
	char log[512];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(nameless); i++) {
		EXPECT_EQ(hook_matches("vfs_read", "", nameless[i], log,
				       sizeof(log)), -EXDEV);
		EXPECT_TRUE(str_contains(log, "fentry vfs_read is linked at a "
					      "function that shirudo cannot name"));
	}
	/* The kernel did not answer: no hook that the log could name. */
	EXPECT_EQ(hook_matches("vfs_read", "", -EPERM, log, sizeof(log)), -EPERM);
	EXPECT_STREQ(log, "");
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_kprobe_multi_link_is_where_its_names_say),
	UNIT_CASE(an_entry_without_a_name_has_the_links_that_lacked_one),
	UNIT_CASE(an_fmod_ret_link_has_a_name),
	UNIT_CASE(a_link_is_at_the_hook_that_was_signed),
	UNIT_CASE(a_hook_with_no_name_is_told_and_refused),
	{}
};

UNIT_SUITE(upatch_link, cases);

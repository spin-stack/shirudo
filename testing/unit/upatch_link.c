// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "../../builtin-upatch.c"

#include "unit.h"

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

static const struct unit_case cases[] = {
	UNIT_CASE(a_kprobe_multi_link_is_where_its_names_say),
	{}
};

UNIT_SUITE(upatch_link, cases);

// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <limits.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/btf.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "kallsyms.h"
#include "kernel_btf.h"
#include "paths.h"
#include "unit.h"
#include "upatch_resolve.h"

static int never_called(__u32 index, const char *pin,
			const struct bpf_link_info *info, void *ctx)
{
	(*(int *)ctx)++;
	return 0;
}

static void links_of_an_absent_upatch_are_not_read(void)
{
	int calls = 0;

	EXPECT_EQ(upatch_each_link_info("shirudo-unit-no-such-upatch",
					never_called, &calls), -ENOENT);
	EXPECT_EQ(calls, 0);
}

static struct bpf_link_info tracing_link(__u32 attach_type)
{
	struct bpf_link_info info = {
		.type = BPF_LINK_TYPE_TRACING,
		.tracing.attach_type = attach_type,
	};

	return info;
}

static struct bpf_link_info perf_link(__u32 perf_type)
{
	struct bpf_link_info info = {
		.type = BPF_LINK_TYPE_PERF_EVENT,
		.perf_event.type = perf_type,
	};

	return info;
}

static void the_kinds_the_kernel_counts_skipped_runs_of_count(void)
{
	struct bpf_link_info info = { .type = BPF_LINK_TYPE_KPROBE_MULTI };

	EXPECT_TRUE(upatch_link_counts_misses(&info));
	info = perf_link(BPF_PERF_EVENT_KPROBE);
	EXPECT_TRUE(upatch_link_counts_misses(&info));
	info = perf_link(BPF_PERF_EVENT_KRETPROBE);
	EXPECT_TRUE(upatch_link_counts_misses(&info));
	info = tracing_link(BPF_TRACE_FENTRY);
	EXPECT_TRUE(upatch_link_counts_misses(&info));
	info = tracing_link(BPF_TRACE_FEXIT);
	EXPECT_TRUE(upatch_link_counts_misses(&info));
	info = tracing_link(BPF_MODIFY_RETURN);
	EXPECT_TRUE(upatch_link_counts_misses(&info));
	info = (struct bpf_link_info){ .type = BPF_LINK_TYPE_RAW_TRACEPOINT };
	EXPECT_TRUE(upatch_link_counts_misses(&info));
}

static void the_kinds_it_never_skips_or_never_counts_do_not(void)
{
	static const __u32 types[] = {
		BPF_LINK_TYPE_UPROBE_MULTI, BPF_LINK_TYPE_XDP,
		BPF_LINK_TYPE_CGROUP, BPF_LINK_TYPE_NETFILTER,
	};
	struct bpf_link_info info = tracing_link(BPF_LSM_MAC);
	size_t i;

	EXPECT_FALSE(upatch_link_counts_misses(&info));
	info = perf_link(BPF_PERF_EVENT_UPROBE);
	EXPECT_FALSE(upatch_link_counts_misses(&info));
	info = perf_link(BPF_PERF_EVENT_URETPROBE);
	EXPECT_FALSE(upatch_link_counts_misses(&info));
	for (i = 0; i < ARRAY_SIZE(types); i++) {
		info = (struct bpf_link_info){ .type = types[i] };
		EXPECT_FALSE(upatch_link_counts_misses(&info));
	}
}

static void a_kprobe_link_adds_what_it_counts_itself(void)
{
	struct bpf_link_info info = {
		.type = BPF_LINK_TYPE_KPROBE_MULTI,
		.kprobe_multi.missed = 7,
	};

	EXPECT_UEQ(upatch_link_missed(&info), 7);
	info = perf_link(BPF_PERF_EVENT_KRETPROBE);
	info.perf_event.kprobe.missed = 3;
	EXPECT_UEQ(upatch_link_missed(&info), 3);
	info = tracing_link(BPF_TRACE_FENTRY);
	EXPECT_UEQ(upatch_link_missed(&info), 0);
	/* The union's kprobe member is not a uprobe's count. */
	info = perf_link(BPF_PERF_EVENT_UPROBE);
	info.perf_event.kprobe.missed = 5;
	EXPECT_UEQ(upatch_link_missed(&info), 0);
}

static void a_tracing_link_names_the_kind_of_its_program(void)
{
	struct bpf_link_info info = tracing_link(BPF_TRACE_FENTRY);

	EXPECT_STREQ(upatch_tracing_link_kind(&info), "fentry");
	info = tracing_link(BPF_TRACE_FEXIT);
	EXPECT_STREQ(upatch_tracing_link_kind(&info), "fexit");
	info = tracing_link(BPF_MODIFY_RETURN);
	EXPECT_STREQ(upatch_tracing_link_kind(&info), "fmod_ret");
	info = tracing_link(BPF_LSM_MAC);
	EXPECT_STREQ(upatch_tracing_link_kind(&info), "lsm");

	info = perf_link(BPF_PERF_EVENT_KPROBE);
	EXPECT_TRUE(!upatch_tracing_link_kind(&info));
	info = (struct bpf_link_info){ .type = BPF_LINK_TYPE_RAW_TRACEPOINT };
	EXPECT_TRUE(!upatch_tracing_link_kind(&info));
}

/* Refused before the kernel is asked. */
static void only_a_tracing_link_has_a_btf_hook(void)
{
	struct bpf_link_info info = perf_link(BPF_PERF_EVENT_KPROBE);
	char hook[16] = "unchanged";

	EXPECT_EQ(upatch_tracing_link_hook(&info, hook, sizeof(hook)), -EXDEV);
	info = (struct bpf_link_info){ .type = BPF_LINK_TYPE_RAW_TRACEPOINT };
	EXPECT_EQ(upatch_tracing_link_hook(&info, hook, sizeof(hook)), -EXDEV);
	EXPECT_STREQ(hook, "unchanged");
}

static __u32 add_func(struct btf *btf, const char *name)
{
	int proto = btf__add_func_proto(btf, 0);
	int func = btf__add_func(btf, name, BTF_FUNC_STATIC, proto);

	ASSERT_TRUE(proto > 0 && func > 0);
	return (__u32)func;
}

/* The kernel's own lookup of "lookup" ends in its BTF, before a module's. */
static void a_name_two_functions_have_is_the_kernels(void)
{
	struct btf *kernel = btf__new_empty(), *module;
	__u32 in_kernel, in_module;
	char hook[16] = "unchanged";

	ASSERT_TRUE(kernel);
	in_kernel = add_func(kernel, "lookup");
	module = btf__new_empty_split(kernel);
	ASSERT_TRUE(module);
	in_module = add_func(module, "lookup");

	EXPECT_EQ(upatch_btf_hook_name(module, "mod", in_module, false, hook,
				       sizeof(hook)), -EXDEV);
	EXPECT_STREQ(hook, "unchanged");
	EXPECT_EQ(upatch_btf_hook_name(kernel, NULL, in_kernel, false, hook,
				       sizeof(hook)), 0);
	EXPECT_STREQ(hook, "lookup");
	btf__free(module);
	btf__free(kernel);
}

/* So a bare name never is a module's: the running kernel has vfs_read(). */
static void a_modules_function_has_its_module_in_its_name(void)
{
	struct btf *kernel = btf__new_empty(), *module;
	__u32 left_out, module_only;
	char hook[16];

	ASSERT_TRUE(kernel);
	module = btf__new_empty_split(kernel);
	ASSERT_TRUE(module);
	left_out = add_func(module, "vfs_read");
	module_only = add_func(module, "lookup");

	EXPECT_EQ(upatch_btf_hook_name(module, "mod", left_out, false, hook,
				       sizeof(hook)), 0);
	EXPECT_STREQ(hook, "mod:vfs_read");
	EXPECT_EQ(upatch_btf_hook_name(module, "mod", module_only, false, hook,
				       sizeof(hook)), 0);
	EXPECT_STREQ(hook, "mod:lookup");
	EXPECT_EQ(upatch_btf_hook_name(module, "mod", module_only, false, hook,
				       sizeof("mod:lookup") - 1), -E2BIG);
	btf__free(module);
	btf__free(kernel);
}

static const struct bpf_insn return_0[] = {
	{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0 },
	{ .code = BPF_JMP | BPF_EXIT },
};

static const struct btf *kernel_btf_or_skip(__u32 *id)
{
	const struct btf *btf;

	if (kernel_btf_vmlinux(&btf, id))
		unit_skip("needs root to read the kernel's BTF");
	return btf;
}

/* target_fd is a BTF object of the kernel's or a program. */
static int fentry_load(int target_fd, __u32 func_id)
{
	LIBBPF_OPTS(bpf_prog_load_opts, opts,
		    .expected_attach_type = BPF_TRACE_FENTRY,
		    .attach_btf_obj_fd = (__u32)target_fd,
		    .attach_btf_id = func_id);

	return bpf_prog_load(BPF_PROG_TYPE_TRACING, "unit_fentry", "GPL",
			     return_0, ARRAY_SIZE(return_0), &opts);
}

/* Attaches to func_id of the BTF object, and reads back the link. */
static int fentry_link(__u32 btf_id, __u32 func_id, struct bpf_link_info *info)
{
	__u32 len = sizeof(*info);
	int btf_fd, prog_fd, link_fd;

	btf_fd = bpf_btf_get_fd_by_id(btf_id);
	if (btf_fd < 0)
		return -1;
	prog_fd = fentry_load(btf_fd, func_id);
	close(btf_fd);
	if (prog_fd < 0)
		return -1;
	link_fd = bpf_link_create(prog_fd, 0, BPF_TRACE_FENTRY, NULL);
	close(prog_fd);
	if (link_fd < 0)
		return -1;
	ASSERT_EQ(bpf_link_get_info_by_fd(link_fd, info, &len), 0);
	return link_fd;
}

static void a_function_of_the_kernel_is_named(void)
{
	struct bpf_link_info info = {};
	const struct btf *btf;
	char hook[32];
	__u32 id = 0;
	int func, fd;

	btf = kernel_btf_or_skip(&id);
	func = btf__find_by_name_kind(btf, "bpf_fentry_test1", BTF_KIND_FUNC);
	if (func < 0)
		unit_skip("the kernel has no bpf_fentry_test1()");
	fd = fentry_link(id, (__u32)func, &info);
	if (fd < 0)
		unit_skip("the kernel attaches no fentry program");
	EXPECT_EQ(upatch_tracing_link_hook(&info, hook, sizeof(hook)), 0);
	EXPECT_STREQ(hook, "bpf_fentry_test1");
	EXPECT_EQ(upatch_tracing_link_hook(&info, hook, 4), -E2BIG);
	/* A link that names another target than its program does. */
	info.tracing.target_btf_id++;
	EXPECT_EQ(upatch_tracing_link_hook(&info, hook, sizeof(hook)), -EXDEV);
	info.tracing.target_btf_id--;
	info.tracing.target_obj_id++;
	EXPECT_EQ(upatch_tracing_link_hook(&info, hook, sizeof(hook)), -EXDEV);
	close(fd);
}

static bool has_func(const struct btf *btf, const char *name)
{
	return btf__find_by_name_kind(btf, name, BTF_KIND_FUNC) > 0;
}

static bool has_symbol(const char *name)
{
	int ret = kallsyms_count(&name, 1);

	ASSERT_TRUE(ret >= 0);
	return ret;
}

/*
 * The first function of the module that takes a program, NULL without one:
 * with shared of those whose name the kernel's BTF has too, else of those
 * whose name the kernel does not have.
 */
static const char *module_link(__u32 id, const struct btf *vmlinux,
			       bool shared, struct btf **module, int *link_fd,
			       struct bpf_link_info *info)
{
	const struct btf_type *t;
	const char *name;
	__u32 i;

	*module = btf__load_from_kernel_by_id_split(id, (struct btf *)vmlinux);
	if (!*module)
		return NULL;
	for (i = btf__type_cnt(vmlinux); i < btf__type_cnt(*module); i++) {
		t = btf__type_by_id(*module, i);
		if (!btf_is_func(t))
			continue;
		name = btf__name_by_offset(*module, t->name_off);
		if (has_func(vmlinux, name) != shared)
			continue;
		*link_fd = fentry_link(id, i, info);
		if (*link_fd < 0)
			continue;
		if (shared || !has_symbol(name))
			return name;
		close(*link_fd);
	}
	btf__free(*module);
	return NULL;
}

/* The module the BTF object is of into name; false for another object. */
static bool is_module(__u32 id, __u32 vmlinux_id, char *name, __u32 cap)
{
	struct bpf_btf_info info = { .name = ptr_to_u64(name), .name_len = cap };
	__u32 len = sizeof(info);
	int fd, ret;

	fd = bpf_btf_get_fd_by_id(id);
	if (fd < 0)
		return false;
	ret = bpf_btf_get_info_by_fd(fd, &info, &len);
	close(fd);
	return !ret && info.kernel_btf && id != vmlinux_id;
}

/* module_link() in the first module that has such a function. */
static const char *any_module_link(bool shared, struct btf **module,
				   int *link_fd, struct bpf_link_info *info)
{
	const struct btf *vmlinux;
	__u32 id = 0, vmlinux_id;
	const char *name = NULL;
	char of[64];

	vmlinux = kernel_btf_or_skip(&vmlinux_id);
	while (!name && !bpf_btf_get_next_id(id, &id)) {
		if (is_module(id, vmlinux_id, of, sizeof(of)))
			name = module_link(id, vmlinux, shared, module, link_fd,
					   info);
	}
	if (name)
		EXPECT_UEQ(info->tracing.target_obj_id, id);
	return name;
}

static void a_function_of_a_module_is_named(void)
{
	struct bpf_link_info info = {};
	char hook[256], want[256], of[64];
	struct btf *module;
	const char *name;
	int fd = -1;

	name = any_module_link(false, &module, &fd, &info);
	if (!name)
		unit_skip("no module here has a function to attach to");
	ASSERT_TRUE(is_module(info.tracing.target_obj_id, 0, of, sizeof(of)));
	ASSERT_TRUE(strsprintf(want, sizeof(want), "%s:%s", of, name) > 0);
	EXPECT_EQ(upatch_tracing_link_hook(&info, hook, sizeof(hook)), 0);
	EXPECT_STREQ(hook, want);
	close(fd);
	btf__free(module);
}

static void a_modules_function_does_not_pass_for_the_kernels(void)
{
	struct bpf_link_info info = {};
	struct btf *module;
	const char *name;
	char hook[256];
	int fd = -1;

	name = any_module_link(true, &module, &fd, &info);
	if (!name)
		unit_skip("no module here shares a function's name with the kernel");
	EXPECT_EQ(upatch_tracing_link_hook(&info, hook, sizeof(hook)), -EXDEV);
	close(fd);
	btf__free(module);
}

static int kprobe_multi_link(const char *const *syms, __u32 nr)
{
	LIBBPF_OPTS(bpf_prog_load_opts, load,
		    .expected_attach_type = BPF_TRACE_KPROBE_MULTI);
	LIBBPF_OPTS(bpf_link_create_opts, link,
		    .kprobe_multi.syms = (const char **)syms,
		    .kprobe_multi.cnt = nr);
	int prog_fd, link_fd;

	prog_fd = bpf_prog_load(BPF_PROG_TYPE_KPROBE, "unit_multi", "GPL",
				return_0, ARRAY_SIZE(return_0), &load);
	if (prog_fd < 0)
		return -1;
	link_fd = bpf_link_create(prog_fd, 0, BPF_TRACE_KPROBE_MULTI, &link);
	close(prog_fd);
	return link_fd;
}

static int kprobe_multi_link_or_skip(const char *const *syms, __u32 nr)
{
	int fd;

	if (geteuid())
		unit_skip("needs root to attach a program");
	fd = kprobe_multi_link(syms, nr);
	if (fd < 0)
		unit_skip("the kernel attaches no kprobe multi program");
	return fd;
}

static void a_kprobe_multi_link_is_at_the_kernels_functions(void)
{
	static const char *const syms[] = { "vfs_read", "vfs_write" };
	static const char *const one_is_a_modules[] = { "shirudo_unit_no_such_func", "vfs_read" };
	int fd = kprobe_multi_link_or_skip(syms, ARRAY_SIZE(syms));

	EXPECT_EQ(upatch_kprobe_multi_check(fd, syms, ARRAY_SIZE(syms)), 0);
	EXPECT_EQ(upatch_kprobe_multi_check(fd, one_is_a_modules,
					    ARRAY_SIZE(one_is_a_modules)), -EXDEV);
	EXPECT_EQ(upatch_kprobe_multi_check(fd, syms, 1), -EINVAL);
	close(fd);
}

/* As a load with kernel.kptr_restrict at 2 is. */
static void hide_addresses(int kprobe_multi_fd)
{
	struct __user_cap_header_struct header = {
		.version = _LINUX_CAPABILITY_VERSION_3,
	};
	struct __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3] = {};
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);
	__u64 addr = 1;

	ASSERT_EQ(syscall(SYS_capget, &header, caps), 0);
	caps[CAP_TO_INDEX(CAP_SYSLOG)].effective &= ~CAP_TO_MASK(CAP_SYSLOG);
	ASSERT_EQ(syscall(SYS_capset, &header, caps), 0);
	info.kprobe_multi.addrs = ptr_to_u64(&addr);
	info.kprobe_multi.count = 1;
	ASSERT_EQ(bpf_link_get_info_by_fd(kprobe_multi_fd, &info, &len), 0);
	if (addr)
		unit_skip("anyone may read kernel addresses here");
}

static void a_kprobe_multi_link_at_a_modules_function_is_told_without_addresses(void)
{
	static const char *const kernels = "vfs_read";
	struct bpf_link_info info = {};
	struct btf *module;
	const char *name;
	int fd = -1;

	name = any_module_link(false, &module, &fd, &info);
	if (!name)
		unit_skip("no module here has a function to attach to");
	close(fd);
	fd = kprobe_multi_link_or_skip(&name, 1);
	hide_addresses(fd);
	EXPECT_EQ(upatch_kprobe_multi_check(fd, &name, 1), 0);
	/* As where the module has the name of a function of the kernel's. */
	EXPECT_EQ(upatch_kprobe_multi_check(fd, &kernels, 1), -EXDEV);
	close(fd);
	fd = kprobe_multi_link(&kernels, 1);
	ASSERT_TRUE(fd >= 0);
	EXPECT_EQ(upatch_kprobe_multi_check(fd, &kernels, 1), 0);
	close(fd);
	btf__free(module);
}

/* A program with a BTF object of its own, where func_id is its function. */
static int described_prog(__u32 func_id)
{
	LIBBPF_OPTS(bpf_prog_load_opts, opts,
		    .func_info_rec_size = sizeof(struct bpf_func_info),
		    .func_info_cnt = 1);
	struct bpf_func_info func_info = { .type_id = func_id };
	struct btf *btf = btf__new_empty();
	int proto, fd;

	ASSERT_TRUE(btf);
	ASSERT_EQ(btf__add_int(btf, "int", 4, BTF_INT_SIGNED), 1);
	while (btf__type_cnt(btf) < func_id - 1)
		ASSERT_TRUE(btf__add_ptr(btf, 1) > 0);
	proto = btf__add_func_proto(btf, 1);
	ASSERT_EQ(btf__add_func(btf, "unit_target", BTF_FUNC_GLOBAL, proto),
		  func_id);
	if (btf__load_into_kernel(btf))
		unit_skip("the kernel takes no BTF");
	opts.prog_btf_fd = (__u32)btf__fd(btf);
	opts.func_info = &func_info;
	fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, "unit_target", "GPL",
			   return_0, ARRAY_SIZE(return_0), &opts);
	btf__free(btf);
	return fd;
}

/*
 * The kernel reports the BTF of the program an fentry program is loaded
 * for until it is attached, so the link is made up: its IDs agree with
 * the program's, and its function's ID is one of the kernel's own.
 */
static void a_function_of_a_program_has_no_hook(void)
{
	struct bpf_link_info info = tracing_link(BPF_TRACE_FENTRY);
	struct bpf_prog_info prog = {};
	__u32 len = sizeof(prog);
	char hook[32] = "unchanged";
	int target_fd, fd, func;

	func = btf__find_by_name_kind(kernel_btf_or_skip(NULL),
				      "bpf_fentry_test1", BTF_KIND_FUNC);
	if (func < 0)
		unit_skip("the kernel has no bpf_fentry_test1()");
	target_fd = described_prog((__u32)func);
	if (target_fd < 0)
		unit_skip("the kernel takes no program");
	fd = fentry_load(target_fd, (__u32)func);
	if (fd < 0)
		unit_skip("the kernel takes no fentry program");
	ASSERT_EQ(bpf_prog_get_info_by_fd(fd, &prog, &len), 0);
	ASSERT_TRUE(prog.attach_btf_obj_id);
	info.prog_id = prog.id;
	info.tracing.target_obj_id = prog.attach_btf_obj_id;
	info.tracing.target_btf_id = prog.attach_btf_id;
	EXPECT_EQ(upatch_tracing_link_hook(&info, hook, sizeof(hook)), -EXDEV);
	EXPECT_STREQ(hook, "unchanged");
	close(fd);
	close(target_fd);
}

/* A bpffs only this case sees, where shirudo pins its upatches. */
static void private_bpffs(void)
{
	if (unshare(CLONE_NEWNS))
		unit_skip("cannot make a mount namespace");
	ASSERT_EQ(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), 0);
	ASSERT_EQ(mount("tmpfs", "/run", "tmpfs", 0, NULL), 0);
	ASSERT_EQ(mkdir(RUN_DIR, 0700), 0);
	ASSERT_EQ(mkdir(BPFFS_DIR, 0700), 0);
	ASSERT_EQ(mount("bpf", BPFFS_DIR, "bpf", 0, NULL), 0);
	ASSERT_EQ(mkdir(BPFFS_UPATCHES_DIR, 0700), 0);
}

static void pin_upatch(const char *name, int link_fd)
{
	char path[PATH_MAX];

	ASSERT_EQ(upatch_pin_path(path, sizeof(path), name, NULL), 0);
	ASSERT_EQ(mkdir(path, 0700), 0);
	ASSERT_EQ(upatch_pin_path(path, sizeof(path), name, "link", NULL), 0);
	ASSERT_EQ(bpf_obj_pin(link_fd, path), 0);
}

/* The function of the program attached to has the type ID of the kernel's. */
static void only_a_function_of_the_kernel_is_a_location(void)
{
	int func, on_kernel, target, prog, on_program;
	char location[UPATCH_LOCATION_MAX];
	struct bpf_link_info info = {};
	const struct btf *vmlinux;
	__u32 id;

	vmlinux = kernel_btf_or_skip(&id);
	func = btf__find_by_name_kind(vmlinux, "bpf_fentry_test1",
				      BTF_KIND_FUNC);
	if (func < 0)
		unit_skip("the kernel has no bpf_fentry_test1()");
	on_kernel = fentry_link(id, (__u32)func, &info);
	if (on_kernel < 0)
		unit_skip("the kernel attaches no fentry program");
	target = described_prog((__u32)func);
	ASSERT_TRUE(target >= 0);
	prog = fentry_load(target, (__u32)func);
	ASSERT_TRUE(prog >= 0);
	on_program = bpf_link_create(prog, 0, BPF_TRACE_FENTRY, NULL);
	ASSERT_TRUE(on_program >= 0);
	private_bpffs();
	pin_upatch("on-kernel", on_kernel);
	pin_upatch("on-program", on_program);

	EXPECT_EQ(upatch_resolve_location(vmlinux, "on-kernel", location,
					  sizeof(location)), 0);
	EXPECT_STREQ(location, "fentry/bpf_fentry_test1");
	EXPECT_EQ(upatch_resolve_location(vmlinux, "on-program", location,
					  sizeof(location)), 0);
	EXPECT_STREQ(location, "fentry");
	close(on_program);
	close(prog);
	close(target);
	close(on_kernel);
}

static const struct unit_case cases[] = {
	UNIT_CASE(links_of_an_absent_upatch_are_not_read),
	UNIT_CASE(the_kinds_the_kernel_counts_skipped_runs_of_count),
	UNIT_CASE(the_kinds_it_never_skips_or_never_counts_do_not),
	UNIT_CASE(a_kprobe_link_adds_what_it_counts_itself),
	UNIT_CASE(a_tracing_link_names_the_kind_of_its_program),
	UNIT_CASE(only_a_tracing_link_has_a_btf_hook),
	UNIT_CASE(a_name_two_functions_have_is_the_kernels),
	UNIT_CASE(a_modules_function_has_its_module_in_its_name),
	UNIT_CASE(a_function_of_the_kernel_is_named),
	UNIT_CASE(a_function_of_a_module_is_named),
	UNIT_CASE(a_modules_function_does_not_pass_for_the_kernels),
	UNIT_CASE(a_kprobe_multi_link_is_at_the_kernels_functions),
	UNIT_CASE(a_kprobe_multi_link_at_a_modules_function_is_told_without_addresses),
	UNIT_CASE(a_function_of_a_program_has_no_hook),
	UNIT_CASE(only_a_function_of_the_kernel_is_a_location),
	{}
};

UNIT_SUITE(upatch_resolve, cases);

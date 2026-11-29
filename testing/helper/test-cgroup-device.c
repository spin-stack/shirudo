// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Loads unsigned cgroup device programs of the shapes a container runtime
 * emits, and of the shapes shirudo refuses, and attaches one, with the raw
 * bpf() syscall. Prints "loaded", "ok" or "errno=<n>".
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <linux/bpf.h>

#include <shirudo/misc.h>

#define LDX_W(dst, o)	{ .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = dst, \
			  .src_reg = BPF_REG_1, .off = o }
#define MOV32_REG(dst, src) { .code = BPF_ALU | BPF_MOV | BPF_X, \
			      .dst_reg = dst, .src_reg = src }
#define AND32_IMM(dst, k) { .code = BPF_ALU | BPF_AND | BPF_K, .dst_reg = dst, \
			    .imm = k }
#define JNE_REG(dst, src, o) { .code = BPF_JMP | BPF_JNE | BPF_X, \
			       .dst_reg = dst, .src_reg = src, .off = o }
#define JNE_IMM(dst, k, o) { .code = BPF_JMP | BPF_JNE | BPF_K, \
			     .dst_reg = dst, .imm = k, .off = o }
#define MOV64_IMM(dst, k) { .code = BPF_ALU64 | BPF_MOV | BPF_K, \
			    .dst_reg = dst, .imm = k }
#define EXIT_INSN	{ .code = BPF_JMP | BPF_EXIT }

/*
 * runc's filter for one rule: the access type and mode in r2 and r3, r1
 * reused as a scratch register once the context is read, as runc and
 * systemd both do. It allows /dev/null (1:3) and refuses the rest.
 */
static const struct bpf_insn runc_like[] = {
	LDX_W(BPF_REG_2, 0),
	AND32_IMM(BPF_REG_2, 0xffff),
	LDX_W(BPF_REG_3, 0),
	{ .code = BPF_ALU | BPF_RSH | BPF_K, .dst_reg = BPF_REG_3, .imm = 16 },
	LDX_W(BPF_REG_4, 4),
	LDX_W(BPF_REG_5, 8),
	JNE_IMM(BPF_REG_2, BPF_DEVCG_DEV_CHAR, 7),
	MOV32_REG(BPF_REG_1, BPF_REG_3),
	AND32_IMM(BPF_REG_1, BPF_DEVCG_ACC_READ | BPF_DEVCG_ACC_WRITE),
	JNE_REG(BPF_REG_1, BPF_REG_3, 4),
	JNE_IMM(BPF_REG_4, 1, 3),
	JNE_IMM(BPF_REG_5, 3, 2),
	MOV64_IMM(BPF_REG_0, 1),
	{ .code = BPF_JMP | BPF_JA, .off = 1 },
	MOV64_IMM(BPF_REG_0, 0),
	EXIT_INSN,
};

static const struct bpf_insn allow_all[] = { MOV64_IMM(BPF_REG_0, 1), EXIT_INSN };
static const struct bpf_insn deny_all[] = { MOV64_IMM(BPF_REG_0, 0), EXIT_INSN };

/* bpf_get_prandom_u32() decides: a helper call. */
static const struct bpf_insn helper_call[] = {
	{ .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_get_prandom_u32 },
	AND32_IMM(BPF_REG_0, 1),
	EXIT_INSN,
};

/* The verdict is a bit of the context's address. */
static const struct bpf_insn ctx_pointer[] = {
	MOV64_IMM(BPF_REG_0, 0),
	JNE_IMM(BPF_REG_1, 0, 1),
	MOV64_IMM(BPF_REG_0, 1),
	EXIT_INSN,
};

/* The verdict is a byte of the stack the program never wrote. */
static const struct bpf_insn stack_read[] = {
	{ .code = BPF_LDX | BPF_MEM | BPF_B, .dst_reg = BPF_REG_0,
	  .src_reg = BPF_REG_10, .off = -8 },
	AND32_IMM(BPF_REG_0, 1),
	EXIT_INSN,
};

/* A ld_imm64 of a map by fd, whatever the fd. */
static const struct bpf_insn map_load[] = {
	{ .code = BPF_LD | BPF_IMM | BPF_DW, .dst_reg = BPF_REG_2,
	  .src_reg = BPF_PSEUDO_MAP_FD, .imm = 0 },
	{ 0 },
	MOV64_IMM(BPF_REG_0, 1),
	EXIT_INSN,
};

/* A jump back: the scan reads paths in instruction order. */
static const struct bpf_insn back_jump[] = {
	MOV64_IMM(BPF_REG_0, 1),
	JNE_IMM(BPF_REG_0, 1, -2),
	EXIT_INSN,
};

struct shape {
	const char *name;
	const struct bpf_insn *insns;
	__u32 len;
	__u32 core_relo_cnt;
};

static const struct shape shapes[] = {
	{ "runc", runc_like, ARRAY_SIZE(runc_like), 0 },
	{ "allow", allow_all, ARRAY_SIZE(allow_all), 0 },
	{ "deny", deny_all, ARRAY_SIZE(deny_all), 0 },
	{ "helper", helper_call, ARRAY_SIZE(helper_call), 0 },
	{ "ctx-pointer", ctx_pointer, ARRAY_SIZE(ctx_pointer), 0 },
	{ "stack", stack_read, ARRAY_SIZE(stack_read), 0 },
	{ "map", map_load, ARRAY_SIZE(map_load), 0 },
	{ "back-jump", back_jump, ARRAY_SIZE(back_jump), 0 },
	{ "core-relo", allow_all, ARRAY_SIZE(allow_all), 1 },
};

static const struct shape *shape_of(const char *name)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(shapes); i++)
		if (!strcmp(shapes[i].name, name))
			return &shapes[i];
	return NULL;
}

static int prog_load(const struct shape *s)
{
	union bpf_attr attr = {};

	attr.prog_type = BPF_PROG_TYPE_CGROUP_DEVICE;
	attr.insn_cnt = s->len;
	attr.insns = ptr_to_u64(s->insns);
	attr.license = ptr_to_u64("GPL");
	/* fd 0 is a valid descriptor, so the count is what asks for CO-RE. */
	attr.core_relo_cnt = s->core_relo_cnt;
	attr.core_relo_rec_size = s->core_relo_cnt ? 16 : 0;
	return syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
}

static int prog_attach(int cmd, int cgroup, int prog, __u32 type)
{
	union bpf_attr attr = {};

	attr.target_fd = cgroup;
	attr.attach_bpf_fd = prog;
	attr.attach_type = type;
	if (cmd == BPF_PROG_ATTACH)
		attr.attach_flags = BPF_F_ALLOW_MULTI;
	return syscall(__NR_bpf, cmd, &attr, sizeof(attr));
}

static int report(int ret, const char *ok)
{
	if (ret < 0)
		printf("errno=%d\n", errno);
	else
		printf("%s\n", ok);
	return 0;
}

/* Minus the errno a child in cgroup gets opening /dev/null, or 0. */
static int open_in(const char *cgroup)
{
	char procs[4096];
	int status, fd;
	pid_t pid;

	if (snprintf(procs, sizeof(procs), "%s/cgroup.procs", cgroup) >=
	    (int)sizeof(procs))
		return -ENAMETOOLONG;
	pid = fork();
	if (pid < 0)
		return -errno;
	if (!pid) {
		fd = open(procs, O_WRONLY);
		if (fd < 0 || write(fd, "0", 1) != 1)
			_exit(100);
		close(fd);
		fd = open("/dev/null", O_RDONLY);
		_exit(fd < 0 ? errno : 0);
	}
	if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status))
		return -EINTR;
	return -WEXITSTATUS(status);
}

/*
 * enforce <cgroup> <shape>: attach the shape to the cgroup, open /dev/null
 * from a child in it, detach. Prints the child's errno, "errno=0" when it
 * opened.
 */
static int enforce(const char *cgroup, const struct shape *s)
{
	int cg, prog, err;

	cg = open(cgroup, O_RDONLY | O_DIRECTORY);
	if (cg < 0)
		return report(-1, "");
	prog = prog_load(s);
	if (prog < 0) {
		report(-1, "");
		goto out_cg;
	}
	if (prog_attach(BPF_PROG_ATTACH, cg, prog, BPF_CGROUP_DEVICE) < 0) {
		report(-1, "");
		goto out_prog;
	}
	err = open_in(cgroup);
	if (prog_attach(BPF_PROG_DETACH, cg, prog, BPF_CGROUP_DEVICE) < 0)
		report(-1, "");
	else
		printf("errno=%d\n", -err);
out_prog:
	close(prog);
out_cg:
	close(cg);
	return 0;
}

/* attach-as <cgroup> <attach_type>: a device program under another type. */
static int attach_as(const char *cgroup, __u32 type)
{
	int cg, prog;

	cg = open(cgroup, O_RDONLY | O_DIRECTORY);
	if (cg < 0)
		return report(-1, "");
	prog = prog_load(shape_of("allow"));
	if (prog < 0) {
		report(-1, "");
	} else {
		report(prog_attach(BPF_PROG_ATTACH, cg, prog, type), "ok");
		close(prog);
	}
	close(cg);
	return 0;
}

static int load(const struct shape *s)
{
	int fd = prog_load(s);

	report(fd, "loaded");
	if (fd >= 0)
		close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	const struct shape *s = argc >= 3 ? shape_of(argv[argc - 1]) : NULL;

	if (argc == 3 && s && !strcmp(argv[1], "load"))
		return load(s);
	if (argc == 4 && s && !strcmp(argv[1], "enforce"))
		return enforce(argv[2], s);
	if (argc == 3 && !strcmp(argv[1], "attach-egress"))
		return attach_as(argv[2], BPF_CGROUP_INET_EGRESS);
	fprintf(stderr, "usage: %s load <shape> | enforce <cgroup> <shape> | "
		"attach-egress <cgroup>\n", argv[0]);
	return 2;
}

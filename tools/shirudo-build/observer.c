// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The check of a upatch that says it only observes. The kernel takes a
 * hook program's answer from its return value, and lets it act through
 * helpers and kfuncs, so what is looked at is where each program
 * attaches, the constant it returns there and what it calls. What is not
 * on a list here is refused: a upatch refused by mistake is built without
 * the declaration and restored before the root is entered, as ever.
 */

#include <errno.h>
#include <string.h>

#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/upatch.h>

#include "observer.h"
#include "util/log.h"
#include "util/malloc.h"

/* Helpers that read, or write only to the program's own maps and stack. */
static const __u16 observer_helpers[] = {
	BPF_FUNC_map_lookup_elem, BPF_FUNC_map_update_elem,
	BPF_FUNC_map_delete_elem, BPF_FUNC_map_push_elem,
	BPF_FUNC_map_pop_elem, BPF_FUNC_map_peek_elem,
	BPF_FUNC_map_lookup_percpu_elem, BPF_FUNC_for_each_map_elem,
	BPF_FUNC_per_cpu_ptr, BPF_FUNC_this_cpu_ptr, BPF_FUNC_loop,
	BPF_FUNC_spin_lock, BPF_FUNC_spin_unlock,
	BPF_FUNC_probe_read, BPF_FUNC_probe_read_str,
	BPF_FUNC_probe_read_user, BPF_FUNC_probe_read_user_str,
	BPF_FUNC_probe_read_kernel, BPF_FUNC_probe_read_kernel_str,
	BPF_FUNC_copy_from_user, BPF_FUNC_copy_from_user_task,
	BPF_FUNC_ktime_get_ns, BPF_FUNC_ktime_get_boot_ns,
	BPF_FUNC_ktime_get_coarse_ns, BPF_FUNC_ktime_get_tai_ns,
	BPF_FUNC_jiffies64, BPF_FUNC_get_prandom_u32,
	BPF_FUNC_get_smp_processor_id, BPF_FUNC_get_numa_node_id,
	BPF_FUNC_get_current_pid_tgid, BPF_FUNC_get_ns_current_pid_tgid,
	BPF_FUNC_get_current_uid_gid, BPF_FUNC_get_current_comm,
	BPF_FUNC_get_current_task, BPF_FUNC_get_current_task_btf,
	BPF_FUNC_get_current_cgroup_id,
	BPF_FUNC_get_current_ancestor_cgroup_id, BPF_FUNC_task_pt_regs,
	BPF_FUNC_task_storage_get, BPF_FUNC_task_storage_delete,
	BPF_FUNC_sk_storage_get, BPF_FUNC_sk_storage_delete,
	BPF_FUNC_inode_storage_get, BPF_FUNC_inode_storage_delete,
	BPF_FUNC_cgrp_storage_get, BPF_FUNC_cgrp_storage_delete,
	BPF_FUNC_skb_load_bytes, BPF_FUNC_skb_load_bytes_relative,
	BPF_FUNC_skb_cgroup_id, BPF_FUNC_skb_ancestor_cgroup_id,
	BPF_FUNC_sk_cgroup_id, BPF_FUNC_sk_ancestor_cgroup_id,
	BPF_FUNC_get_socket_cookie, BPF_FUNC_get_socket_uid,
	BPF_FUNC_get_netns_cookie, BPF_FUNC_sock_from_file,
	BPF_FUNC_get_stackid, BPF_FUNC_get_stack, BPF_FUNC_get_task_stack,
	BPF_FUNC_get_func_ip, BPF_FUNC_get_func_arg,
	BPF_FUNC_get_func_ret, BPF_FUNC_get_func_arg_cnt,
	BPF_FUNC_get_attach_cookie, BPF_FUNC_d_path,
	BPF_FUNC_ima_inode_hash, BPF_FUNC_ima_file_hash,
	BPF_FUNC_strncmp, BPF_FUNC_strtol, BPF_FUNC_strtoul,
	BPF_FUNC_snprintf, BPF_FUNC_perf_event_output,
	BPF_FUNC_ringbuf_output, BPF_FUNC_ringbuf_reserve,
	BPF_FUNC_ringbuf_submit, BPF_FUNC_ringbuf_discard,
	BPF_FUNC_ringbuf_query,
};

/* And the kfuncs, which an object declares extern in its BTF. */
static const char * const observer_kfuncs[] = {
	"bpf_arena_alloc_pages", "bpf_arena_free_pages",
	"bpf_rcu_read_lock", "bpf_rcu_read_unlock",
	"bpf_get_file_xattr", "bpf_dynptr_from_mem",
};

int observer_declared(const void *data, size_t len)
{
	struct observer_manifest m;
	const __u8 *p = data;
	size_t off;

	for (off = 0; off + sizeof(m) <= len; off += sizeof(__u32)) {
		memcpy(&m, p + off, sizeof(m));
		if (get_le64(&m.magic) != OBSERVER_MANIFEST_MAGIC)
			continue;
		return get_le32(&m.version) == UPATCH_OBSERVER_VERSION &&
		       !get_le32(&m.reserved) ? 1 : -EPROTONOSUPPORT;
	}
	return 0;
}

__u32 observer_helper(const struct bpf_insn *insns, size_t n)
{
	size_t i, j;

	for (i = 0; i < n; i++) {
		if (insns[i].code != (BPF_JMP | BPF_CALL) || insns[i].src_reg)
			continue;
		for (j = 0; j < ARRAY_SIZE(observer_helpers); j++) {
			if (insns[i].imm == observer_helpers[j])
				break;
		}
		if (j == ARRAY_SIZE(observer_helpers))
			return (__u32)insns[i].imm;
	}
	return 0;
}

/*
 * What a register is known to hold on every path to an instruction. A
 * value only ever goes from unseen to one thing to anything, so the walk
 * ends.
 */
enum reg_kind {
	REG_UNSEEN = 0,
	REG_CONST,
	REG_CONTEXT,
	REG_ANY,
};

struct reg {
	__u8	kind;		/* enum reg_kind */
	__s32	imm;		/* of REG_CONST */
};

struct regs {
	struct reg	r[MAX_BPF_REG];
	bool		queued;
};

struct walk {
	const struct bpf_insn	*insns;
	size_t			n;
	struct regs		*at;		/* before each instruction */
	__u32			*queue;		/* a stack, each at most once */
	size_t			queued;
	const char		*why;
};

static void walk_reach(struct walk *w, __s64 to, const struct regs *from)
{
	struct regs *at;
	bool changed = false;
	size_t i;

	if (to < 0 || (__u64)to >= w->n) {
		w->why = "jumps out of its instructions";
		return;
	}
	at = &w->at[to];
	for (i = 0; i < ARRAY_SIZE(at->r); i++) {
		struct reg *have = &at->r[i];
		const struct reg *new = &from->r[i];

		if (have->kind == REG_ANY || new->kind == REG_UNSEEN ||
		    (have->kind == new->kind && have->imm == new->imm))
			continue;
		if (have->kind == REG_UNSEEN)
			*have = *new;
		else
			*have = (struct reg){ .kind = REG_ANY };
		changed = true;
	}
	if (changed && !at->queued) {
		at->queued = true;
		w->queue[w->queued++] = (__u32)to;
	}
}

static void walk_alu(const struct bpf_insn *insn, struct regs *s)
{
	bool wide = BPF_CLASS(insn->code) == BPF_ALU64;
	struct reg *dst = &s->r[insn->dst_reg];
	struct reg src = s->r[insn->src_reg];

	if (BPF_OP(insn->code) == BPF_MOV && BPF_SRC(insn->code) == BPF_K)
		*dst = (struct reg){ .kind = REG_CONST, .imm = insn->imm };
	else if (BPF_OP(insn->code) == BPF_MOV && !insn->off &&
		 (wide || src.kind == REG_CONST))
		*dst = src;
	else
		*dst = (struct reg){ .kind = REG_ANY };
}

static void walk_store(struct walk *w, const struct bpf_insn *insn,
		       struct regs *s)
{
	if (s->r[insn->dst_reg].kind == REG_CONTEXT)
		w->why = "writes to its context";
	if (BPF_CLASS(insn->code) != BPF_STX ||
	    BPF_MODE(insn->code) != BPF_ATOMIC)
		return;
	/* A fetch comes back in one of three, by the operation. */
	s->r[BPF_REG_0].kind = REG_ANY;
	s->r[insn->src_reg].kind = REG_ANY;
	s->r[insn->dst_reg].kind = REG_ANY;
}

/* A branch taken, or not, on a register against a constant tells it. */
static void walk_branch(struct walk *w, const struct bpf_insn *insn,
			size_t i, const struct regs *s)
{
	const struct reg known = { .kind = REG_CONST, .imm = insn->imm };
	struct regs taken = *s, passed = *s;

	if (BPF_SRC(insn->code) == BPF_K && BPF_OP(insn->code) == BPF_JEQ)
		taken.r[insn->dst_reg] = known;
	if (BPF_SRC(insn->code) == BPF_K && BPF_OP(insn->code) == BPF_JNE)
		passed.r[insn->dst_reg] = known;
	walk_reach(w, (__s64)i + 1 + insn->off, &taken);
	walk_reach(w, (__s64)i + 1, &passed);
}

static void walk_exit(struct walk *w, const struct regs *s, struct reg *out)
{
	const struct reg *r0 = &s->r[BPF_REG_0];

	if (r0->kind != REG_CONST)
		w->why = "returns a value the build cannot tell";
	else if (out->kind == REG_CONST && out->imm != r0->imm)
		w->why = "returns more than one value";
	*out = *r0;
}

static void walk_jump(struct walk *w, const struct bpf_insn *insn, size_t i,
		      struct regs *s, struct reg *out)
{
	size_t reg;

	switch (BPF_OP(insn->code)) {
	case BPF_EXIT:
		walk_exit(w, s, out);
		return;
	case BPF_CALL:
		for (reg = BPF_REG_0; reg <= BPF_REG_5; reg++)
			s->r[reg] = (struct reg){ .kind = REG_ANY };
		walk_reach(w, (__s64)i + 1, s);
		return;
	case BPF_JA:
		if (BPF_SRC(insn->code) != BPF_K)
			w->why = "jumps through a table";
		else
			walk_reach(w, (__s64)i + 1 +
				   (BPF_CLASS(insn->code) == BPF_JMP32 ?
				    insn->imm : insn->off), s);
		return;
	default:
		walk_branch(w, insn, i, s);
	}
}

static void walk_step(struct walk *w, size_t i, struct reg *out)
{
	const struct bpf_insn *insn = &w->insns[i];
	struct regs s = w->at[i];
	size_t next = i + 1;

	switch (BPF_CLASS(insn->code)) {
	case BPF_JMP:
	case BPF_JMP32:
		walk_jump(w, insn, i, &s, out);
		return;
	case BPF_ALU:
	case BPF_ALU64:
		walk_alu(insn, &s);
		break;
	case BPF_ST:
	case BPF_STX:
		walk_store(w, insn, &s);
		break;
	default:
		/* A packet load names R0, the register it fills. */
		s.r[insn->dst_reg].kind = REG_ANY;
		if (insn->code == (BPF_LD | BPF_IMM | BPF_DW))
			next++;
	}
	walk_reach(w, (__s64)next, &s);
}

int observer_return(const struct bpf_insn *insns, size_t n, __s32 *value,
		    const char **why)
{
	struct walk w = { .insns = insns, .n = n };
	struct regs entry = {};
	struct reg out = {};
	size_t i;

	w.at = xcalloc(n, sizeof(*w.at));
	w.queue = xcalloc(n, sizeof(*w.queue));
	if (!w.at || !w.queue)
		w.why = "does not fit in memory";
	for (i = 0; i < ARRAY_SIZE(entry.r); i++)
		entry.r[i].kind = REG_ANY;
	entry.r[BPF_REG_1].kind = REG_CONTEXT;
	if (!w.why)
		walk_reach(&w, 0, &entry);
	while (!w.why && w.queued) {
		i = w.queue[--w.queued];
		w.at[i].queued = false;
		walk_step(&w, i, &out);
	}
	if (!w.why && out.kind != REG_CONST)
		w.why = "never returns";
	xfree(w.at, size_mul(n, sizeof(*w.at)));
	xfree(w.queue, size_mul(n, sizeof(*w.queue)));
	*value = out.imm;
	*why = w.why;
	return w.why ? -EINVAL : 0;
}

/*
 * The value with which a program leaves what it is attached to alone:
 * 0 in neutral, -ENOENT where the kernel reads none, -EINVAL for a
 * program of a kind that is there to change something, or that the build
 * does not know to be harmless.
 */
static int neutral_return(const struct bpf_program *p, __s32 *neutral)
{
	switch (bpf_program__type(p)) {
	case BPF_PROG_TYPE_LSM:
		*neutral = 0;
		return bpf_program__expected_attach_type(p) == BPF_LSM_MAC ?
		       0 : -EINVAL;
	case BPF_PROG_TYPE_CGROUP_SKB:
		*neutral = 1;
		return 0;
	case BPF_PROG_TYPE_SYSCALL:
		return -ENOENT;
	case BPF_PROG_TYPE_TRACING:
		switch (bpf_program__expected_attach_type(p)) {
		case BPF_TRACE_FENTRY:
		case BPF_TRACE_FEXIT:
		case BPF_TRACE_RAW_TP:
			return -ENOENT;
		default:
			return -EINVAL;
		}
	default:
		return -EINVAL;
	}
}

static int check_prog(const struct bpf_program *p, const char *upatch_name,
		      const char *cmd)
{
	const struct bpf_insn *insns = bpf_program__insns(p);
	size_t n = bpf_program__insn_cnt(p);
	const char *why = NULL;
	__s32 neutral, value;
	__u32 helper;
	int ret;

	ret = neutral_return(p, &neutral);
	if (ret == -EINVAL) {
		pr_err("%s: %s says it only observes, and %s is a %s program, which may do more",
		       cmd, upatch_name, bpf_program__name(p),
		       bpf_program__section_name(p));
		return -EINVAL;
	}
	helper = observer_helper(insns, n);
	if (helper) {
		pr_err("%s: %s says it only observes, and %s calls helper %u, which is not known to only read",
		       cmd, upatch_name, bpf_program__name(p), helper);
		return -EINVAL;
	}
	if (ret)
		return 0;
	ret = observer_return(insns, n, &value, &why);
	if (ret || value != neutral) {
		pr_err("%s: %s says it only observes, and %s %s; %s lets everything through with %d alone",
		       cmd, upatch_name, bpf_program__name(p),
		       why ? why : "returns another value",
		       bpf_program__section_name(p), neutral);
		return -EINVAL;
	}
	return 0;
}

static int check_kfunc(const struct btf *btf, const struct btf_type *t,
		       const char *upatch_name, const char *cmd)
{
	const char *name = btf__name_by_offset(btf, t->name_off);
	size_t i;

	if (!btf_is_func(t) || btf_vlen(t) != BTF_FUNC_EXTERN)
		return 0;
	for (i = 0; i < ARRAY_SIZE(observer_kfuncs); i++) {
		if (!strcmp(name, observer_kfuncs[i]))
			return 0;
	}
	pr_err("%s: %s says it only observes, and calls the kfunc %s, which is not known to only read",
	       cmd, upatch_name, name);
	return -EINVAL;
}

/*
 * From the file, since an object that libbpf opened no longer says which
 * functions are extern.
 */
static int check_kfuncs(const char *bpf_o, const char *upatch_name,
			const char *cmd)
{
	struct btf *btf;
	int ret = 0;
	__u32 id;

	btf = btf__parse_elf(bpf_o, NULL);
	if (!btf) {
		ret = -errno;
		pr_err("%s: %s says it only observes, and its BTF cannot be read: %s",
		       cmd, upatch_name, strerror(-ret));
		return ret;
	}
	for (id = 1; !ret && id < btf__type_cnt(btf); id++)
		ret = check_kfunc(btf, btf__type_by_id(btf, id), upatch_name,
				  cmd);
	btf__free(btf);
	return ret;
}

int observer_check_object(const struct bpf_object *obj, const char *bpf_o,
			  const char *upatch_name, const char *cmd)
{
	struct bpf_map *m;

	/*
	 * A config upatch is restored into a slot of its base, which has to
	 * be loaded by then.
	 */
	bpf_object__for_each_map(m, obj) {
		if (bpf_map__type(m) != BPF_MAP_TYPE_ARRAY_OF_MAPS)
			continue;
		pr_err("%s: %s says it only observes, and its map %s has slots for config upatches",
		       cmd, upatch_name, bpf_map__name(m));
		return -EINVAL;
	}
	return check_kfuncs(bpf_o, upatch_name, cmd);
}

int observer_check_programs(const struct bpf_object *obj,
			    const char *upatch_name, const char *cmd)
{
	struct bpf_program *p;
	int ret = 0;

	bpf_object__for_each_program(p, obj) {
		if (!ret)
			ret = check_prog(p, upatch_name, cmd);
	}
	return ret;
}

/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Which unsigned cgroup device programs a container runtime or systemd may
 * load: those whose verdict can depend on the device and the access alone.
 */

#ifndef SHIRUDO_CGROUP_DEVICE_H
#define SHIRUDO_CGROUP_DEVICE_H

/* include/uapi/linux/bpf_common.h and bpf.h; #defines, so not in BTF. */
#define INSN_CLASS(code)	((code) & 0x07)
#define INSN_SIZE(code)		((code) & 0x18)
#define INSN_MODE(code)		((code) & 0xe0)
#define INSN_OP(code)		((code) & 0xf0)
#define INSN_SRC(code)		((code) & 0x08)
#define INSN_LDX		0x01
#define INSN_ALU		0x04
#define INSN_JMP		0x05
#define INSN_JMP32		0x06
#define INSN_ALU64		0x07
#define INSN_DW			0x18
#define INSN_MEM		0x60
#define INSN_X			0x08
#define INSN_MOV		0xb0
#define INSN_NEG		0x80
#define INSN_END		0xd0
#define INSN_JA			0x00
#define INSN_CALL		0x80
#define INSN_EXIT		0x90
#define INSN_JCOND		0xe0
#define INSN_PSEUDO_KFUNC_CALL	2

/*
 * runc's and systemd's device filters are a few hundred instructions; the
 * unprivileged program limit, BPF_MAXINSNS, bounds the scan.
 */
#define DEVICE_PROG_INSNS_MAX	4096
#define DEVICE_PROG_CTX_REG	1
/* r10 is the frame pointer, r11 the 7.4 stack-argument register. */
#define DEVICE_PROG_REGS	10

struct device_prog_scan {
	/* Bit i: some path reaches instruction i with r1 still the context. */
	__u64 ctx_live[DEVICE_PROG_INSNS_MAX / 64];
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct device_prog_scan);
} shirudo_device_scan SEC(".maps");

static __always_inline bool ctx_live(const struct device_prog_scan *scan,
				     __u32 i)
{
	if (i >= DEVICE_PROG_INSNS_MAX)
		return false;
	return scan->ctx_live[i / 64] & (1ULL << (i % 64));
}

static __always_inline void ctx_live_set(struct device_prog_scan *scan,
					 __u32 i)
{
	if (i < DEVICE_PROG_INSNS_MAX)
		scan->ctx_live[i / 64] |= 1ULL << (i % 64);
}

static __always_inline bool alu_reads_dst(__u8 code)
{
	return INSN_OP(code) != INSN_MOV;
}

static __always_inline bool jmp_cond(__u8 op)
{
	return op != INSN_JA && op != INSN_CALL && op != INSN_EXIT &&
	       op != INSN_JCOND;
}

/*
 * One instruction of the device filter forms: a load from the context
 * through r1, ALU on registers and constants, a forward jump, the exit.
 * Nothing touches the stack, calls anything or loads a 64-bit immediate,
 * so no helper, kfunc, map, kernel symbol or stack byte reaches the
 * program, and while r1 may still be the context pointer nothing but
 * such a load reads it, so no pointer reaches the verdict either. Jumps go
 * forward only, so the instructions in order are an order of the paths.
 * Returns false to refuse; otherwise propagates r1's state to the
 * instructions that follow.
 */
static __always_inline bool device_insn_inert(struct device_prog_scan *scan,
					      const struct bpf_insn *insn,
					      __u32 i, __u32 len)
{
	bool live = ctx_live(scan, i), reads_ctx_reg, writes_ctx_reg;
	__u8 code = insn->code, op = INSN_OP(code);
	__u32 next = i + 1, target;

	if (insn->dst_reg >= DEVICE_PROG_REGS ||
	    insn->src_reg >= DEVICE_PROG_REGS)
		return false;
	switch (INSN_CLASS(code)) {
	case INSN_LDX:
		if (INSN_MODE(code) != INSN_MEM || INSN_SIZE(code) == INSN_DW ||
		    insn->src_reg != DEVICE_PROG_CTX_REG || !live)
			return false;
		reads_ctx_reg = false;
		writes_ctx_reg = insn->dst_reg == DEVICE_PROG_CTX_REG;
		break;
	case INSN_ALU:
	case INSN_ALU64:
		reads_ctx_reg = (insn->dst_reg == DEVICE_PROG_CTX_REG &&
				 alu_reads_dst(code)) ||
				(INSN_SRC(code) == INSN_X && op != INSN_NEG &&
				 op != INSN_END &&
				 insn->src_reg == DEVICE_PROG_CTX_REG);
		writes_ctx_reg = insn->dst_reg == DEVICE_PROG_CTX_REG;
		break;
	case INSN_JMP:
	case INSN_JMP32:
		if (op == INSN_EXIT)
			return INSN_CLASS(code) == INSN_JMP && !insn->dst_reg &&
			       !insn->src_reg && !insn->off && !insn->imm;
		if (op == INSN_JA) {
			if (INSN_CLASS(code) != INSN_JMP ||
			    INSN_SRC(code) == INSN_X || insn->src_reg ||
			    insn->dst_reg || insn->imm || insn->off < 0)
				return false;
			next = len;
		} else if (!jmp_cond(op) || insn->off < 0) {
			return false;
		}
		target = i + 1 + insn->off;
		if (target >= len)
			return false;
		reads_ctx_reg = insn->dst_reg == DEVICE_PROG_CTX_REG ||
				(INSN_SRC(code) == INSN_X &&
				 insn->src_reg == DEVICE_PROG_CTX_REG);
		if (live && reads_ctx_reg)
			return false;
		if (live)
			ctx_live_set(scan, target);
		if (live && next < len)
			ctx_live_set(scan, next);
		return true;
	default:
		return false;
	}
	if (live && reads_ctx_reg)
		return false;
	if (live && !writes_ctx_reg && next < len)
		ctx_live_set(scan, next);
	return true;
}

/*
 * attr and prog are the kernel's copies at lsm/bpf_prog_load, which runs
 * before verification: with no BTF, func, line or CO-RE records and no
 * fd_array, nothing the kernel does after the hook rewrites the checked
 * instructions into other forms.
 */
static __always_inline bool device_prog_inert(struct bpf_prog *prog,
					      union bpf_attr *attr)
{
	struct device_prog_scan *scan;
	struct bpf_insn insn;
	__u32 len, i, w, at;
	bool inert = true;

	if (BPF_CORE_READ(attr, prog_btf_fd) ||
	    BPF_CORE_READ(attr, func_info_cnt) ||
	    BPF_CORE_READ(attr, line_info_cnt) ||
	    BPF_CORE_READ(attr, core_relo_cnt) ||
	    BPF_CORE_READ(attr, fd_array) ||
	    BPF_CORE_READ(attr, fd_array_cnt) ||
	    BPF_CORE_READ(attr, attach_btf_id) ||
	    BPF_CORE_READ(attr, attach_prog_fd) ||
	    BPF_CORE_READ(attr, prog_flags) ||
	    BPF_CORE_READ(attr, prog_ifindex) ||
	    BPF_CORE_READ(prog, aux, token))
		return false;
	at = BPF_CORE_READ(attr, expected_attach_type);
	if (at && at != BPF_CGROUP_DEVICE)
		return false;
	len = BPF_CORE_READ(prog, len);
	if (!len || len > DEVICE_PROG_INSNS_MAX)
		return false;
	scan = bpf_task_storage_get(&shirudo_device_scan,
				    bpf_get_current_task_btf(), NULL,
				    BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!scan)
		return false;
	bpf_for(w, 0, DEVICE_PROG_INSNS_MAX / 64)
		scan->ctx_live[w] = 0;
	ctx_live_set(scan, 0);
	bpf_for(i, 0, len) {
		if (bpf_probe_read_kernel(&insn, sizeof(insn),
					  &prog->insnsi[i]) ||
		    !device_insn_inert(scan, &insn, i, len)) {
			inert = false;
			break;
		}
	}
	bpf_task_storage_delete(&shirudo_device_scan,
				bpf_get_current_task_btf());
	return inert;
}

#endif /* SHIRUDO_CGROUP_DEVICE_H */

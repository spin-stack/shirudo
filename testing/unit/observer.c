// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <linux/bpf.h>

#include <shirudo/byteorder.h>
#include <shirudo/upatch.h>

#include "tools/shirudo-build/observer.h"
#include "unit.h"
#include "vendor/libbpf/include/linux/filter.h"

static struct observer_manifest manifest(void)
{
	return (struct observer_manifest){
		.magic = cpu_to_le64(OBSERVER_MANIFEST_MAGIC),
		.version = cpu_to_le32(UPATCH_OBSERVER_VERSION),
	};
}

static void a_declaration_is_found_where_the_compiler_put_it(void)
{
	const struct observer_manifest m = manifest();
	__u8 rodata[sizeof(m) + 12] = {};

	EXPECT_EQ(observer_declared(rodata, sizeof(rodata)), 0);
	memcpy(rodata + 12, &m, sizeof(m));
	EXPECT_EQ(observer_declared(rodata, sizeof(rodata)), 1);
	EXPECT_EQ(observer_declared(rodata, sizeof(rodata) - 1), 0);
	EXPECT_EQ(observer_declared(rodata, 0), 0);
}

static void a_declaration_of_another_version_is_refused(void)
{
	struct observer_manifest m = manifest();

	m.version = cpu_to_le32(UPATCH_OBSERVER_VERSION + 1);
	EXPECT_EQ(observer_declared(&m, sizeof(m)), -EPROTONOSUPPORT);
	m = manifest();
	m.reserved = cpu_to_le32(1);
	EXPECT_EQ(observer_declared(&m, sizeof(m)), -EPROTONOSUPPORT);
}

static void a_constant_is_told_through_a_register_and_a_branch(void)
{
	const struct bpf_insn prog[] = {
		BPF_MOV32_IMM(BPF_REG_6, 1),
		BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_1, 0),
		BPF_JMP_IMM(BPF_JEQ, BPF_REG_7, 5, 2),
		BPF_MOV64_REG(BPF_REG_0, BPF_REG_6),
		BPF_EXIT_INSN(),
		BPF_MOV64_IMM(BPF_REG_0, 1),
		BPF_JMP_A(-3),
	};
	const char *why = NULL;
	__s32 value = 0;

	ASSERT_EQ(observer_return(prog, ARRAY_SIZE(prog), &value, &why),
		  0);
	EXPECT_EQ(value, 1);
	EXPECT_FALSE(why);
}

/* if (r0 == 0) return r0; return 0; */
static void a_branch_on_the_value_tells_it(void)
{
	const struct bpf_insn equal[] = {
		BPF_CALL_REL(0),
		BPF_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 1),
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_EXIT_INSN(),
	};
	const struct bpf_insn unequal[] = {
		BPF_CALL_REL(0),
		BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 1),
		BPF_EXIT_INSN(),
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_EXIT_INSN(),
	};
	const char *why;
	__s32 value;

	ASSERT_EQ(observer_return(equal, ARRAY_SIZE(equal), &value, &why),
		  0);
	EXPECT_EQ(value, 0);
	ASSERT_EQ(observer_return(unequal, ARRAY_SIZE(unequal), &value, &why),
		  0);
	EXPECT_EQ(value, 0);
}

/* Each refuses something on a path a reader of the source may miss. */
static void a_value_not_told_on_every_path_is_refused(void)
{
	const struct bpf_insn two[] = {
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_JMP_IMM(BPF_JNE, BPF_REG_2, 0, 1),
		BPF_EXIT_INSN(),
		BPF_MOV64_IMM(BPF_REG_0, -1),
		BPF_EXIT_INSN(),
	};
	const struct bpf_insn merged[] = {
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_JMP_IMM(BPF_JNE, BPF_REG_2, 0, 1),
		BPF_MOV64_IMM(BPF_REG_0, -1),
		BPF_EXIT_INSN(),
	};
	const struct bpf_insn called[] = {
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_CALL_REL(0),
		BPF_EXIT_INSN(),
	};
	const struct bpf_insn loaded[] = {
		BPF_LDX_MEM(BPF_W, BPF_REG_0, BPF_REG_10, -8),
		BPF_EXIT_INSN(),
	};
	const struct bpf_insn added[] = {
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_ALU64_IMM(BPF_ADD, BPF_REG_0, 1),
		BPF_EXIT_INSN(),
	};
	const struct bpf_insn looped[] = {
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_JMP_IMM(BPF_JEQ, BPF_REG_2, 0, 2),
		BPF_MOV64_REG(BPF_REG_0, BPF_REG_2),
		BPF_JMP_A(-3),
		BPF_EXIT_INSN(),
	};
	const char *why;
	__s32 value;

	EXPECT_EQ(observer_return(two, ARRAY_SIZE(two), &value, &why),
		  -EINVAL);
	EXPECT_STREQ(why, "returns more than one value");
	EXPECT_EQ(observer_return(merged, ARRAY_SIZE(merged), &value, &why),
		  -EINVAL);
	EXPECT_EQ(observer_return(called, ARRAY_SIZE(called), &value, &why),
		  -EINVAL);
	EXPECT_EQ(observer_return(loaded, ARRAY_SIZE(loaded), &value, &why),
		  -EINVAL);
	EXPECT_EQ(observer_return(added, ARRAY_SIZE(added), &value, &why),
		  -EINVAL);
	EXPECT_EQ(observer_return(looped, ARRAY_SIZE(looped), &value, &why),
		  -EINVAL);
	EXPECT_STREQ(why, "returns a value the build cannot tell");
}

static void instructions_that_do_not_end_are_refused(void)
{
	const struct bpf_insn past[] = { BPF_MOV64_IMM(BPF_REG_0, 0) };
	const struct bpf_insn before[] = {
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_JMP_A(-3),
	};
	const struct bpf_insn forever[] = { BPF_JMP_A(-1) };
	const char *why;
	__s32 value;

	EXPECT_EQ(observer_return(past, ARRAY_SIZE(past), &value, &why),
		  -EINVAL);
	EXPECT_EQ(observer_return(before, ARRAY_SIZE(before), &value, &why),
		  -EINVAL);
	EXPECT_EQ(observer_return(forever, ARRAY_SIZE(forever), &value, &why),
		  -EINVAL);
	EXPECT_STREQ(why, "never returns");
	EXPECT_EQ(observer_return(past, 0, &value, &why), -EINVAL);
}

/* A subprogram returns what it likes: only the main program's exits count. */
static void a_subprogram_behind_the_program_is_not_its_return(void)
{
	const struct bpf_insn prog[] = {
		BPF_CALL_REL(2),
		BPF_MOV64_IMM(BPF_REG_0, 0),
		BPF_EXIT_INSN(),
		BPF_MOV64_IMM(BPF_REG_0, 7),
		BPF_EXIT_INSN(),
	};
	const char *why;
	__s32 value;

	ASSERT_EQ(observer_return(prog, ARRAY_SIZE(prog), &value, &why),
		  0);
	EXPECT_EQ(value, 0);
}

static void a_write_to_the_context_is_refused(void)
{
	const struct bpf_insn direct[] = {
		BPF_ST_MEM(BPF_W, BPF_REG_1, 8, 1),
		BPF_MOV64_IMM(BPF_REG_0, 1),
		BPF_EXIT_INSN(),
	};
	const struct bpf_insn copied[] = {
		BPF_MOV64_REG(BPF_REG_6, BPF_REG_1),
		BPF_CALL_REL(0),
		BPF_STX_MEM(BPF_W, BPF_REG_6, BPF_REG_0, 8),
		BPF_MOV64_IMM(BPF_REG_0, 1),
		BPF_EXIT_INSN(),
	};
	const struct bpf_insn stack[] = {
		BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_1, -8),
		BPF_MOV64_IMM(BPF_REG_0, 1),
		BPF_EXIT_INSN(),
	};
	const char *why;
	__s32 value;

	EXPECT_EQ(observer_return(direct, ARRAY_SIZE(direct), &value, &why),
		  -EINVAL);
	EXPECT_STREQ(why, "writes to its context");
	EXPECT_EQ(observer_return(copied, ARRAY_SIZE(copied), &value, &why),
		  -EINVAL);
	EXPECT_EQ(observer_return(stack, ARRAY_SIZE(stack), &value, &why),
		  0);
}

static void a_helper_that_may_act_is_named(void)
{
	const struct bpf_insn prog[] = {
		BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0,
			     BPF_FUNC_ktime_get_boot_ns),
		/* A call of a subprogram, not of a helper of that number. */
		BPF_CALL_REL(BPF_FUNC_send_signal),
		BPF_EXIT_INSN(),
		BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0,
			     BPF_FUNC_send_signal),
		BPF_EXIT_INSN(),
	};

	EXPECT_UEQ(observer_helper(prog, 3), 0);
	EXPECT_UEQ(observer_helper(prog, ARRAY_SIZE(prog)),
		   BPF_FUNC_send_signal);
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_declaration_is_found_where_the_compiler_put_it),
	UNIT_CASE(a_declaration_of_another_version_is_refused),
	UNIT_CASE(a_constant_is_told_through_a_register_and_a_branch),
	UNIT_CASE(a_branch_on_the_value_tells_it),
	UNIT_CASE(a_value_not_told_on_every_path_is_refused),
	UNIT_CASE(instructions_that_do_not_end_are_refused),
	UNIT_CASE(a_subprogram_behind_the_program_is_not_its_return),
	UNIT_CASE(a_write_to_the_context_is_refused),
	UNIT_CASE(a_helper_that_may_act_is_named),
	{}
};

UNIT_SUITE(observer, cases);

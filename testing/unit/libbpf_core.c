// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

/*
 * The vendored libbpf finds the CO-RE candidates of all of an object's
 * local types in one pass, bpf_core_add_cands_all(). It must find what
 * upstream's bpf_core_add_cands() finds for each type, in the same order.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpf/btf.h>
#include <bpf/relo_core.h>

#include "libbpf_core_test.h"
#include "unit.h"

/* Every vmlinux type in one call would make each pass compare thousands. */
#define BATCH 256

static const char *type_name(const struct btf *btf, __u32 id)
{
	return btf__name_by_offset(btf, btf__type_by_id(btf, id)->name_off);
}

/*
 * bpf_core_add_cands()'s rule, for every type at once: the types whose
 * name has the same essential part, of a compatible kind, by ID. The
 * named types sorted by essential name then ID put each rule's answer in
 * one run of the array.
 */
struct oracle {
	const struct btf *btf;
	struct named {
		const char *name;
		size_t len;
		__u32 id;
	} *sorted;
	size_t cnt;
	__u32 *pos;	/* a type's index in sorted */
};

static int named_cmp(const void *a, const void *b)
{
	const struct named *x = a, *y = b;
	int c;

	if (x->len != y->len)
		return x->len < y->len ? -1 : 1;
	c = memcmp(x->name, y->name, x->len);
	if (c)
		return c;
	return x->id < y->id ? -1 : x->id > y->id;
}

static void oracle_build(struct oracle *o, const struct btf *btf)
{
	__u32 id, n = btf__type_cnt(btf);
	const char *name;
	size_t i;

	o->btf = btf;
	o->cnt = 0;
	o->sorted = calloc(n, sizeof(*o->sorted));
	o->pos = calloc(n, sizeof(*o->pos));
	ASSERT_TRUE(o->sorted && o->pos);
	for (id = 1; id < n; id++) {
		name = type_name(btf, id);
		if (!name || !name[0])
			continue;
		o->sorted[o->cnt++] = (struct named){
			.name = name,
			.len = bpf_core_essential_name_len(name),
			.id = id,
		};
	}
	qsort(o->sorted, o->cnt, sizeof(*o->sorted), named_cmp);
	for (i = 0; i < o->cnt; i++)
		o->pos[o->sorted[i].id] = i;
}

static void oracle_free(struct oracle *o)
{
	free(o->sorted);
	free(o->pos);
}

static bool kinds_compat(const struct btf_type *a, const struct btf_type *b)
{
	return btf_kind(a) == btf_kind(b) ||
	       (btf_is_any_enum(a) && btf_is_any_enum(b));
}

static void oracle_check(const struct oracle *o, __u32 id,
			 const struct bpf_core_cand_list *got)
{
	const struct btf_type *t = btf__type_by_id(o->btf, id);
	const struct named *me = &o->sorted[o->pos[id]], *x;
	size_t first = o->pos[id];
	int k = 0;

	while (first > 0 && o->sorted[first - 1].len == me->len &&
	       !memcmp(o->sorted[first - 1].name, me->name, me->len))
		first--;
	for (x = &o->sorted[first];
	     x < o->sorted + o->cnt && x->len == me->len &&
	     !memcmp(x->name, me->name, me->len); x++) {
		if (!kinds_compat(t, btf__type_by_id(o->btf, x->id)))
			continue;
		if (k >= got->len || got->cands[k].id != x->id) {
			unit_fail(__FILE__, __LINE__,
				  "[%u] %s: candidate %d is not [%u]", id,
				  type_name(o->btf, id), k, x->id);
			return;
		}
		k++;
	}
	EXPECT_EQ(got->len, k);
}

/*
 * Check one batch of local types: each against the rule, and every
 * stride-th against bpf_core_add_cands() itself.
 */
static size_t check_batch(const struct oracle *o, const __u32 *ids,
			  size_t cnt, size_t stride)
{
	const struct btf *local = o->btf, *targ = o->btf;
	struct bpf_core_cand_list all[BATCH] = {};
	struct bpf_core_cand locals[BATCH];
	size_t i, len, checked = 0;
	int k;

	for (i = 0; i < cnt; i++)
		locals[i] = (struct bpf_core_cand){ .btf = local, .id = ids[i] };
	ASSERT_EQ(bpf_core_add_cands_all(locals, cnt, targ, "targ", 1, all), 0);
	for (i = 0; i < cnt; i++) {
		struct bpf_core_cand_list one = {};

		oracle_check(o, ids[i], &all[i]);
		if (ids[i] % stride) {
			free(all[i].cands);
			continue;
		}
		len = bpf_core_essential_name_len(type_name(local, ids[i]));
		ASSERT_EQ(bpf_core_add_cands(&locals[i], len, targ, "targ", 1,
					     &one), 0);
		EXPECT_EQ(all[i].len, one.len);
		for (k = 0; k < one.len && k < all[i].len; k++) {
			EXPECT_EQ(all[i].cands[k].id, one.cands[k].id);
			EXPECT_TRUE(all[i].cands[k].btf == targ);
		}
		if (all[i].len != one.len)
			unit_fail(__FILE__, __LINE__, "[%u] %s", ids[i],
				  type_name(local, ids[i]));
		free(one.cands);
		checked++;
		free(all[i].cands);
	}
	return checked;
}

/*
 * Check every named type of btf as a local type against btf itself,
 * batch of them to a call.
 */
static size_t check_named(const struct btf *btf, size_t batch, size_t stride)
{
	__u32 ids[BATCH], id, n = btf__type_cnt(btf);
	size_t cnt = 0, checked = 0;
	struct oracle o;
	const char *name;

	oracle_build(&o, btf);
	for (id = 1; id < n; id++) {
		name = type_name(btf, id);
		if (!name || !name[0])
			continue;
		ids[cnt++] = id;
		if (cnt == batch) {
			checked += check_batch(&o, ids, cnt, stride);
			cnt = 0;
		}
	}
	checked += check_batch(&o, ids, cnt, stride);
	oracle_free(&o);
	return checked;
}

static void add_struct(struct btf *btf, const char *name, int int_id)
{
	ASSERT_TRUE(btf__add_struct(btf, name, 4) > 0);
	ASSERT_EQ(btf__add_field(btf, "x", int_id, 0, 0), 0);
}

static void add_enum(struct btf *btf, const char *name, bool wide)
{
	if (wide) {
		ASSERT_TRUE(btf__add_enum64(btf, name, 8, false) > 0);
		ASSERT_EQ(btf__add_enum64_value(btf, "V", 1), 0);
	} else {
		ASSERT_TRUE(btf__add_enum(btf, name, 4) > 0);
		ASSERT_EQ(btf__add_enum_value(btf, "V", 1), 0);
	}
}

/*
 * Flavors, names of 63 characters and more, which share the last slot
 * of the length index, an enum beside an enum64 of the same name, and
 * kinds that share a name but are not compatible.
 */
static void matches_add_cands_on_edge_names(void)
{
	char n63[64], n63b[64], n70[71], n70f[80];
	struct btf *btf = btf__new_empty();
	int int_id;

	ASSERT_TRUE(btf);
	memset(n63, 'a', 63);
	n63[63] = '\0';
	memcpy(n63b, n63, sizeof(n63));
	n63b[62] = 'b';
	memset(n70, 'a', 70);
	n70[70] = '\0';
	snprintf(n70f, sizeof(n70f), "%s___flv", n70);

	int_id = btf__add_int(btf, "int", 4, BTF_INT_SIGNED);
	ASSERT_TRUE(int_id > 0);
	add_struct(btf, "task", int_id);
	add_struct(btf, "task___v1", int_id);
	add_struct(btf, "task___v1___v2", int_id);
	add_struct(btf, "task_", int_id);
	add_struct(btf, "tas", int_id);
	ASSERT_TRUE(btf__add_union(btf, "task", 4) > 0);
	ASSERT_EQ(btf__add_field(btf, "y", int_id, 0, 0), 0);
	ASSERT_TRUE(btf__add_fwd(btf, "task", BTF_FWD_STRUCT) > 0);
	ASSERT_TRUE(btf__add_typedef(btf, "task", int_id) > 0);
	ASSERT_TRUE(btf__add_struct(btf, NULL, 4) > 0);
	ASSERT_EQ(btf__add_field(btf, "z", int_id, 0, 0), 0);
	add_struct(btf, n63, int_id);
	add_struct(btf, n63b, int_id);
	add_struct(btf, n70, int_id);
	add_struct(btf, n70f, int_id);
	add_enum(btf, "mode", false);
	add_enum(btf, "mode", true);
	add_enum(btf, "mode___old", true);
	add_enum(btf, "___", false);

	/* Alone, a type's kind is the only one the pass looks for. */
	EXPECT_TRUE(check_named(btf, 1, 1) > 15);
	EXPECT_TRUE(check_named(btf, BATCH, 1) > 15);
	btf__free(btf);
}

static void matches_add_cands_on_vmlinux(void)
{
	struct btf *btf = btf__load_vmlinux_btf();

	if (!btf)
		unit_skip("the kernel exposes no vmlinux BTF");
	/*
	 * Every named type is checked against the rule. A walk of
	 * bpf_core_add_cands() reads all of vmlinux, a minute for all of
	 * them, so every 37th type is compared with it: about 3000. MSan
	 * makes the walk that much slower that it compares one in four of
	 * those, to end within UNIT_TIMEOUT.
	 */
#ifdef UNIT_MSAN
	EXPECT_TRUE(check_named(btf, BATCH, 4 * 37) > 250);
#else
	EXPECT_TRUE(check_named(btf, BATCH, 37) > 1000);
#endif
	btf__free(btf);
}

static const struct unit_case cases[] = {
	UNIT_CASE(matches_add_cands_on_edge_names),
	UNIT_CASE(matches_add_cands_on_vmlinux),
	{}
};

UNIT_SUITE(libbpf_core, cases);

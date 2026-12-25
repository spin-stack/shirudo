/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The policy state of every slot, which the seal alone reaches: a
 * signed load binds the pair of its signer's slot as policy.h's maps.
 */

#ifndef SHIRUDO_BPF_POLICY_SLOTS_H
#define SHIRUDO_BPF_POLICY_SLOTS_H

/* The value of policy.h's shirudo_task_policy and util/identity.h's. */
struct task_policy {
	__u64	active;
	__u64	candidate;
};

struct policy_task_slot {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_policy);
};

struct policy_sock_slot {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
	__type(key, int);
	__type(value, __u64);
};

/* init fills the slots the config image names, then freezes both. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, POLICY_SLOTS);
	__type(key, __u32);
	__array(values, struct policy_task_slot);
} shirudo_task_slots SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, POLICY_SLOTS);
	__type(key, __u32);
	__array(values, struct policy_sock_slot);
} shirudo_sock_slots SEC(".maps");

#endif /* SHIRUDO_BPF_POLICY_SLOTS_H */

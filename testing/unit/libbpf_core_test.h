/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TESTING_UNIT_LIBBPF_CORE_TEST_H
#define SHIRUDO_TESTING_UNIT_LIBBPF_CORE_TEST_H

#include <stddef.h>

#include <bpf/relo_core.h>

/*
 * libbpf_internal.h declares these, but it needs the libbpf build's
 * shims of the kernel's tools/include, which clash with shirudo's.
 */
int bpf_core_add_cands(struct bpf_core_cand *local_cand,
		       size_t local_essent_len,
		       const struct btf *targ_btf,
		       const char *targ_btf_name,
		       int targ_start_id,
		       struct bpf_core_cand_list *cands);
int bpf_core_add_cands_all(const struct bpf_core_cand *local_cands, size_t cnt,
			   const struct btf *targ_btf, const char *targ_btf_name,
			   int targ_start_id, struct bpf_core_cand_list *cands);

#endif

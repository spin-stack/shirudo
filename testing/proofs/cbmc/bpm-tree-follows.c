// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tree_publication_follows() of util/bpm_tree.c, which decides whether
 * bpm tree sync may apply a signed publication over the state the node
 * recorded, for every sequence number and generation a __s64 holds: it
 * accepts exactly a publication of the same tree, of a later generation
 * unless it is the same manifest, naming the recorded parent when it is
 * the next generation, with its head not before the node's cursor, and
 * asks for a walk back exactly when such a publication starts past the
 * cursor, or past 0 without a state. And tree_publication_expected(),
 * which accepts exactly a publication of the tree the subscription names,
 * and any when it names none. And tree_publication_accepts(), which
 * finds exactly a tree the publication lists among the up to two it
 * accepts nodes from. And tree_node_valid(), which takes exactly the 68
 * lowercase hex digits of a SHA-256 TPM name, and
 * tree_publication_names(), which tells for any two such names whether a
 * publication for the node of the one is for the node of the other, and
 * finds a publication for no node to be for none. And
 * tree_segment_precedes(), one step of that walk, which accepts exactly
 * the segment the successor names, of its tree, ending at its base,
 * starting before it and of a lower generation. And tree_walk_within(),
 * the limit of that walk, which allows exactly TREE_MAX_JOIN_OPS
 * operations back from 0 and TREE_MAX_WALK_OPS from any other cursor.
 * Strings are of up to two bytes, but for the names.
 */

#include <stdbool.h>

#include "proof.h"
#include "../../../util/hex.c"
#include "../../../util/bpm_tree.c"

static void short_string(const char *s)
{
	__CPROVER_assume(s[2] == '\0');
}

static void follows_the_state(void)
{
	struct tree_publication pub;
	struct tree_state state;
	char manifest[3];
	bool have, same, next, refused;
	int ret;

	short_string(pub.tree_id);
	short_string(pub.parent_manifest_digest);
	short_string(state.tree_id);
	short_string(state.manifest_digest);
	short_string(manifest);
	ret = tree_publication_follows(&pub, have ? &state : NULL, manifest);
	if (!have) {
		__CPROVER_assert(ret == (pub.base_seq ? TREE_FOLLOWS_WALK : 0),
				 "without a state, a walk unless it starts at 0");
		return;
	}
	same = !strcmp(state.manifest_digest, manifest);
	next = pub.generation > state.generation &&
	       pub.generation - 1 == state.generation;
	refused = strcmp(pub.tree_id, state.tree_id) ||
		  (!same && pub.generation <= state.generation) ||
		  (!same && next && pub.parent_manifest_digest[0] &&
		   strcmp(pub.parent_manifest_digest, state.manifest_digest)) ||
		  pub.head_seq < state.last_seq;
	__CPROVER_assert(ret == 0 || ret == TREE_FOLLOWS_WALK ||
			 ret == -EINVAL || ret == -ERANGE,
			 "0, a walk or a refusal");
	__CPROVER_assert((ret < 0) == refused,
			 "refused exactly for another tree, an older generation, "
			 "another parent or a head before the cursor");
	__CPROVER_assert(ret < 0 ||
			 (ret == TREE_FOLLOWS_WALK) ==
			 (pub.base_seq > state.last_seq),
			 "a walk exactly when it starts past the cursor");
}

static void is_of_the_expected_tree(void)
{
	struct tree_publication pub;
	char expected[3];
	int ret;

	short_string(pub.tree_id);
	short_string(expected);
	ret = tree_publication_expected(&pub, expected);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "0 or -EINVAL");
	__CPROVER_assert(!ret == (!expected[0] ||
				  !strcmp(pub.tree_id, expected)),
			 "exactly a publication of the tree the subscription "
			 "names, any when it names none");
}

static void accepts_a_listed_tree(void)
{
	struct tree_publication pub;
	char tree_id[3];
	int n;

	__CPROVER_assume(n >= 0 && n <= 2);
	pub.n_accepts = n;
	short_string(pub.accepts[0]);
	short_string(pub.accepts[1]);
	short_string(tree_id);
	__CPROVER_assert(tree_publication_accepts(&pub, tree_id) ==
			 ((n >= 1 && !strcmp(pub.accepts[0], tree_id)) ||
			  (n >= 2 && !strcmp(pub.accepts[1], tree_id))),
			 "exactly a tree the publication lists");
}

/* One byte longer than a name, for a string that runs past one. */
static void is_a_tpm_name(void)
{
	char node[2 * TPM_NAME_LEN + 2];
	bool digits = true;

	node[2 * TPM_NAME_LEN + 1] = '\0';
	for (int i = 0; i < 2 * TPM_NAME_LEN; i++) {
		if (!((node[i] >= '0' && node[i] <= '9') ||
		      (node[i] >= 'a' && node[i] <= 'f')))
			digits = false;
	}
	__CPROVER_assert(tree_node_valid(node) ==
			 (digits && node[0] == '0' && node[1] == '0' &&
			  node[2] == '0' && node[3] == 'b' &&
			  !node[2 * TPM_NAME_LEN]),
			 "exactly 000b and 64 lowercase hex digits");
}

static void is_for_one_node(void)
{
	__u8 ak_name[TPM_NAME_LEN], other[TPM_NAME_LEN];
	struct tree_publication pub;

	hex_encode(ak_name, sizeof(ak_name), pub.node);
	__CPROVER_assert(tree_publication_names(&pub, ak_name),
			 "for the node whose key has the name");
	__CPROVER_assert(tree_publication_names(&pub, other) ==
			 !memcmp(ak_name, other, sizeof(other)),
			 "and for no node whose key has another");
	pub.node[0] = '\0';
	__CPROVER_assert(!tree_publication_names(&pub, other),
			 "one that names no node is for none");
}

static void precedes_the_successor(void)
{
	struct tree_publication pred, succ;
	char digest[3];
	bool named;
	int ret;

	short_string(pred.tree_id);
	short_string(succ.tree_id);
	short_string(succ.segment_manifest_digest);
	short_string(digest);
	ret = tree_segment_precedes(&pred, digest, &succ);
	named = succ.base_seq > 0 &&
		!strcmp(succ.segment_manifest_digest, digest) &&
		!strcmp(pred.tree_id, succ.tree_id) &&
		pred.head_seq == succ.base_seq &&
		pred.base_seq < succ.base_seq &&
		pred.generation < succ.generation;
	__CPROVER_assert(ret == 0 || ret == -ERANGE, "0 or -ERANGE");
	__CPROVER_assert(!ret == named,
			 "exactly the earlier segment of the tree that the "
			 "successor names, ending at its base and starting "
			 "before it");
}

static void walks_within_the_limit(void)
{
	__s64 base, last;
	int ret = tree_walk_within(base, last);

	__CPROVER_assert(ret == 0 || ret == -E2BIG || ret == -EINVAL,
			 "0, -E2BIG or -EINVAL");
	__CPROVER_assert((ret == -EINVAL) == (base < 0 || last < 0),
			 "-EINVAL exactly for a negative number");
	__CPROVER_assert(ret == -EINVAL || !ret ==
			 (base <= last ||
			  (last ? base - last <= TREE_MAX_WALK_OPS :
				  base <= TREE_MAX_JOIN_OPS)),
			 "within the walk limit of a running node, or of one "
			 "at 0 that joins");
}

void harness(void)
{
	follows_the_state();
	is_of_the_expected_tree();
	accepts_a_listed_tree();
	is_a_tpm_name();
	is_for_one_node();
	precedes_the_successor();
	walks_within_the_limit();
}

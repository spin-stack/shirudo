// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tree_leave_point() of builtin-bpm.c, which says where a node leaves its
 * tree, with the records below it stubs. For every state, one in a join
 * through a snapshot that is not finished among them, a pending record at
 * any seq, none or one that cannot be read, a tree eventlog that replays
 * to the state's root, to the root after the pending operation or to
 * another, or that is absent, malformed or cannot be read, and either
 * answer of this boot's eventlog, or one that is malformed or cannot be
 * read: the leave is at the state's generation, cursor and root, unless a sync left an operation in flight
 * past the cursor it moves, join_cursor during a join and last_seq
 * otherwise, and the tree eventlog or this boot's eventlog holds it. The
 * root is then the one after that operation and the cursor its seq,
 * except that a leave during a join keeps the state's cursor. A tree
 * eventlog at another root and a malformed eventlog refuse the leave, and
 * an eventlog that cannot be read stops it with the error of the read. The
 * hash is any function of the root and the
 * digest and hex copies its bytes, as in bpm-tree-sync-model.c.
 */

/* As proof.h, before the system headers can include <ctype.h>. */
#define __NO_CTYPE 1

#include <dirent.h>
#include <ftw.h>
#include <sys/file.h>
#include <zlib.h>
#include <curl/curl.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "proof.h"
#include "../../../builtin-bpm.c"

enum { REPLAY_ABSENT, REPLAY_MALFORMED, REPLAY_FAILED, REPLAY_ROOT };
enum { AT_PREVIOUS, AT_NEXT, AT_OTHER };

static bool have_pending, pending_unreadable;
static struct tree_pending disk_pending;
static __u8 replay_root[32];
static int replay_kind;
static int measured;

static void model_hash(const __u8 *a, const __u8 *b, __u8 *out)
{
	for (int i = 0; i < 32; i++)
		out[i] = (__u8)((a[i] * 3 + b[i] + 1) & 0xff);
}

/* An operation digest of one byte as 32. */
static void digest_of(const char *s, __u8 out[32])
{
	memset(out, 0, 32);
	out[0] = (__u8)s[0];
}

/* A root is copied whole and any other string is of one byte. */
void bpm_copy_string(char *dst, size_t dst_sz, const char *src)
{
	size_t n = dst_sz == 65 ? 64 : 1;

	for (size_t i = 0; i < n; i++)
		dst[i] = src[i];
	dst[n] = '\0';
}

int tree_pending_read(struct tree_pending *out)
{
	*out = disk_pending;
	if (!have_pending)
		return -ENOENT;
	return pending_unreadable ? -EIO : 0;
}

int sha256_digest_decode(const char *digest, __u8 out[32])
{
	digest_of(digest, out);
	return 0;
}

int hex_decode(const char *hex, __u8 *out, size_t n)
{
	for (size_t i = 0; i < n; i++)
		out[i] = (__u8)hex[i];
	return 0;
}

void hex_encode(const __u8 *in, size_t n, char *out)
{
	for (size_t i = 0; i < n; i++) {
		out[i] = (char)in[i];
		out[n + i] = 'x';
	}
	out[2 * n] = '\0';
}

int sha256_2(const void *a, size_t a_len, const void *b, size_t b_len,
	     __u8 out[CHAIN_DIGEST_LEN])
{
	model_hash(a, b, out);
	return 0;
}

int tree_event_replay(__u8 out[32])
{
	memcpy(out, replay_root, 32);
	if (replay_kind == REPLAY_ABSENT)
		return -ENOENT;
	if (replay_kind == REPLAY_FAILED)
		return -EXDEV;
	return replay_kind == REPLAY_MALFORMED ? -EINVAL : 0;
}

int eventlog_tree_op_measured(__s64 seq, const char *operation_digest)
{
	__CPROVER_assert(seq == disk_pending.seq &&
			 operation_digest[0] == disk_pending.operation_digest[0],
			 "the record looked for is the pending operation's");
	return measured;
}

/* The first 32 bytes of a root, which the hex stubs copy. */
static bool root_is(const char *hex, const __u8 *root)
{
	for (int i = 0; i < 32; i++)
		if ((__u8)hex[i] != root[i])
			return false;
	return true;
}

void harness(void)
{
	__s64 generation, last_seq, join_seq, join_cursor, seq;
	bool pending_there, unreadable, joining, counted;
	__u8 previous[32], digest[32], next[32], other;
	int replay, relation, op_measured, ret;
	struct tree_leaving l = {};
	struct tree_state state = {};
	char tree, op_digest;

	/* As tree_state_join_valid() holds a state that is read. */
	__CPROVER_assume(last_seq >= 0 && join_seq >= 0 && join_cursor >= 0 &&
			 join_cursor <= join_seq &&
			 (!last_seq || last_seq >= join_seq));
	__CPROVER_assume(tree);
	state.tree_id[0] = tree;
	state.generation = generation;
	state.last_seq = last_seq;
	state.join_seq = join_seq;
	state.join_cursor = join_cursor;
	for (int i = 0; i < 32; i++) {
		__u8 b;

		previous[i] = b;
		state.projection_root[i] = (char)b;
		state.projection_root[32 + i] = 'x';
	}

	__CPROVER_assume(seq > 0 && op_digest);
	have_pending = pending_there;
	pending_unreadable = unreadable;
	disk_pending.seq = pending_there ? seq : 0;
	disk_pending.operation_digest[0] = pending_there ? op_digest : '\0';
	digest_of(disk_pending.operation_digest, digest);
	model_hash(previous, digest, next);

	__CPROVER_assume(replay >= REPLAY_ABSENT && replay <= REPLAY_ROOT);
	__CPROVER_assume(relation >= AT_PREVIOUS && relation <= AT_OTHER);
	__CPROVER_assume(other != previous[1] && other != next[1]);
	replay_kind = replay;
	memcpy(replay_root, relation == AT_NEXT ? next : previous,
	       sizeof(replay_root));
	if (relation == AT_OTHER)
		replay_root[1] = other;
	__CPROVER_assume(op_measured >= -2 && op_measured <= 1);
	measured = op_measured == -2 ? -EINVAL :
		   op_measured == -1 ? -EXDEV : op_measured;

	ret = tree_leave_point(&state, &l);

	joining = join_seq && last_seq < join_seq;
	if (pending_there && unreadable) {
		__CPROVER_assert(ret == -EIO,
				 "a pending record that cannot be read stops the leave");
		return;
	}
	if (!pending_there || seq <= (joining ? join_cursor : last_seq)) {
		__CPROVER_assert(!ret && l.last_seq == last_seq &&
				 root_is(l.projection_root, previous),
				 "without an operation past the cursor the leave is at the state");
		return;
	}
	if (replay == REPLAY_FAILED) {
		__CPROVER_assert(ret == -EXDEV,
				 "a tree eventlog that cannot be read stops the leave with its error");
		return;
	}
	if (replay == REPLAY_MALFORMED ||
	    (replay == REPLAY_ROOT && relation == AT_OTHER)) {
		__CPROVER_assert(ret == -EKEYREJECTED,
				 "a tree eventlog at neither root refuses the leave");
		return;
	}
	counted = replay == REPLAY_ROOT && relation == AT_NEXT;
	if (!counted && op_measured < 0) {
		__CPROVER_assert(ret == (measured == -EINVAL ? -EKEYREJECTED :
							       measured),
				 "a malformed boot eventlog refuses the leave, one that cannot be read stops it with its error");
		return;
	}
	counted = counted || op_measured > 0;
	__CPROVER_assert(!ret, "the leave has its point");
	__CPROVER_assert(l.generation == generation && l.tree_id[0] == tree,
			 "the leave is of the state's tree and generation");
	__CPROVER_assert(root_is(l.projection_root, counted ? next : previous),
			 "the root is after the operation only when a log holds it");
	__CPROVER_assert(l.last_seq == (counted && !joining ? seq : last_seq),
			 "the cursor moves to the operation only outside a join");
}

/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_BPM_TREE_H
#define SHIRUDO_BPM_TREE_H

#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/tpm.h>

#include "chain.h"

#define TREE_MAX_OPS 512
#define TREE_MAX_KCONFIG 64
/* A proof sets it lower: CBMC's cost grows with the table. */
#ifndef TREE_MAX_LABELS
#define TREE_MAX_LABELS 64
#endif
/* A proof sets them lower: CBMC's cost grows with a selector's arrays. */
#ifndef TREE_MAX_SELECTOR_VALUES
#define TREE_MAX_SELECTOR_VALUES 16
#endif
#ifndef TREE_STRING_MAX
#define TREE_STRING_MAX 256
#endif

/*
 * The most operations a walk back through sealed segments may cover from
 * seq 0, as a node that joins a tree does, and from the cursor of a node
 * that has processed one: one past it is -E2BIG. A running node walks
 * holding the bpm lock, with its keepalive stopped, so it gets the lower
 * one. A test build sets both low.
 */
#ifndef TREE_MAX_JOIN_OPS
#define TREE_MAX_JOIN_OPS 1048576
#endif
#ifndef TREE_MAX_WALK_OPS
#define TREE_MAX_WALK_OPS 65536
#endif

/*
 * The most operations a tree may have in effect, which is the most a
 * snapshot of it holds. A test build sets it low.
 */
#ifndef TREE_MAX_LIVE_OPS
#define TREE_MAX_LIVE_OPS 4096
#endif

struct json_emit;

struct tree_kv {
	char key[TREE_STRING_MAX];
	char value[TREE_STRING_MAX];
};

struct tree_selector_kv {
	char key[TREE_STRING_MAX];
	char (*values)[TREE_STRING_MAX];
	int n_values;
};

/* Owns only the value rows and pairs that were named. */
struct tree_selector {
	char (*kernel_release_prefix)[TREE_STRING_MAX];
	int n_kernel_release_prefix;
	char (*kernel_build_id)[TREE_STRING_MAX];
	int n_kernel_build_id;
	char (*architecture)[TREE_STRING_MAX];
	int n_architecture;
	struct tree_selector_kv *kconfig;
	int n_kconfig;
	struct tree_selector_kv *labels;
	int n_labels;
};

/*
 * A new zeroed pair at the end of the n at *kvs, of at most max: 0 with
 * it in *kv, -E2BIG or -ENOMEM. tree_selector_copy() fills dst, which
 * owns no storage, with copies of the lists and pairs of src.
 * tree_selector_free() releases that storage and empties the selector.
 */
int tree_selector_kv_add(struct tree_selector_kv **kvs, int *n, int max,
			 struct tree_selector_kv **kv);
int tree_selector_copy(struct tree_selector *dst,
		       const struct tree_selector *src);
void tree_selector_free(struct tree_selector *s);

struct tree_artifact {
	char repository[512];
	char manifest_digest[128];
	char layer_digest[128];
	char payload_sha256[128];
};

struct tree_operation {
	__s64 seq;
	char op[16];
	char id[TREE_STRING_MAX];
	struct tree_selector selector;
	struct tree_artifact artifact;
	char operation_digest[128];
};

/* The trees a publication may name as the ones it accepts nodes from. */
#define TREE_MAX_ACCEPTS TREE_MAX_SELECTOR_VALUES

struct tree_publication {
	int schema;
	char tree_id[TREE_STRING_MAX];
	__s64 generation;
	char parent_manifest_digest[128];
	/* The trees whose nodes may leave them for this one, each once. */
	char accepts[TREE_MAX_ACCEPTS][TREE_STRING_MAX];
	int n_accepts;
	/*
	 * The node it is for, by the TPM name of its attestation key in
	 * hex, or "" for one of any node.
	 */
	char node[2 * TPM_NAME_LEN + 1];
	__s64 base_seq;
	/* Past the first segment: its sealed predecessor, history at base. */
	char segment_manifest_digest[128];
	char history_root[65];
	/*
	 * And, where the segment names one, the manifest of the tree's
	 * snapshot at base with the number of operations it holds.
	 */
	char snapshot_manifest_digest[128];
	__s64 snapshot_operations;
	struct tree_operation *operations;
	int operations_capacity;
	int n_operations;
	__s64 head_seq;
};

struct tree_state {
	int schema;
	char tree_id[TREE_STRING_MAX];
	__s64 generation;
	__s64 last_seq;
	/* Software projection is only a crash-recovery cursor when TPM is absent. */
	char projection_root[65];
	char projection_root_tpm[65];
	char manifest_digest[128];
	__s64 head_seq;
	__s64 segment_base_seq;
	/*
	 * The repository and the reference the node last synced the tree
	 * from, or "" before its first sync.
	 */
	char endpoint[512];
	char reference[128];
	/*
	 * A node that joined through a snapshot: the seq of the snapshot,
	 * the history root there, the snapshot's manifest, and the last of
	 * its operations processed. The join is done once last_seq is
	 * join_seq; until then last_seq is 0. All zero and empty for a
	 * node that joined at seq 1.
	 */
	__s64 join_seq;
	__s64 join_cursor;
	char join_history_root[65];
	char join_manifest_digest[128];
};

int tree_parse(const char *body, size_t len,
	       struct tree_publication *out);
/* Appends a copy of op, its selector included. */
int tree_publication_append(struct tree_publication *pub,
			    const struct tree_operation *op);
void tree_publication_free(struct tree_publication *pub);

/*
 * Canonical forms shared by publisher and target: the operation digest
 * ("sha256:" + 64 hex) over an operation without its digest field, and
 * the publication document. The emitted document is xmalloc'd; release
 * it with xfree(out, out_len).
 *
 * extra, NULL for none, adds keys no node reads: operation, to the
 * operation at index of pub->operations after its artifact, outside the
 * operation digest, as the publisher's fixes, and publication, unless
 * NULL, to the publication before its base, as a merged tree's sources.
 */
struct tree_emit_extra {
	int	(*operation)(struct json_emit *e, int index, void *ctx);
	void	*ctx;
	int	(*publication)(struct json_emit *e, void *ctx);
};

int tree_operation_digest(const struct tree_operation *op,
			  char out[72]);
int tree_emit_publication(const struct tree_publication *pub,
			  const struct tree_emit_extra *extra,
			  char **out, size_t *out_len);

/*
 * A snapshot of a tree is the operations still in effect at one sequence
 * number, which a node that joins the tree applies in place of every
 * operation up to it: the adds no later delete took back from every
 * node they reach, and the deletes that take such an add back from some.
 * It is held as a publication whose base_seq and head_seq are that
 * number, whose history_root is the tree's there and whose operations
 * are those, as the tree published them, oldest first,
 * TREE_MAX_LIVE_OPS at most; tree_publication_free() releases it.
 *
 * tree_snapshot_parse() reads the document and tree_snapshot_emit()
 * writes it, xmalloc'd, as tree_emit_publication() does a publication,
 * with the keys extra->operation adds to each operation, NULL for none.
 * tree_snapshot_append() adds a copy of op, -E2BIG past the limit.
 * tree_snapshot_verify() makes the checks of a snapshot by itself: a
 * tree ID the node can record, a positive seq, a well-formed history
 * root, and operations that each pass tree_operation_validate() and run
 * in rising order up to seq. 0 or the first failure, with *bad_op as
 * tree_publication_verify() sets it. tree_snapshot_at() is 0 when snap
 * is the snapshot of tree tree_id at seq, with history_root there, and
 * -EKEYREJECTED otherwise. tree_snapshot_of() is 0 when snap, whose
 * manifest hashed to manifest_digest, is the snapshot pub names: that
 * manifest, as many operations as pub says, and tree_snapshot_at() pub's
 * tree, base and history root there. -ENOENT when pub names none,
 * -EKEYREJECTED for another.
 */
int tree_snapshot_parse(const char *body, size_t len,
			struct tree_publication *out);
int tree_snapshot_emit(const struct tree_publication *snap,
		       const struct tree_emit_extra *extra,
		       char **out, size_t *out_len);
int tree_snapshot_append(struct tree_publication *snap,
			 const struct tree_operation *op);
int tree_snapshot_verify(const struct tree_publication *snap,
			 int *bad_op) __must_check;
int tree_snapshot_at(const struct tree_publication *snap, const char *tree_id,
		     __s64 seq, const char *history_root) __must_check;
int tree_snapshot_of(const struct tree_publication *snap,
		     const char *manifest_digest,
		     const struct tree_publication *pub) __must_check;

/*
 * What tree sync checks before it applies anything. An operation has a
 * positive sequence number, a upatch name, add or delete, well-formed
 * digests and the operation digest its fields hash to: 0, -EINVAL, or
 * -EKEYREJECTED for a digest that does not match. A publication names a
 * well-formed parent digest if any, and its operations run from
 * base_seq + 1 to head_seq, or head_seq is base_seq without them. A
 * segment past the first, base_seq above 0, names a well-formed sealed
 * predecessor digest and history root, and may name a snapshot by a
 * well-formed digest, of TREE_MAX_LIVE_OPS operations at most; the first
 * names none of them: 0 or -EINVAL.
 *
 * tree_publication_verify() makes those checks of a publication, and that
 * its tree ID is a name the node can record: 0 or the first failure, with
 * *bad_op, unless NULL, the index of the operation that failed or -1.
 *
 * And it may follow the state the node recorded, NULL for none, with
 * manifest_digest its manifest's: the same tree, a later generation
 * unless it is the same manifest, the parent the node recorded when it is
 * the next generation and names one, and no head before the node's
 * cursor. 0, -EINVAL for another tree, -ERANGE, or TREE_FOLLOWS_WALK when
 * its base lies past the cursor, 0 without a state, and the node must
 * walk back through the sealed segments before it.
 *
 * tree_publication_expected(): pub is of the tree the node's subscription
 * names, tree_id, or the subscription names none, "". 0 or -EINVAL.
 *
 * tree_segment_precedes() is the check of one step of that walk: pred,
 * whose manifest hashed to pred_manifest_digest, is the sealed segment
 * succ names, of the same tree, ending where succ starts, starting before
 * it and of a lower generation. 0 or -ERANGE.
 */
#define TREE_FOLLOWS_WALK 1

int tree_operation_validate(const struct tree_operation *op);
int tree_publication_check(const struct tree_publication *pub);
int tree_publication_verify(const struct tree_publication *pub,
			    int *bad_op) __must_check;
int tree_publication_follows(const struct tree_publication *pub,
			     const struct tree_state *state,
			     const char *manifest_digest);
int tree_publication_expected(const struct tree_publication *pub,
			      const char *tree_id);
/*
 * Add tree_id to the trees pub accepts nodes from: 0, also when it is
 * there already, -EINVAL for what is no tree ID or pub's own, -E2BIG past
 * TREE_MAX_ACCEPTS.
 */
int tree_accepts_add(struct tree_publication *pub, const char *tree_id);
/* Whether pub names tree_id among the trees it accepts nodes from. */
bool tree_publication_accepts(const struct tree_publication *pub,
			      const char *tree_id);
/*
 * Whether node is the TPM name of an attestation key as a publication
 * writes it: 68 lowercase hex digits, the first four 000b. And whether pub
 * is for the node whose attestation key has the name ak_name.
 */
bool tree_node_valid(const char *node);
bool tree_publication_names(const struct tree_publication *pub,
			    const __u8 ak_name[TPM_NAME_LEN]);
int tree_segment_precedes(const struct tree_publication *pred,
			  const char *pred_manifest_digest,
			  const struct tree_publication *succ) __must_check;

/*
 * tree_walk_within() is the limit of that walk: 0 when a node whose cursor
 * is last_seq may walk back to a segment that starts at base_seq,
 * TREE_MAX_JOIN_OPS operations at most from 0 and TREE_MAX_WALK_OPS from
 * any other cursor, -E2BIG past it, -EINVAL for a negative number.
 *
 * tree_history_at() gives the history root at seq of a publication that
 * tree_publication_check() accepts: its base's, 32 zero bytes at 0, over
 * the digests of its operations up to seq. -EINVAL for a seq outside base
 * to head or a malformed root or digest.
 */
int tree_walk_within(__s64 base_seq, __s64 last_seq) __must_check;
int tree_history_at(const struct tree_publication *pub, __s64 seq,
		    __u8 out[32]) __must_check;

/*
 * Evaluate a publication selector against the running node.  An empty
 * selector is an unconstrained wildcard and matches every node.  1 on a
 * match, 0 without one, -errno when the node's labels or kernel config
 * cannot be read.
 */
int tree_selector_matches(const struct tree_selector *selector);

/*
 * The operation tree sync is applying, recorded before it starts so that
 * a sync after a crash reconciles it with the tree eventlog: its
 * sequence number, upatch name and operation digest. Parsing refuses a
 * record that does not have those; reading is -ENOENT for none.
 */
struct tree_pending {
	__s64 seq;
	char id[TREE_STRING_MAX];
	char operation_digest[128];
};

int tree_pending_parse(const char *body, size_t len,
		       struct tree_pending *out);
int tree_pending_read(struct tree_pending *out);
int tree_pending_write(const struct tree_operation *op);
/*
 * Whether an operation did not complete: tree_pending_read() finds a
 * record, or cannot tell, which any failure but -ENOENT is.
 */
bool tree_pending_found(void);

/*
 * A leave in progress, the record of BPM_TREE_LEAVING_PATH: the tree the
 * node is leaving, with the generation, cursor and projection root it
 * left it at, and the tree it leaves it for, with the generation, the
 * manifest and the head of the segment its join of that tree starts at
 * as the leave checked it, which the node records as its state once the
 * left tree's is gone. That segment is the tree's first, with a
 * join_seq of 0 and the two members after it empty, or the one whose
 * snapshot the node joins through: join_seq is then the seq of the
 * snapshot, past 0, with the history root there and the digest of the
 * snapshot's manifest. tree_leaving_read() gives -ENOENT for a node that
 * is leaving no tree.
 */
struct tree_leaving {
	char tree_id[TREE_STRING_MAX];
	__s64 generation;
	__s64 last_seq;
	char projection_root[65];
	char to[TREE_STRING_MAX];
	__s64 join_generation;
	char join_manifest_digest[SHA256_DIGEST_STR_SIZE];
	__s64 join_head_seq;
	__s64 join_seq;
	char join_history_root[65];
	char join_snapshot_digest[SHA256_DIGEST_STR_SIZE];
};

int tree_leaving_parse(const char *body, size_t len,
		       struct tree_leaving *out);
int tree_leaving_read(struct tree_leaving *out);
int tree_leaving_write(const struct tree_leaving *l);
/* The member "leaving" of status and of a sync's report, for the leave l. */
void tree_leaving_emit(struct json_emit *e, const struct tree_leaving *l);

/*
 * The trees a node has left, the record of BPM_TREE_LEFT_PATH: each with
 * the generation and cursor the node left it at, the latest when it left
 * a tree more than once. A node that joins a tree again starts it from
 * the first operation, without the state that refuses an older
 * publication, so this record refuses one in its place.
 *
 * The marks are in the order of each tree's last leave, and the record
 * holds TREE_LEFT_MAX of them: a leave of one more tree drops the mark of
 * the tree left longest ago, which the node then joins as a tree it was
 * never on. A record that refused the leave instead would keep the node
 * on its tree for good.
 *
 * tree_left_read() gives an empty record without the file.
 * tree_left_add() adds the leave l as the last mark, raising the mark of
 * a tree left before and dropping the first one of a full record into
 * *dropped, whose tree_id is otherwise empty. And
 * tree_left_allows() is 0 for a publication the node may join, and
 * -ERANGE for one of a tree it left at a later generation or past its
 * head.
 */
#define TREE_LEFT_MAX 64

struct tree_left_mark {
	char tree_id[TREE_STRING_MAX];
	__s64 generation;
	__s64 last_seq;
};

struct tree_left {
	struct tree_left_mark marks[TREE_LEFT_MAX];
	int n;
};

int tree_left_parse(const char *body, size_t len, struct tree_left *out);
int tree_left_read(struct tree_left *out);
int tree_left_write(const struct tree_left *left);
int tree_left_add(struct tree_left *left, const struct tree_leaving *l,
		  struct tree_left_mark *dropped);
int tree_left_allows(const struct tree_left *left,
		     const struct tree_publication *pub);

/*
 * The upatches the tree's applied adds hold, each by name with the
 * payload its add loaded: state.json carries them beside the cursor, so
 * that the write which moves the cursor past an add or a delete also
 * sets or drops its name. A held archive is loaded again only for an
 * add this still holds.
 */
struct tree_add {
	char	id[TREE_STRING_MAX];
	__u8	payload[32];
};

struct tree_adds {
	struct tree_add	*v;
	size_t		n;
	size_t		cap;
};

int tree_state_read(struct tree_state *out);
/* The adds state.json holds, none without one; tree_adds_free() them. */
int tree_adds_read(struct tree_adds *out);
/* An add of op sets its name to its payload, a delete drops the name. */
int tree_adds_apply(struct tree_adds *adds, const struct tree_operation *op);
void tree_adds_free(struct tree_adds *adds);
int tree_state_write(const struct tree_state *state,
		     const struct tree_adds *adds);
int tree_event_append(__s64 seq, const char *operation_digest,
		      const __u8 projection_root[32]);
int tree_event_replay(__u8 out[32]);
/*
 * Replays the tree eventlog into replay and sets *matches when it equals
 * the projection root of s, which tree_state_read() returned state_rc
 * for: a state that could not be read matches no replay. 0, or
 * tree_event_replay()'s error, leaving *matches as it was.
 */
int tree_eventlog_matches(const struct tree_state *s, int state_rc,
			  __u8 replay[32], bool *matches) __must_check;

enum tree_outcome {
	TREE_OUTCOME_APPLIED = 1,
	TREE_OUTCOME_UNMATCHED = 2,
	TREE_OUTCOME_MODULE_ABSENT = 3,
	/* Where the history of a node that joined through a snapshot starts. */
	TREE_OUTCOME_JOINED = 4,
};

/*
 * The record of a node that joined through a snapshot starts with a
 * line for each operation of the snapshot, which
 * tree_outcome_append_snapshot() adds in rising seq, without a history
 * root. tree_outcomes_join() adds the line of the join after them, with
 * the roots at seq, where the node's history starts: the record has no
 * line of the history below seq, and asking for one is -ERANGE.
 * tree_outcomes_join_resume() keeps the lines of the snapshot's
 * operations up to the one at join_cursor, which a join that stopped
 * committed, and drops every line after them. It is -EBADMSG for a
 * record that has no line at a join_cursor above 0, and -ENOENT without
 * a record unless join_cursor is 0.
 *
 * A writer holds the bpm lock. tree_outcomes_read() gives the outcomes
 * of seq from + 1 through seq to and the roots at from;
 * tree_outcomes_resume() gives the history root at last_seq and drops
 * the lines past it, which a sync that stopped left. Seq 0 has zero
 * roots. Both read the history alone and pass over the lines of a
 * snapshot's operations. Both are -ENOENT without a record unless they
 * ask for no line, and -EBADMSG for one that ends early or is out of
 * order.
 */
int tree_outcome_append(__s64 seq, enum tree_outcome outcome,
			const __u8 projection_root[32],
			const __u8 history_root[32]) __must_check;
int tree_outcome_append_snapshot(__s64 seq, enum tree_outcome outcome,
				 const __u8 projection_root[32]) __must_check;
int tree_outcomes_join(__s64 seq, const __u8 projection_root[32],
		       const __u8 history_root[32]) __must_check;
int tree_outcomes_join_resume(__s64 join_cursor) __must_check;
/*
 * The window of a keepalive, and the operation the node processed right
 * before it: its seq and the projection root after it, or 0 and zero
 * bytes when the window holds every operation the node has processed.
 */
struct tree_window {
	__s64	base_seq;
	__u8	base_root[32];
	/* The operations of the window, those past last_seq included. */
	size_t	n;
};

/*
 * The last window operations of the ones a node processes up to
 * head_seq, in the order it does: the operations of the snapshot it
 * joined through at join_seq, then every seq past join_seq, or every
 * seq from 1 for a join_seq of 0. codes holds window bytes and gets the
 * outcome of each operation of the window up to last_seq, and 0 for the
 * ones after it. -EBADMSG for a record that is not the one of such a
 * node or does not reach last_seq, or when last_seq lies before the
 * window; -ENOENT without a record unless last_seq is 0.
 */
int tree_outcomes_window(__s64 join_seq, __s64 last_seq, __s64 head_seq,
			 size_t window, __u8 *codes,
			 struct tree_window *w) __must_check;
int tree_outcomes_read(__s64 from, __s64 to, __u8 *codes,
		       __u8 projection_root[32],
		       __u8 history_root[32]) __must_check;
int tree_outcomes_resume(__s64 last_seq,
			 __u8 history_root[32]) __must_check;

void tree_emit_status(struct json_emit *e);

/* Whether a tree is configured, in the config image when one is active. */
bool tree_configured(void);

#endif /* SHIRUDO_BPM_TREE_H */

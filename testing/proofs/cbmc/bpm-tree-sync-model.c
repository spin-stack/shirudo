// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * cmd_bpm_tree_sync() of builtin-bpm.c, tree_recover_pending(), the walk
 * back through sealed segments, the base and prefix checks and the loop over
 * the operations included, against the run of the model that
 * testing/proofs/lean4/Shirudo/TreeSync.lean proves never takes a node back.
 * Below sync, the files and the rest of the I/O are stubs that record the
 * write the model names, or fail. For every state, pending record, tree
 * eventlog replay and record of the pending operation this boot, every
 * publication of LEN operations that tree_parse() lets through, at any base,
 * that accepts nodes from up to two trees or holds a count no publication
 * may, with NSEG 2 a sealed segment of LEN operations the registry serves
 * by its digest too, every selector answer and every failure, sync makes the
 * model's writes in the model's order, nothing after a failure or a
 * refusal, all of them when nothing fails, and refuses exactly what the
 * model refuses. bpm-tree-sync-unpublished takes a registry with nothing
 * at the tag instead, which gets no write, and a refusal exactly where the
 * node has a state: the tree has not published. It is a proof of its own
 * because a second call of sync in one harness doubles what CBMC unwinds.
 * Strings are of one byte, as sync only compares them;
 * hashes, hex and paths are stubs the model does not depend on. The
 * functions after the stubs restate the Lean definitions: checked() is
 * Checked, follows() Follows, recover() recover, history_ok() the base and
 * prefix checks and run() run, with its walk and loop. An outcome line
 * carries more here than in the Lean model: its code, 1 or 3 by what the
 * install or the pins say, and the history root, a fold the sync starts
 * from the root its record holds at the cursor. And run() refuses a
 * publication of another tree than the subscription names, one for
 * another node or for none under a subscription bound to the node, and
 * one from before the node left its tree, wherever its cursor is, each
 * before any write, which the Lean run leaves out. The node is asked of
 * the publication at the tag alone, and the TPM only about one that names
 * a node. checked() also holds
 * a publication to the list of trees it accepts nodes from, which Checked
 * leaves out. Sync checks a signature on its first fetch alone, of the
 * tag the subscription names, and fetches every later publication by a
 * digest, checking no signature.
 *
 * A join through a snapshot is left out: a node without a state gets
 * publications that name none, and no state records a join, so sync
 * joins by its walk and the stubs of the snapshot's fetch and of the
 * outcomes' first line are never reached. The walk back to a snapshot
 * that sync makes for such a node before anything is written,
 * tree_join_find(), is in run(): it finds none and refuses where that
 * walk refuses, and its walk is the one sync applies.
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
/*
 * The model's checks run as the C has them; the digest check is a stub.
 * The copy of tree_publication_verify() in util/bpm_tree.c would call the
 * real one, so it is given here as the C has it, with
 * tree_operations_validate() written out, calling the stub.
 */
#define tree_operation_validate tree_operation_validate_unused
#define tree_publication_verify tree_publication_verify_unused
#include "../../../util/bpm_tree.c"
#undef tree_operation_validate
#undef tree_publication_verify
int tree_operation_validate(const struct tree_operation *op);

int tree_publication_verify(const struct tree_publication *pub, int *bad_op)
{
	__s64 before = 0;
	int ret;

	if (bad_op)
		*bad_op = -1;
	if (!bpm_package_name_ok(pub->tree_id))
		return -EINVAL;
	ret = tree_publication_check(pub);
	if (ret)
		return ret;
	for (int i = 0; i < pub->n_operations; i++) {
		const struct tree_operation *op = &pub->operations[i];

		ret = tree_operation_validate(op);
		if (!ret && (op->seq <= before || op->seq > pub->head_seq))
			ret = -EINVAL;
		if (ret) {
			if (bad_op)
				*bad_op = i;
			return ret;
		}
		before = op->seq;
	}
	return 0;
}

#include "../../../builtin-bpm.c"

enum {
	W_PENDING, W_MEASURE, W_APPEND, W_STATE, W_UNLINK, W_OUTCOME,
	W_TRUNCATE, W_KINDS,
};

/*
 * A write and what it carries: the operation, seq, digest or root, state,
 * and for an outcome line its code and the history root.
 */
struct write {
	int		kind;
	int		op;
	__s64		seq;
	__u8		d[32];
	__s64		generation;
	char		manifest[2];
	char		tree_id[2];
	__s64		head_seq;
	__s64		base_seq;
	int		outcome;
	__u8		h[32];
	/* Its place among all the writes the model makes. */
	int		pos;
};

/*
 * NSEG publications: the one the tag names, and with 2 the sealed segment
 * before it. Operation k is the tag's k-th and, from LEN on, the sealed
 * segment's.
 */
#ifndef NSEG
#define NSEG	1
#endif
#define SEG_OPS	(LEN ? LEN : 1)
#define NOPS	(NSEG * SEG_OPS)

/*
 * The model's writes, kept by kind, each with its place among them all:
 * at most a state for each segment, operation, recovery and the end, and
 * of any other kind fewer. A write sync makes is the next of its kind,
 * and it must be the one at the place sync has reached. Looked up in its
 * kind, a write is picked from a few rather than from all of them, as the
 * place sync has reached is any of several once paths have joined.
 */
#define MAX_KIND	(NOPS + NSEG + 2)

static struct write want[W_KINDS][MAX_KIND];
static int n_want_kind[W_KINDS], n_got_kind[W_KINDS];
static int n_got, n_want;
static __u32 fail_at, fail_call;
/*
 * A failure is one the stubs inject, a refusal one sync reports: the
 * model accounts for the second and so must refuse exactly there too.
 */
static bool failed, refused;

/* What the node holds, what the registry serves and what the checks say. */
static bool have_state, have_pending, measured;
static bool status_written;
static __s64 status_due;
static struct tree_state disk_state;
static struct tree_pending disk_pending;
static int replay_kind;		/* 0 -ENOENT, 1 -EINVAL, 2 a root */
static __u8 replay_root[32];
/*
 * Each publication's operations in an object of their own: CBMC reads a
 * pointer that may be into either at the offset it has in each, where in
 * one array the offsets would differ and it would read bytes at an
 * unknown offset from the whole of it, every operation's 13 KB.
 */
static struct tree_operation tag_ops[SEG_OPS];
#if NSEG == 2
static struct tree_operation sealed_ops[SEG_OPS];
#endif
/* The trees a publication of the harness accepts nodes from, at most. */
#define ACCEPTS_MAX	2

static struct tree_publication fetched, sealed;
static char fetched_manifest[2], sealed_manifest[2];
static int fetches;
/* The registry holds nothing at the tag: the tree has not published. */
#ifdef TREE_SYNC_UNPUBLISHED_ONLY
#define UNPUBLISHED	true
#else
#define UNPUBLISHED	false
#endif
static bool sel_match[NOPS], sel_fail[NOPS];
/*
 * The history roots the record holds at the cursor and at any other seq,
 * and what an install finds.
 */
static __u8 disk_history[32], disk_other_history[32];
static bool op_add[NOPS], module_absent[NOPS];
static bool pins_loaded;
static int installing = -1;
static __s64 measure_seq;
static __u8 measure_d[32];

/* A failed I/O stops sync before another modeled I/O call. */
static bool fail_here(void)
{
	bool fail;

	__CPROVER_assert(fail_call <= fail_at,
			 "no I/O call after a failed I/O");
	fail = fail_call++ == fail_at;
	if (fail)
		failed = true;
	return fail;
}

static void copy_short(char dst[2], const char *src)
{
	dst[0] = src[0];
	dst[1] = '\0';
}

static bool same_write(const struct write *a, int k, int j);

/* A write sync makes, checked against the model's at its place. */
static void record(const struct write *w)
{
	int k = w->kind, j = n_got_kind[k];

	__CPROVER_assert(!failed, "nothing written after a failure");
	__CPROVER_assert(!refused, "nothing written after a refusal");
	__CPROVER_assert(n_got < n_want, "no write the model does not make");
	if (n_got < n_want)
		__CPROVER_assert(j < n_want_kind[k] && want[k][j].pos == n_got &&
				 same_write(w, k, j),
				 "the model's write at its place");
	n_got_kind[k]++;
	n_got++;
}

static struct tree_operation *op_at(int k)
{
#if NSEG == 2
	if (k >= SEG_OPS)
		return &sealed_ops[k - SEG_OPS];
#endif
	return &tag_ops[k];
}

/* Which operation a pointer is into, without a division by its size. */
static int op_index(const char *digest)
{
	for (int i = 0; i < NOPS; i++)
		if (digest == op_at(i)->operation_digest)
			return i;
	return -1;
}

static int op_of(const struct tree_operation *op)
{
	for (int i = 0; i < NOPS; i++)
		if (op == op_at(i))
			return i;
	return -1;
}

/*
 * The projection hash, any function of the root and the digest will do,
 * and an operation digest of one byte as 32: hex_encode() and hex_decode()
 * copy the 32 bytes, which the hex proof covers.
 */
static void model_hash(const __u8 *a, const __u8 *b, __u8 *out)
{
	for (int i = 0; i < 32; i++)
		out[i] = (__u8)((a[i] * 3 + b[i] + 1) & 0xff);
}

/* As model_hash(), and another function of the two, as the tag makes it. */
static void model_history(const __u8 *a, const __u8 *b, __u8 *out)
{
	for (int i = 0; i < 32; i++)
		out[i] = (__u8)((a[i] * 5 + b[i] + 7) & 0xff);
}

static void digest_of(const char *s, __u8 out[32])
{
	memset(out, 0, 32);
	out[0] = (__u8)s[0];
}

/* The stubs. */

/*
 * Distinguish the base's status file from the cached artifact when sync
 * opens them to find why an add was skipped.
 */
int strsprintf(char *buf, size_t size, const char *fmt, ...)
{
	buf[0] = !strcmp(fmt, "%s/%s") ? 's' : 'p';
	buf[1] = '\0';
	return 1;
}

bool image_config_active(void)
{
	return true;
}

void *xcalloc(size_t nmemb, size_t size)
{
	static struct trusted_set trusted;
	static struct tree_left left;

	__CPROVER_assert(nmemb == 1 && (size == sizeof(trusted) ||
					size == sizeof(left)),
			 "only the active signing set and the record of the "
			 "trees the node left are allocated");
	if (fail_here())
		return NULL;
	return size == sizeof(trusted) ? (void *)&trusted : (void *)&left;
}

/*
 * The first byte of the name of this node's attestation key, which the
 * hex_encode() below copies, so that it is the one byte of a node's name.
 */
static char this_node;

int tpm_open(struct tpm **out)
{
	__CPROVER_assert(fetched.node[0],
			 "the TPM is asked about a publication for a node alone");
	*out = NULL;
	return fail_here() ? -EIO : 0;
}

int tpm_ak_name(struct tpm *t, __u8 name[TPM_NAME_LEN])
{
	for (int i = 1; i < TPM_NAME_LEN; i++)
		name[i] = 0;
	name[0] = (__u8)this_node;
	return fail_here() ? -EIO : 0;
}

void tpm_close(struct tpm *t)
{
}

/*
 * The record of the trees the node left, which every sync holds the
 * fetched publication against: it refuses it, or not.
 */
static bool left_refuses;

int tree_left_read(struct tree_left *out)
{
	out->n = 0;
	return fail_here() ? -EIO : 0;
}

int tree_left_allows(const struct tree_left *left,
		     const struct tree_publication *pub)
{
	return left_refuses ? -ERANGE : 0;
}

int image_config_root_fd(void)
{
	return 3;
}

int keys_load_image_root(const char *primary, int root_fd,
			 bool with_trusted, struct trusted_set *trusted)
{
	trusted->n = 1;
	return fail_here() ? -EIO : 0;
}

int keys_check_image_set(const struct trusted_set *trusted)
{
	return fail_here() ? -EKEYREJECTED : 0;
}

void xfree(void *p, size_t size)
{
}

int tree_state_read(struct tree_state *out)
{
	*out = disk_state;
	if (!have_state)
		return -ENOENT;
	return fail_here() ? -EIO : 0;
}

int bpm_oci_parse_tree_repo(const char *raw, struct bpm_oci_client *c,
			    char *repository, size_t repository_sz)
{
	repository[0] = '\0';
	return 0;
}

void bpm_oci_client_clear(struct bpm_oci_client *c)
{
}

const char *get_cert_path(void)
{
	return "c";
}

/*
 * The publication a digest of one byte names, as a registry serves it: 0 the
 * tag's, 1 the sealed segment, -1 none.
 */
static int served(char digest)
{
	if (digest == fetched_manifest[0])
		return 0;
	if (NSEG == 2 && digest == sealed_manifest[0])
		return 1;
	return -1;
}

/*
 * The publication and the name served() gives, the tag's for none, and the
 * tag's alone with one segment: CBMC cannot tell that a 0 or -1 is 0 past
 * the check for -1, and would carry the sealed segment's operations and
 * their count into every read.
 */
static struct tree_publication *served_pub(int s)
{
	return NSEG == 2 && s > 0 ? &sealed : &fetched;
}

static char *served_name(int s)
{
	return NSEG == 2 && s > 0 ? sealed_manifest : fetched_manifest;
}

/*
 * The publication is filled on every path, though sync only frees it
 * after a failure: one left as it was there would make the count of
 * operations and where they are unknown to CBMC where sync reads them.
 */
static int serve(int s, struct tree_publication *pub, char *manifest_digest,
		 bool failure)
{
	*pub = *served_pub(s);
	if (failure)
		return -EIO;
	if (s < 0)
		return -ENOENT;
	copy_short(manifest_digest, served_name(s));
	return 0;
}

/*
 * The first fetch is of the tag the subscription names, where the chain
 * of publications starts: the one fetch that checks a signature.
 */
int bpm_tree_fetch_publication(struct bpm_oci_client *c,
			       const char *repository, const char *reference,
			       const char *cert_path,
			       const struct trusted_set *trusted,
			       struct tree_publication *pub,
			       char *manifest_digest, size_t digest_sz)
{
	__CPROVER_assert(!fetches++ && !strcmp(reference, "r"),
			 "sync checks a signature only on the first fetch, of the tag");
	return serve(UNPUBLISHED ? -1 : 0, pub, manifest_digest, fail_here());
}

/*
 * The others name a digest, which sync passes as it is or as "sha256:"
 * and the hex of the byte the decode stub takes, the one byte of a
 * NUL-terminated hex_encode() of it, and check no signature.
 */
int bpm_tree_fetch_named(struct bpm_oci_client *c, const char *repository,
			 const char *named, struct tree_publication *pub,
			 char *manifest_digest, size_t digest_sz)
{
	bool failure = fail_here();

	__CPROVER_assert(fetches++ > 0,
			 "every fetch past the tag is by digest and checks no signature");
	return serve(served(named[str_has_prefix(named, "sha256:")]), pub,
		     manifest_digest, failure);
}

static struct tree_segment walk_store[8];

void *xreallocarray(void *ptr, size_t old_nmemb, size_t new_nmemb,
		    size_t size)
{
	__CPROVER_assert(size == sizeof(struct tree_segment) && new_nmemb <= 8 &&
			 (!ptr || ptr == walk_store),
			 "only the walk's descriptors are reallocated");
	return fail_here() ? NULL : walk_store;
}

bool bpm_package_name_ok(const char *s)
{
	bool ok;

	if (!ok)
		failed = true;
	return ok;
}

int tree_operation_validate(const struct tree_operation *op)
{
	return fail_here() ? -EINVAL : 0;
}

int sha256_digest_decode(const char *digest, __u8 out[32])
{
	digest_of(digest, out);
	return fail_here() ? -EINVAL : 0;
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

/* As util/hex.c has it, over the hex_encode() above. */
void sha256_digest_encode(const __u8 in[32], char out[72])
{
	memcpy(out, "sha256:", 7);
	hex_encode(in, 32, out + 7);
}

int sha256_2(const void *a, size_t a_len, const void *b, size_t b_len,
	     __u8 out[CHAIN_DIGEST_LEN])
{
	model_hash(a, b, out);
	return fail_here() ? -EIO : 0;
}

int tree_pending_read(struct tree_pending *out)
{
	*out = disk_pending;
	if (!have_pending)
		return -ENOENT;
	return fail_here() ? -EIO : 0;
}

int tree_event_replay(__u8 out[32])
{
	memcpy(out, replay_root, 32);
	if (replay_kind == 0)
		return -ENOENT;
	if (replay_kind == 1)
		return -EINVAL;
	memcpy(out, replay_root, 32);
	return 0;
}

int eventlog_tree_op_measured(__s64 seq, const char *operation_digest)
{
	__CPROVER_assert(seq == disk_pending.seq &&
			 !strcmp(operation_digest, disk_pending.operation_digest),
			 "the record looked for is the pending operation's");
	if (fail_here())
		return -EIO;
	return measured;
}

int tree_event_append(__s64 seq, const char *operation_digest,
		      const __u8 projection_root[32])
{
	struct write w = { .kind = W_APPEND, .seq = seq };

	if (fail_here())
		return -EIO;
	w.op = op_index(operation_digest);
	memcpy(w.d, projection_root, 32);
	record(&w);
	return 0;
}

/*
 * The adds state.json carries beside the cursor change only in memory
 * until the state write that commits the cursor writes them too, which
 * the model leaves out: TreeSync tracks the cursor, the logs and the
 * pending record, and the adds decide what a held archive reloads, not
 * what the sync writes or measures.
 */
int tree_adds_read(struct tree_adds *out)
{
	*out = (struct tree_adds){};
	return 0;
}

int tree_adds_apply(struct tree_adds *adds, const struct tree_operation *op)
{
	return 0;
}

void tree_adds_free(struct tree_adds *adds)
{
}

int tree_state_write(const struct tree_state *s, const struct tree_adds *adds)
{
	struct write w = { .kind = W_STATE, .seq = s->last_seq,
			   .generation = s->generation };

	if (fail_here())
		return -EIO;
	if (status_due && s->last_seq == status_due) {
		__CPROVER_assert(status_written,
				 "the status is updated before the cursor commits");
		status_due = 0;
	}
	hex_decode(s->projection_root, w.d, 32);
	copy_short(w.manifest, s->manifest_digest);
	copy_short(w.tree_id, s->tree_id);
	w.head_seq = s->head_seq;
	w.base_seq = s->segment_base_seq;
	record(&w);
	return 0;
}

int bpm_tree_fetch_snapshot(struct bpm_oci_client *c, const char *repository,
			    const struct tree_publication *pub,
			    struct tree_publication *snap)
{
	__CPROVER_assert(false, "no node of the model joins by a snapshot");
	return -ENOENT;
}

int bpm_tree_fetch_snapshot_named(struct bpm_oci_client *c,
				  const char *repository, const char *named,
				  struct tree_publication *snap)
{
	__CPROVER_assert(false, "no node of the model joins by a snapshot");
	return -ENOENT;
}

int tree_outcomes_join(__s64 seq, const __u8 projection_root[32],
		       const __u8 history_root[32])
{
	__CPROVER_assert(false, "no node of the model joins by a snapshot");
	return -EIO;
}

int tree_outcomes_join_resume(__s64 join_cursor)
{
	__CPROVER_assert(false, "no node of the model joins by a snapshot");
	return -EIO;
}

int tree_outcome_append_snapshot(__s64 seq, enum tree_outcome outcome,
				 const __u8 projection_root[32])
{
	__CPROVER_assert(false, "no node of the model joins by a snapshot");
	return -EIO;
}

int tree_outcomes_resume(__s64 last_seq, __u8 history_root[32])
{
	struct write w = { .kind = W_TRUNCATE, .seq = last_seq };

	memset(history_root, 0, 32);
	if (fail_here())
		return -EBADMSG;
	record(&w);
	if (last_seq)
		memcpy(history_root, disk_history, 32);
	return 0;
}

int tree_outcomes_read(__s64 from, __s64 to, __u8 *codes,
		       __u8 projection_root[32], __u8 history_root[32])
{
	__s64 cursor = have_state ? disk_state.last_seq : 0;

	__CPROVER_assert(from == to && !codes,
			 "the roots at one seq are what sync reads");
	if (!from)
		memset(history_root, 0, 32);
	else
		memcpy(history_root, from == cursor ? disk_history :
				     disk_other_history, 32);
	return fail_here() ? -EIO : 0;
}

int chain_history_step(const __u8 prev[32], const __u8 operation_digest[32],
		       __u8 out[32])
{
	model_history(prev, operation_digest, out);
	return fail_here() ? -EIO : 0;
}

int tree_outcome_append(__s64 seq, enum tree_outcome outcome,
			const __u8 projection_root[32],
			const __u8 history_root[32])
{
	struct write w = { .kind = W_OUTCOME, .seq = seq, .outcome = outcome };

	if (fail_here())
		return -EIO;
	if (outcome != TREE_OUTCOME_UNMATCHED) {
		status_due = seq;
		status_written = false;
	}
	memcpy(w.d, projection_root, 32);
	memcpy(w.h, history_root, 32);
	record(&w);
	return 0;
}

int upatch_loaded_pins(const char *name)
{
	return fail_here() ? -EIO : pins_loaded;
}

/* The model's upatches are BPF ones. */
bool java_agent_loaded(const char *name)
{
	return false;
}

int tree_pending_write(const struct tree_operation *op)
{
	struct write w = { .kind = W_PENDING, .op = op_of(op) };

	if (fail_here())
		return -EIO;
	installing = w.op;
	record(&w);
	return 0;
}

/* The C does not look at the unlink of pending.json; the model has it succeed. */
int unlink(const char *path)
{
	struct write w = { .kind = W_UNLINK };

	if (!strcmp(path, BPM_TREE_PENDING_PATH))
		record(&w);
	else if (status_due)
		status_written = true;
	return 0;
}

int tree_selector_matches(const struct tree_selector *selector)
{
	int i = -1;

	for (int k = 0; k < NOPS; k++)
		if (selector == &op_at(k)->selector)
			i = k;
	__CPROVER_assert(i >= 0, "the selector of an operation");
	if (i < 0)
		return -EIO;
	if (sel_fail[i]) {
		failed = true;
		return -EIO;
	}
	return sel_match[i];
}

bool chain_bound(void)
{
	bool bound;

	return bound;
}

int access(const char *path, int mode)
{
	return 0;
}

/*
 * The cache holds every artifact as it was fetched, under the one layer
 * digest the operations name: the model leaves the artifact out.
 */
int read_file(const char *path, size_t max, void *out, size_t *len)
{
	static __u8 blob[2];

	*(__u8 **)out = blob;
	*len = 1;
	return 0;
}

int bpm_sha256_hex(const void *data, size_t len, char *hex, size_t hex_sz)
{
	hex[0] = 'a';
	hex[1] = '\0';
	return 0;
}

/* The cache holds every artifact, so tree_artifact_fetch() is not reached. */
int bpm_oci_url(const struct bpm_oci_client *c, const char *repo,
		const char *kind, const char *ref, char *out, size_t sz)
{
	__CPROVER_assert(false, "sync fetches no artifact the cache holds");
	return -EIO;
}

/* Every string this harness has is of one byte at most. */
void bpm_copy_string(char *dst, size_t dst_sz, const char *src)
{
	__CPROVER_assert(dst_sz >= 2 && (!src[0] || !src[1]),
			 "a string of one byte into room for it");
	dst[0] = src[0];
	dst[1] = '\0';
}

int upatch_open(const char *path, struct upatch *out)
{
	return fail_here() ? -EIO : 0;
}

/*
 * The upatch is the one the operation names, of its kind, unless the
 * registry served another, which sync refuses: a failure, as the model
 * leaves the artifact out.
 */
void upatch_header_name(const struct upatch *u, char out[UPATCH_NAME_MAX + 1])
{
	char id = installing >= 0 && installing < NOPS ?
		  op_at(installing)->id[0] : '\0';
	bool other;
	char a, b;

	out[0] = id;
	out[1] = '\0';
	if (!other)
		return;
	__CPROVER_assume(a != id || b);
	failed = true;
	out[0] = a;
	out[1] = a ? b : '\0';
	out[2] = '\0';
}

bool bpm_digest_matches(const char *want, const char *hex)
{
	bool match;

	if (!match)
		failed = true;
	return match;
}

bool upatch_is_unload(const struct upatch *u)
{
	bool unload = installing >= 0 && installing < NOPS &&
		      !op_add[installing];
	bool other;

	if (other)
		failed = true;
	return other ? !unload : unload;
}

void upatch_close(struct upatch *u)
{
}

/*
 * A held archive is loaded again as the add the state already applied:
 * the state, the outcomes and the register's tree events stay as they are.
 */
int upatch_reload_held(const char *tree, const char *name,
		       const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
		       bool configs)
{
	return 0;
}

/* Whether the base of the config being installed or recovered was skipped. */
static bool base_skipped;

/*
 * The operation pending.json names is the one sync installs. An absent
 * one is a upatch whose module is not loaded, or a config whose base the
 * tree skipped; a config refused for its base otherwise is a failure.
 */
int upatch_install(const char *path, const char *tree)
{
	bool config;
	int ret;

	__CPROVER_assert(installing >= 0 && installing < NOPS,
			 "an install follows its pending record");
	base_skipped = false;
	if (installing >= 0 && installing < NOPS && module_absent[installing]) {
		base_skipped = config;
		return config ? UPATCH_INSTALL_BASE_MISSING :
				UPATCH_INSTALL_TARGET_MISSING;
	}
	__CPROVER_assume(ret == 0 || ret == 1 || ret == -EIO ||
			 ret == UPATCH_INSTALL_BASE_MISSING);
	if (ret)
		failed = true;
	return ret;
}

int seal_open_read(const char *path)
{
	if (fail_here())
		return -EIO;
	return path[0] == 's' && !base_skipped ? -ENOENT : 3;
}

int upatch_open_fd(int fd, struct upatch *out)
{
	return fail_here() ? -EIO : 0;
}

bool upatch_signed_config(const struct upatch *u, struct upatch_config *out)
{
	bool config;

	out->base[0] = 'b';
	out->base[1] = '\0';
	return base_skipped || config;
}

int upatch_remove(const char *path, const char *tree)
{
	int ret;

	__CPROVER_assume(ret == 0 || ret == 1 || ret == -EIO);
	if (ret)
		failed = true;
	return ret;
}

int eventlog_lock(void)
{
	return fail_here() ? -EIO : 3;
}

void eventlog_unlock(int fd)
{
}

int chain_tree_event(__s64 seq, const __u8 operation_digest[32], __u8 event[32])
{
	measure_seq = seq;
	memcpy(measure_d, operation_digest, 32);
	return fail_here() ? -EIO : 0;
}

int chain_extend(const __u8 event[CHAIN_DIGEST_LEN],
		 __u8 out_chain[CHAIN_DIGEST_LEN])
{
	return fail_here() ? -EIO : 0;
}

/* The extend and its eventlog record are one write of the model. */
int eventlog_append(const char *json_line)
{
	struct write w = { .kind = W_MEASURE, .seq = measure_seq };

	if (fail_here())
		return -EIO;
	memcpy(w.d, measure_d, 32);
	record(&w);
	return 0;
}

void eventlog_record_open(struct json_emit *e, const char *type,
			  const __u8 digest[32])
{
}

void json_obj_open(struct json_emit *e)
{
}

void json_obj_open_key(struct json_emit *e, const char *key)
{
}

void json_obj_close(struct json_emit *e)
{
}

void json_kv_string(struct json_emit *e, const char *key, const char *val)
{
}

void json_kv_int(struct json_emit *e, const char *key, __s64 val)
{
}

void json_kv_bool(struct json_emit *e, const char *key, int val)
{
}

void json_kv_null(struct json_emit *e, const char *key)
{
}

/* A dry run alone reports a leave, and stops before the sync of a tree. */
void tree_leaving_emit(struct json_emit *e, const struct tree_leaving *l)
{
	__CPROVER_assert(false, "a sync of a tree reports no leave");
}

bool upatch_name_valid(const char *name)
{
	return true;
}

int seal_mkdir_p(const char *path, mode_t mode)
{
	return fail_here() ? -EIO : 0;
}

int seal_write_file(const char *path, const void *data, size_t len,
		    mode_t mode)
{
	if (fail_here())
		return -EIO;
	if (status_due) {
		__CPROVER_assert(!strcmp(data, base_skipped ?
					 "skipped: base not loaded" :
					 "skipped: module not loaded"),
				 "status records why the add was skipped");
		status_written = true;
	}
	return 0;
}

int printf(const char *fmt, ...)
{
	return 0;
}

void pr_err(const char *fmt, ...)
{
	refused = true;
}

void pr_warn(const char *fmt, ...)
{
}

char *strerror(int err)
{
	return "e";
}

const char *strerrorname_np(int err)
{
	return "E";
}

/* The model. */

struct mstate {
	char		tree_id[2];
	__s64		generation;
	__s64		last_seq;
	__u8		root[32];
	char		manifest[2];
	__s64		head_seq;
	__s64		base_seq;
	/* Not in state.json: the history root sync holds at last_seq. */
	__u8		hist[32];
};

/*
 * Each write is put together on its own and stored in want[] once: n_want
 * is symbolic past a branch, and CBMC turns a store at a symbolic index
 * into one to every entry, so a store per byte multiplies the program many
 * times over. Each index is stored once, into the zeros want[] starts as.
 */
static void expect(struct write *w)
{
	int k = w->kind;

	__CPROVER_assert(n_want_kind[k] < MAX_KIND, "expected write log fits");
	w->pos = n_want++;
	want[k][n_want_kind[k]++] = *w;
}

static void want_write(int kind, int op, __s64 seq, const __u8 *d,
		       const struct mstate *st)
{
	struct write w = { .kind = kind, .op = op,
			   .seq = st ? st->last_seq : seq };

	if (d)
		for (int i = 0; i < 32; i++)
			w.d[i] = d[i];
	if (st) {
		for (int i = 0; i < 32; i++)
			w.d[i] = st->root[i];
		w.generation = st->generation;
		w.manifest[0] = st->manifest[0];
		w.tree_id[0] = st->tree_id[0];
		w.head_seq = st->head_seq;
		w.base_seq = st->base_seq;
	}
	expect(&w);
}

static void want_outcome(__s64 seq, int outcome, const __u8 *root,
			 const __u8 *hist)
{
	struct write w = { .kind = W_OUTCOME, .seq = seq, .outcome = outcome };

	for (int i = 0; i < 32; i++)
		w.d[i] = root[i];
	for (int i = 0; i < 32; i++)
		w.h[i] = hist[i];
	expect(&w);
}

/*
 * want[k][j] by its indices, not a pointer: CBMC takes a pointer to an
 * entry at an index it does not know for one into any entry of want.
 */
static bool same_history(const struct write *actual, int k, int j)
{
	for (int i = 0; i < 32; i++)
		if (actual->h[i] != want[k][j].h[i])
			return false;
	return true;
}

static bool same_digest(const struct write *actual, int k, int j)
{
	for (int i = 0; i < 32; i++)
		if (actual->d[i] != want[k][j].d[i])
			return false;
	return true;
}

static bool same_write(const struct write *a, int k, int j)
{
	switch (a->kind) {
	case W_PENDING:
		return a->op == want[k][j].op;
	case W_MEASURE:
		return a->seq == want[k][j].seq && same_digest(a, k, j);
	case W_APPEND:
		return a->op == want[k][j].op &&
		       a->seq == want[k][j].seq && same_digest(a, k, j);
	case W_STATE:
		return a->seq == want[k][j].seq &&
		       a->generation == want[k][j].generation &&
		       same_digest(a, k, j) &&
		       a->manifest[0] == want[k][j].manifest[0] &&
		       a->manifest[1] == want[k][j].manifest[1] &&
		       a->tree_id[0] == want[k][j].tree_id[0] &&
		       a->tree_id[1] == want[k][j].tree_id[1] &&
		       a->head_seq == want[k][j].head_seq &&
		       a->base_seq == want[k][j].base_seq;
	case W_OUTCOME:
		return a->seq == want[k][j].seq &&
		       a->outcome == want[k][j].outcome &&
		       same_digest(a, k, j) && same_history(a, k, j);
	case W_TRUNCATE:
		return a->seq == want[k][j].seq;
	default:
		return true;
	}
}

/*
 * tree_accepts_valid(): as many trees as a publication may hold, each
 * another tree than its own and named once. Which names are tree IDs is
 * the stub's answer, and a name it refuses counts as a failure.
 */
static bool accepts_pub(const struct tree_publication *p)
{
	if (p->n_accepts < 0 || p->n_accepts > TREE_MAX_ACCEPTS)
		return false;
	for (int i = 0; i < p->n_accepts; i++) {
		if (p->accepts[i][0] == p->tree_id[0])
			return false;
		for (int j = 0; j < i; j++) {
			if (p->accepts[i][0] == p->accepts[j][0])
				return false;
		}
	}
	return true;
}

/*
 * Checked: the numbers of tree_publication_check() and the base keys,
 * present past base 0 and absent at it, the snapshot it names, only past
 * base 0 and with a count within the limit, and the trees it accepts
 * nodes from. Their form is the decode stubs', which accept any; the generation
 * tree_parse() keeps from 0.
 */
static bool checked_pub(const struct tree_publication *p)
{
	int n = p->n_operations;

	if (p->generation < 0 || p->base_seq < 0 || !accepts_pub(p))
		return false;
	if (!p->base_seq && (p->segment_manifest_digest[0] ||
			     p->history_root[0]))
		return false;
	if (!p->snapshot_manifest_digest[0] ? p->snapshot_operations != 0 :
	    !p->base_seq || p->snapshot_operations < 0 ||
	    p->snapshot_operations > TREE_MAX_LIVE_OPS)
		return false;
	if (n && (p->operations[0].seq != p->base_seq + 1 ||
		  p->head_seq != p->operations[n - 1].seq))
		return false;
	return n || p->head_seq == p->base_seq;
}

static bool checked(void)
{
	return checked_pub(&fetched);
}

/*
 * tree_publication_follows(): -1 for a refusal, 0 when the publication
 * follows the state, Follows, and 1 for a walk back to its base.
 */
static int follows_pub(const struct tree_publication *p, const char *m,
		       const struct mstate *s)
{
	bool same;

	if (!s)
		return p->base_seq ? 1 : 0;
	same = !strcmp(s->manifest, m);
	if (strcmp(s->tree_id, p->tree_id) ||
	    (!same && p->generation <= s->generation) ||
	    (!same && p->generation - 1 == s->generation &&
	     p->parent_manifest_digest[0] &&
	     strcmp(p->parent_manifest_digest, s->manifest)) ||
	    p->head_seq < s->last_seq)
		return -1;
	return p->base_seq > s->last_seq ? 1 : 0;
}

static bool follows(const struct mstate *s)
{
	return follows_pub(&fetched, fetched_manifest, s) == 0;
}

/* tree_walk_within() with the limits of util/bpm_tree.h. */
static bool within(__s64 base, __s64 last)
{
	return base >= 0 && last >= 0 &&
	       base - last <= (last ? TREE_MAX_WALK_OPS : TREE_MAX_JOIN_OPS);
}

/* tree_segment_precedes() of the publication the walk fetched. */
static bool precedes(const struct tree_publication *pred, const char *m,
		     const struct tree_publication *succ)
{
	return succ->base_seq > 0 &&
	       !strcmp(succ->segment_manifest_digest, m) &&
	       !strcmp(pred->tree_id, succ->tree_id) &&
	       pred->head_seq == succ->base_seq &&
	       pred->base_seq < succ->base_seq &&
	       pred->generation < succ->generation;
}

/*
 * The base check and the prefix check: the node's history root at the
 * segment's base, the one sync holds when the base is its cursor and the
 * record's otherwise, is the segment's, and the segment's operations up to
 * the cursor fold from it to the one sync holds. No state records a join,
 * so the sync runs the base check for every segment, as here.
 */
static bool history_ok(const struct tree_publication *p,
		       const struct mstate *st)
{
	__u8 node[32], doc[32], d[32];

	if (p->base_seq == st->last_seq)
		memcpy(node, st->hist, 32);
	else if (!p->base_seq)
		memset(node, 0, 32);
	else
		memcpy(node, p->base_seq == (have_state ? disk_state.last_seq : 0) ?
		       disk_history : disk_other_history, 32);
	memset(doc, 0, 32);
	if (p->base_seq)
		for (int i = 0; i < 32; i++)
			doc[i] = (__u8)p->history_root[i];
	if (memcmp(node, doc, 32))
		return false;
	for (int i = 0; i < p->n_operations; i++) {
		if (p->operations[i].seq > st->last_seq)
			break;
		digest_of(p->operations[i].operation_digest, d);
		model_history(doc, d, doc);
	}
	return !memcmp(doc, st->hist, 32);
}

/*
 * What recovery writes once the pending operation is applied and its line
 * is in the tree eventlog: a line for each operation the stopped sync passed
 * over, the operation's own, the state and the unlink.
 */
static void want_recovered(struct mstate *st, const struct tree_publication *p,
			   const struct tree_operation *o, const __u8 *d,
			   const __u8 *next)
{
	int index = op_of(o);
	__u8 passed[32];

	for (int i = 0; i < p->n_operations; i++) {
		const struct tree_operation *q = &p->operations[i];

		if (q->seq >= o->seq)
			break;
		if (q->seq <= st->last_seq)
			continue;
		digest_of(q->operation_digest, passed);
		model_history(st->hist, passed, st->hist);
		want_outcome(q->seq, TREE_OUTCOME_UNMATCHED, st->root,
			     st->hist);
	}
	model_history(st->hist, d, st->hist);
	want_outcome(o->seq, index >= 0 && op_add[index] && !pins_loaded ?
		     TREE_OUTCOME_MODULE_ABSENT : TREE_OUTCOME_APPLIED,
		     next, st->hist);
	memcpy(st->root, next, 32);
	st->last_seq = o->seq;
	want_write(W_STATE, 0, 0, NULL, st);
	want_write(W_UNLINK, 0, 0, NULL, NULL);
}

/* false for a refusal before it writes anything. */
static bool recover_in(struct mstate *st, const struct tree_publication *p)
{
	const struct tree_operation *o = NULL;
	__u8 d[32], next[32];

	if (!have_pending)
		return true;
	if (disk_pending.seq <= st->last_seq) {
		want_write(W_UNLINK, 0, 0, NULL, NULL);
		return true;
	}
	for (int i = 0; i < p->n_operations; i++) {
		const struct tree_operation *q = &p->operations[i];

		if (q->seq == disk_pending.seq &&
		    !strcmp(q->id, disk_pending.id) &&
		    !strcmp(q->operation_digest,
			    disk_pending.operation_digest)) {
			o = q;
			break;
		}
	}
	if (!o)
		return false;
	digest_of(disk_pending.operation_digest, d);
	model_hash(st->root, d, next);
	if (replay_kind == 1)
		return false;
	if (replay_kind == 2 && !memcmp(replay_root, next, 32)) {
		want_recovered(st, p, o, d, next);
		return true;
	}
	if (replay_kind == 2 && memcmp(replay_root, st->root, 32))
		return false;
	if (!measured)
		return true;
	want_write(W_APPEND, op_of(o), o->seq, next, NULL);
	want_recovered(st, p, o, d, next);
	return true;
}

static bool recover(struct mstate *st)
{
	return recover_in(st, &fetched);
}

/* The loop over one publication's operations. */
static void loop(struct mstate *st, const struct tree_publication *p)
{
	__u8 d[32];

	for (int i = 0; i < p->n_operations; i++) {
		const struct tree_operation *o = &p->operations[i];
		int k = op_of(o);

		if (o->seq <= st->last_seq)
			continue;
		digest_of(o->operation_digest, d);
		if (!sel_match[k]) {
			model_history(st->hist, d, st->hist);
			want_outcome(o->seq, TREE_OUTCOME_UNMATCHED, st->root,
				     st->hist);
			st->last_seq = o->seq;
			continue;
		}
		want_write(W_PENDING, k, 0, NULL, NULL);
		want_write(W_MEASURE, k, o->seq, d, NULL);
		model_hash(st->root, d, st->root);
		want_write(W_APPEND, k, o->seq, st->root, NULL);
		model_history(st->hist, d, st->hist);
		want_outcome(o->seq, op_add[k] && module_absent[k] ?
			     TREE_OUTCOME_MODULE_ABSENT : TREE_OUTCOME_APPLIED,
			     st->root, st->hist);
		st->last_seq = o->seq;
		want_write(W_STATE, 0, 0, NULL, st);
		want_write(W_UNLINK, 0, 0, NULL, NULL);
	}
}

/* The subscription sync is given: it names a tree, or none. */
static struct bpm_tree_config subscription = {
	.endpoint = "e",
	.reference = "r",
};

/*
 * tree_join_find() for a node without a state: back from the tag to seq
 * 0, as no publication names a snapshot, counted from the tag's base,
 * and then the limit of a walk from seq 0. Its walk is the one sync
 * applies, so run() walks the same segments again without a fetch.
 */
static bool join_find(void)
{
	const struct tree_publication *succ = &fetched;
	int n = 0;

	while (succ->base_seq > 0) {
		int s;

		if (!within(fetched.base_seq - succ->base_seq, 0))
			return false;
		s = served(succ->segment_manifest_digest[0]);
		if (s < 0)
			return false;
		if (!checked_pub(served_pub(s)) ||
		    !precedes(served_pub(s), served_name(s), succ))
			return false;
		__CPROVER_assert(++n <= NSEG, "a join's walk passes each segment once");
		succ = served_pub(s);
	}
	return within(fetched.base_seq, 0);
}

/* tree_node_check() of the publication at the tag. */
static bool for_this_node(void)
{
	return fetched.node[0] ? fetched.node[0] == this_node :
				 !subscription.node_bound;
}

static bool run(void)
{
	const struct tree_publication *walk[NSEG + 1];
	const char *names[NSEG + 1];
	const struct tree_publication *succ = &fetched;
	bool have = have_state;
	struct mstate st;
	__s64 cursor;
	int n = 0;

	/* The node's state, or the fresh one sync starts from without it. */
	st.tree_id[0] = have_state ? disk_state.tree_id[0] : fetched.tree_id[0];
	st.tree_id[1] = '\0';
	st.generation = have_state ? disk_state.generation : 0;
	st.last_seq = have_state ? disk_state.last_seq : 0;
	for (int i = 0; i < 32; i++)
		st.root[i] = have_state ? (__u8)disk_state.projection_root[i] : '0';
	st.manifest[0] = have_state ? disk_state.manifest_digest[0] : '\0';
	st.manifest[1] = '\0';
	st.head_seq = have_state ? disk_state.head_seq : 0;
	st.base_seq = have_state ? disk_state.segment_base_seq : 0;
	if (st.last_seq)
		memcpy(st.hist, disk_history, 32);
	else
		memset(st.hist, 0, 32);
	if (!checked() ||
	    (subscription.tree_id[0] &&
	     subscription.tree_id[0] != fetched.tree_id[0]) ||
	    !for_this_node() ||
	    follows_pub(&fetched, fetched_manifest, have ? &st : NULL) < 0 ||
	    left_refuses || (!have_state && !join_find()))
		return false;
	want_write(W_TRUNCATE, 0, st.last_seq, NULL, NULL);
	/* Back to the segment the cursor lies in. */
	cursor = st.last_seq;
	walk[n] = &fetched;
	names[n++] = fetched_manifest;
	while (succ->base_seq > cursor) {
		int s;

		if (!within(succ->base_seq, cursor))
			return false;
		s = served(succ->segment_manifest_digest[0]);
		if (s < 0)
			return false;
		if (!checked_pub(served_pub(s)) ||
		    !precedes(served_pub(s), served_name(s), succ))
			return false;
		__CPROVER_assert(n <= NSEG, "a walk passes each segment once");
		walk[n] = served_pub(s);
		names[n++] = served_name(s);
		succ = walk[n - 1];
	}
	/* Forwards, the oldest first. */
	for (int k = n - 1; k >= 0; k--) {
		const struct tree_publication *p = walk[k];

		if (follows_pub(p, names[k], have ? &st : NULL) ||
		    !history_ok(p, &st))
			return false;
		if (k == n - 1 && !recover_in(&st, p))
			return false;
		st.generation = p->generation;
		copy_short(st.manifest, names[k]);
		st.head_seq = p->head_seq;
		st.base_seq = p->base_seq;
		have = true;
		want_write(W_STATE, 0, 0, NULL, &st);
		loop(&st, p);
	}
	want_write(W_STATE, 0, 0, NULL, &st);
	return true;
}

/*
 * A string of one byte, or none when it may be empty: sync compares these
 * strings for equality alone, which one byte tells, and its loops then end
 * at a byte the solver knows.
 */
static void any_name(char *s, bool may_be_empty)
{
	char c;

	__CPROVER_assume(c || may_be_empty);
	s[0] = c;
	s[1] = '\0';
}

/*
 * What tree_parse() lets through, which the fetch stub stands for: the
 * publication of the operations from first on, and its manifest digest.
 */
static void any_one(struct tree_publication *out, int first, char *manifest)
{
	struct tree_publication pub;
	int accepts;

	pub.operations = op_at(first);
	pub.operations_capacity = 0;
	pub.n_operations = LEN;
	any_name(pub.tree_id, false);
	/* None, one or two trees, or a count on either side of the limits. */
	__CPROVER_assume(accepts >= -1 && (accepts <= ACCEPTS_MAX ||
					   accepts == TREE_MAX_ACCEPTS + 1));
	pub.n_accepts = accepts;
	for (int i = 0; i < ACCEPTS_MAX; i++)
		any_name(pub.accepts[i], false);
	any_name(pub.node, true);
	any_name(pub.parent_manifest_digest, true);
	any_name(pub.segment_manifest_digest, true);
	/* hex_decode() reads the first 32 bytes of a root verbatim. */
	pub.history_root[32] = '\0';
	any_name(pub.snapshot_manifest_digest, true);
	__CPROVER_assume(have_state || !pub.snapshot_manifest_digest[0]);
	__CPROVER_assume(pub.generation >= 0 && pub.generation != INT64_MAX &&
			 pub.base_seq >= 0 && pub.head_seq >= pub.base_seq &&
			 pub.head_seq != INT64_MAX);
	*out = pub;
	for (int i = first; i < first + LEN; i++) {
		struct tree_operation *o = op_at(i);
		bool add, match, fail, absent;
		__s64 seq;

		__CPROVER_assume(seq > 0 && (i == first || seq - 1 == op_at(i - 1)->seq));
		o->seq = seq;
		any_name(o->id, false);
		any_name(o->operation_digest, false);
		/* Byte by byte: CBMC's memcpy() misreads one of two literals. */
		for (int k = 0; k < 7; k++)
			o->op[k] = add ? "add\0\0\0"[k] : "delete"[k];
		memcpy(o->artifact.layer_digest, "sha256:a", 9);
		any_name(o->artifact.payload_sha256, false);
		sel_match[i] = match;
		sel_fail[i] = fail;
		op_add[i] = add;
		module_absent[i] = absent;
	}
	any_name(manifest, false);
}

static void any_publication(void)
{
	any_one(&fetched, 0, fetched_manifest);
#if NSEG == 2
	any_one(&sealed, LEN, sealed_manifest);
#endif
}

/*
 * What the node holds, every byte sync compares written on its own, and
 * zero where the node has no such file, as the readers leave it.
 */
static void any_node(void)
{
	bool state_there, pending_there, op_measured, loaded, skipped;
	__s64 generation, last_seq, seq, head_seq, base_seq;
	char tree, manifest, id, digest;
	int replay;

	have_state = state_there;
	have_pending = pending_there;
	measured = op_measured;
	pins_loaded = loaded;
	base_skipped = skipped;
	disk_state.tree_id[0] = state_there ? tree : '\0';
	disk_state.manifest_digest[0] = state_there ? manifest : '\0';
	disk_state.generation = state_there ? generation : 0;
	disk_state.last_seq = state_there ? last_seq : 0;
	disk_state.head_seq = state_there ? head_seq : 0;
	disk_state.segment_base_seq = state_there ? base_seq : 0;
	for (int i = 0; i < 32; i++) {
		__u8 b, h, o;

		disk_state.projection_root[i] = state_there ? (char)b : '\0';
		disk_history[i] = h;
		disk_other_history[i] = o;
	}
	__CPROVER_assume(seq > 0 && id && digest);
	disk_pending.seq = pending_there ? seq : 0;
	disk_pending.id[0] = pending_there ? id : '\0';
	disk_pending.operation_digest[0] = pending_there ? digest : '\0';
	__CPROVER_assume(replay >= 0 && replay <= 2);
	replay_kind = replay;
}

/* Recovery only asks whether replay equals the previous or next root. */
static void any_replay_root(void)
{
	__u8 previous[32], digest[32], next[32], other = 0;
	int relation;

	if (!have_pending || replay_kind != 2)
		return;
	if (have_state)
		memcpy(previous, disk_state.projection_root, sizeof(previous));
	else
		memset(previous, '0', sizeof(previous));
	digest_of(disk_pending.operation_digest, digest);
	model_hash(previous, digest, next);
	__CPROVER_assume(relation >= 0 && relation <= 2);
	if (relation == 1)
		memcpy(replay_root, next, sizeof(replay_root));
	else
		memcpy(replay_root, previous, sizeof(replay_root));
	if (relation != 2)
		return;
	if (other == previous[0] || other == next[0])
		other = 1;
	if (other == previous[0] || other == next[0])
		other = 2;
	__CPROVER_assert(other != previous[0] && other != next[0],
			 "the third replay class differs from both roots");
	replay_root[0] = other;
}

void harness(void)
{
	__u32 first_failure;
	bool accepted, refuses, bound;
	char node;
	int ret;

	fail_at = first_failure;
	left_refuses = refuses;
	any_node();
#ifdef TREE_SYNC_APPLICATION_ONLY
	__CPROVER_assume(!have_pending);
#elif defined(TREE_SYNC_PENDING_ONLY)
	__CPROVER_assume(have_pending);
#endif
	any_publication();
	any_replay_root();
	any_name(subscription.tree_id, true);
	subscription.node_bound = bound;
	__CPROVER_assume(node);
	this_node = node;
#ifdef TREE_SYNC_UNPUBLISHED_ONLY
	accepted = !have_state;
#else
	accepted = run();
#endif
	ret = cmd_bpm_tree_sync(&subscription, false, NULL);
	__CPROVER_assert(failed || n_got == n_want,
			 "all of them when nothing fails");
	__CPROVER_assert(failed || (ret == 0) == accepted,
			 "a refusal exactly where the model refuses");
#if NSEG == 2
	if (!ret && !failed && n_got_kind[W_PENDING] == 2)
		__CPROVER_assert(installing == 0,
				 "the last matched operation is the tag's when both match");
#endif
}

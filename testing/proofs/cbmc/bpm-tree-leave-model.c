// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tree_leave_run() of builtin-bpm.c, which makes or finishes the leave of
 * a upatch tree, with the files, the TPM and the upatches below it stubs
 * that record what it does to them, or fail. From every state a stopped
 * leave can be in, with the tree's directory there or gone, a sealed
 * archive directory there or not that holds up to two archives, listed
 * in either order beside a held one, each recording the tree left,
 * another tree or none, loaded with its payload, loaded otherwise or not
 * loaded, what is loaded a config upatch or not, a read that does not
 * fail, one whose record cannot be read and one that is no upatch, and
 * for every first failing call or none: it takes away exactly the
 * archives that record the tree left, the loaded configs first and each
 * part in name order, each once, and unloads what is loaded with their
 * payload, before it measures the leave; it leaves every other archive
 * and what is loaded under its name
 * alone; it fails, with nothing taken away or measured, while an
 * archive's record cannot be read or an archive of the tree is no
 * upatch; it measures the leave once, and not again when the leave is
 * this boot's last tree record; it marks the tree as left only once the
 * leave is measured, renames the tree's directory away only once it is
 * marked, writes the state of the tree joined, at the segment the record
 * names, with nothing applied and with the join through a snapshot the
 * record names or none, only once the left tree's directory is gone, and
 * removes the record of the leave last, with that state there; it does
 * nothing after a call that failed, and returns that failure. A run that
 * finds the state of the tree joined takes nothing away and removes the
 * record, and one that cannot read that state makes every step again. A
 * second run that nothing fails then ends with the left tree's directory
 * and the record gone, the node on the tree joined, no archive of the left
 * tree on the node, and the leave measured as often as one run would have.
 * A run that the TPM extended for and whose eventlog append then failed
 * has no second run here: the register is then ahead of the log, which
 * every command refuses on until the next boot.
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

#define ITEMS	2
#define JOIN_GENERATION	7
#define JOIN_HEAD	3
/* The seq of the snapshot a leave joins through, or 0 for none. */
#define JOIN_SEQ	2
/* The descriptors of the archive directory, an archive and the tree's directory. */
#define ARCHIVES_FD	6
#define ARCHIVE_FD	7
#define TREE_DIR_FD	8

static __u32 fail_at, fail_call;
static bool failed;

/*
 * The node: the left tree's directory and the name it is renamed to, the
 * state of the tree joined, which is a directory under the first name
 * again, the record, the archives and the register. Archive k is filed
 * under the letter 'a' + k and records the tree left ('a'), another tree
 * ('b') or none (0).
 */
static bool dir_present, left_present, intent_present, joined;
static bool by_snapshot;
static bool state_unreadable, archives_present;
static bool archived[ITEMS], loaded[ITEMS], other_payload[ITEMS];
static bool no_record[ITEMS], garbage[ITEMS];
static bool config[ITEMS], asked_config[ITEMS];
static char records[ITEMS];
static bool swapped;
static bool leave_measured, marked, torn;
static int extends, last_unloaded;

/* A failed call stops the run before another one. */
static bool fail_here(void)
{
	bool fail;

	__CPROVER_assert(!failed, "nothing after a call that failed");
	fail = fail_call++ == fail_at;
	if (fail)
		failed = true;
	return fail;
}

/* Whether item k is loaded with the payload of its archive. */
static bool loaded_as(int k)
{
	return loaded[k] && !other_payload[k];
}

/* Whether the node holds an archive k that records the tree left. */
static bool of_the_tree(int k)
{
	return archived[k] && records[k] == 'a';
}

/* Whether the archive k stops a listing of the archives. */
static bool unreadable(int k)
{
	return archived[k] && (no_record[k] || (of_the_tree(k) && garbage[k]));
}

void pr_err(const char *fmt, ...)
{
}

void pr_warn(const char *fmt, ...)
{
}

void pr_audit(const char *fmt, ...)
{
}

char *strerror(int err)
{
	return "e";
}

/* The tree's directory, below the state root: the left tree's or the joined one's. */
int state_dir_open(const char *rel, bool create)
{
	__CPROVER_assert(!create, "the leave makes no tree directory");
	if (fail_here())
		return -EIO;
	return dir_present || joined ? TREE_DIR_FD : -ENOENT;
}

/*
 * The archive directory: a held archive, which a leave passes over, then
 * the archives the node holds, in either order.
 */
static int dir_object, entry_at, opened;
static struct dirent dir_entry;

int upatch_archives_open(bool create)
{
	__CPROVER_assert(dir_present || joined,
			 "the archives are listed while a tree's directory is there");
	if (fail_here())
		return -EIO;
	return archives_present ? ARCHIVES_FD : -ENOENT;
}

DIR *fdopendir(int fd)
{
	__CPROVER_assert(fd == ARCHIVES_FD, "the archive directory opened");
	if (fail_here()) {
		errno = EIO;
		return NULL;
	}
	entry_at = 0;
	return (DIR *)&dir_object;
}

struct dirent *readdir(DIR *dir)
{
	int at, k;

	for (at = entry_at++; at <= ITEMS; at = entry_at++) {
		if (!at) {
			memcpy(dir_entry.d_name, "a.upatch.held",
			       sizeof("a.upatch.held"));
			return &dir_entry;
		}
		k = swapped ? ITEMS - at : at - 1;
		if (!archived[k])
			continue;
		dir_entry.d_name[0] = (char)('a' + k);
		memcpy(dir_entry.d_name + 1, ".upatch", sizeof(".upatch"));
		return &dir_entry;
	}
	return NULL;
}

int closedir(DIR *dir)
{
	return 0;
}

/* string.c proves both; the names here are one letter and a suffix. */
bool name_has_suffix(const char *name, size_t len, const char *suffix)
{
	return len == sizeof(".upatch") && name[1] == '.' && name[len - 1] == 'h';
}

int span_to_str(char *dst, size_t cap, const void *src, size_t len)
{
	__CPROVER_assert(len == 1, "the name an archive is filed under");
	dst[0] = *(const char *)src;
	dst[1] = '\0';
	return 0;
}

bool upatch_name_valid(const char *name)
{
	return true;
}

int upatch_archive_tree(int dir, const char *name, bool held,
			char tree[TREE_ID_MAX])
{
	int k = name[0] - 'a';

	__CPROVER_assert(dir == ARCHIVES_FD && !held && k >= 0 && k < ITEMS &&
			 archived[k], "an archive the directory listed");
	if (fail_here())
		return -EIO;
	if (no_record[k])
		return -EXDEV;
	if (!records[k])
		return -ENODATA;
	tree[0] = records[k];
	tree[1] = '\0';
	return 0;
}

int upatch_archive_open_at(int dir, const char *name, bool held)
{
	int k = name[0] - 'a';

	__CPROVER_assert(dir == ARCHIVES_FD && !held && k >= 0 && k < ITEMS &&
			 of_the_tree(k), "only an archive of the tree left is read");
	if (fail_here())
		return -EIO;
	opened = k;
	return ARCHIVE_FD;
}

int upatch_open_fd(int fd, struct upatch *u)
{
	__CPROVER_assert(fd == ARCHIVE_FD, "the archive opened");
	if (garbage[opened])
		return -EINVAL;
	u->hdr.type = UPATCH_TYPE_SIGNED_BPF;
	memset(u->hdr.payload_sha256, 'a' + opened, 32);
	return 0;
}

void upatch_close(struct upatch *u)
{
}

static struct tree_leave_item item_store[ITEMS];

void *xcalloc(size_t nmemb, size_t size)
{
	static struct tree_left left;

	if (fail_here())
		return NULL;
	if (nmemb == 1 && size == sizeof(left))
		return &left;
	__CPROVER_assert(nmemb == MEASURED_MAX &&
			 size == sizeof(struct tree_leave_item),
			 "the items and the record of trees left alone");
	return item_store;
}

void xfree(void *p, size_t size)
{
}

/* Two items at most reach the sort: the one compare decides their order. */
void qsort(void *base, size_t nmemb, size_t size,
	   int (*compar)(const void *, const void *))
{
	struct tree_leave_item *items = base, tmp;

	__CPROVER_assert(nmemb <= ITEMS && size == sizeof(*items),
			 "the items the archives gave");
	if (nmemb == 2 && compar(&items[0], &items[1]) > 0) {
		tmp = items[0];
		items[0] = items[1];
		items[1] = tmp;
	}
}

int upatch_pin_config(const char *name, struct upatch_config *out)
{
	int k = name[0] - 'a';

	asked_config[k] = config[k] && loaded[k];
	return asked_config[k] ? 0 : -ENOENT;
}

/* The configs leave first, then the rest, each in name order. */
static int leave_rank(int k)
{
	return (asked_config[k] ? 0 : ITEMS) + k;
}

/*
 * upatch_leave() takes the archive away, and the upatch when it is loaded
 * with the archive's payload. It checks again, under the register lock,
 * that the archive records the tree; here it is asked of no other.
 */
int upatch_leave(const char *tree, const char *name, __u32 type,
		 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	int k = name[0] - 'a';

	__CPROVER_assert(tree[0] == 'a' && !tree[1], "for the tree it leaves");
	__CPROVER_assert(k >= 0 && k < ITEMS && of_the_tree(k) &&
			 payload[0] == (__u8)name[0] && payload[31] == payload[0],
			 "only an archive of the tree, with its payload");
	__CPROVER_assert(leave_rank(k) > last_unloaded,
			 "the configs first, each part in name order, each once");
	__CPROVER_assert(!extends, "every unload before the leave is measured");
	if (fail_here())
		return -EIO;
	last_unloaded = leave_rank(k);
	archived[k] = false;
	if (!loaded_as(k))
		return 0;
	loaded[k] = false;
	return 1;
}

int eventlog_lock(void)
{
	return fail_here() ? -EIO : 3;
}

void eventlog_unlock(int fd)
{
}

int eventlog_tree_leave_last(const char *tree_id, __s64 last_seq,
			     const char *projection_root)
{
	if (fail_here())
		return -EIO;
	return leave_measured;
}

int hex_decode(const char *hex, __u8 *out, size_t n)
{
	return 0;
}

void hex_encode(const __u8 *in, size_t n, char *out)
{
	out[0] = '\0';
}

int chain_tree_leave_event(const char *tree_id, __s64 last_seq,
			   const __u8 projection_root[32], __u8 event[32])
{
	return 0;
}

void eventlog_record_open(struct json_emit *e, const char *type,
			  const __u8 digest[32])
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

int chain_extend(const __u8 event[CHAIN_DIGEST_LEN], __u8 chain[32])
{
	int k;

	for (k = 0; k < ITEMS; k++)
		__CPROVER_assert(!dir_present || !of_the_tree(k),
				 "measured once the node holds nothing of the tree");
	__CPROVER_assert(!leave_measured, "not measured a second time");
	if (fail_here())
		return -EIO;
	extends++;
	torn = true;
	return 0;
}

int eventlog_append(const char *json_line)
{
	__CPROVER_assert(torn, "the record of an extend just made");
	if (fail_here())
		return -EIO;
	torn = false;
	leave_measured = true;
	return 0;
}

int tree_left_read(struct tree_left *out)
{
	out->n = 0;
	return fail_here() ? -EIO : 0;
}

int tree_left_add(struct tree_left *left, const struct tree_leaving *l,
		  struct tree_left_mark *dropped)
{
	*dropped = (struct tree_left_mark){};
	return 0;
}

int tree_left_write(const struct tree_left *left)
{
	__CPROVER_assert(leave_measured, "marked once the leave is measured");
	if (fail_here())
		return -EIO;
	marked = true;
	return 0;
}

int state_root_open(void)
{
	return fail_here() ? -EIO : 4;
}

int seal_open_child(int parent, const char *name, int flags)
{
	return fail_here() ? -EIO : 5;
}

int close(int fd)
{
	return 0;
}

int bpm_pkg_remove_at(int parent, const char *name)
{
	if (!left_present)
		return -ENOENT;
	if (fail_here())
		return -EIO;
	left_present = false;
	return 0;
}

/* bpm-oci-strings proves the copy; the strings here have one byte. */
void bpm_copy_string(char *dst, size_t dst_sz, const char *src)
{
	dst[0] = src[0];
	dst[1] = '\0';
}

int tree_state_read(struct tree_state *out)
{
	*out = (struct tree_state){};
	if ((!dir_present && !joined) || state_unreadable)
		return dir_present || joined ? -EIO : -ENOENT;
	out->tree_id[0] = joined ? 'b' : 'a';
	return 0;
}

int tree_state_write(const struct tree_state *s)
{
	__CPROVER_assert(!dir_present && !left_present,
			 "the tree joined is recorded once the left one's state is gone");
	__CPROVER_assert(s->schema == 1 && s->tree_id[0] == 'b' &&
			 !s->tree_id[1] && !s->last_seq &&
			 s->generation == JOIN_GENERATION &&
			 s->head_seq == JOIN_HEAD &&
			 s->manifest_digest[0] == 'm' &&
			 s->projection_root[0] == '0' &&
			 s->projection_root[63] == '0' &&
			 !s->projection_root[64],
			 "at the segment the record names, with nothing applied");
	if (by_snapshot)
		__CPROVER_assert(s->segment_base_seq == JOIN_SEQ &&
				 s->join_seq == JOIN_SEQ && !s->join_cursor &&
				 s->join_history_root[0] == 'h' &&
				 !s->join_history_root[1] &&
				 s->join_manifest_digest[0] == 's' &&
				 !s->join_manifest_digest[1],
				 "as a join through the snapshot the record names, not begun");
	else
		__CPROVER_assert(!s->segment_base_seq && !s->join_seq &&
				 !s->join_cursor &&
				 !s->join_history_root[0] &&
				 !s->join_manifest_digest[0],
				 "or as a join from the first segment");
	if (fail_here())
		return -EIO;
	joined = true;
	return 0;
}

int renameat(int from_dir, const char *from, int to_dir, const char *to)
{
	if (!dir_present && !joined) {
		errno = ENOENT;
		return -1;
	}
	__CPROVER_assert(marked, "the tree's state goes once it is marked left");
	__CPROVER_assert(!left_present, "onto no leftover of an earlier leave");
	if (fail_here()) {
		errno = EIO;
		return -1;
	}
	dir_present = false;
	joined = false;
	left_present = true;
	return 0;
}

int fsync(int fd)
{
	if (fail_here()) {
		errno = EIO;
		return -1;
	}
	return 0;
}

int unlinkat(int dir, const char *name, int flags)
{
	__CPROVER_assert(!dir_present && !left_present && joined,
			 "the record of the leave goes last, with the node on the tree joined");
	if (!intent_present) {
		errno = ENOENT;
		return -1;
	}
	if (fail_here()) {
		errno = EIO;
		return -1;
	}
	intent_present = false;
	return 0;
}

/* Any state a leave that was recorded and then stopped can be in. */
static void any_leave(void)
{
	bool dir, left, measured, mark, join, archives;
	int k;

	/* The rename moves the directory; both names never hold it. */
	__CPROVER_assume(!(dir && left));
	/* The state of the tree joined follows the removal of the left one's. */
	__CPROVER_assume(!join || (!dir && !left && measured && mark));
	/* The mark follows the measurement, and the rename the mark. */
	__CPROVER_assume(!mark || measured);
	__CPROVER_assume(dir || (measured && mark));
	dir_present = dir;
	left_present = left;
	joined = join;
	intent_present = true;
	leave_measured = measured;
	marked = mark;
	archives_present = archives;
	for (k = 0; k < ITEMS; k++) {
		bool archive, is_loaded, other, unread, no_upatch, is_config;
		char tree;

		__CPROVER_assume(tree == 'a' || tree == 'b' || !tree);
		__CPROVER_assume(archives || !archive);
		archived[k] = archive;
		records[k] = tree;
		loaded[k] = is_loaded;
		config[k] = is_config;
		asked_config[k] = false;
		other_payload[k] = other;
		no_record[k] = unread;
		garbage[k] = no_upatch;
		/* What is measured as left holds no archive of the tree. */
		__CPROVER_assume(!measured || !of_the_tree(k));
	}
	last_unloaded = -1;
	extends = 0;
	torn = false;
}

/* Whether an archive the node holds stops the listing. */
static bool listing_stopped(void)
{
	int k;

	for (k = 0; k < ITEMS; k++) {
		if (unreadable(k))
			return true;
	}
	return false;
}

/* Whether archive k and its upatch are as they were before the run. */
static bool archives_were[ITEMS], loaded_were[ITEMS];

static void others_stay(void)
{
	int k;

	for (k = 0; k < ITEMS; k++)
		__CPROVER_assert(records[k] == 'a' ||
				 (archived[k] == archives_were[k] &&
				  loaded[k] == loaded_were[k]),
				 "an archive of another tree or of none stays, and so does its upatch");
}

void harness(void)
{
	struct tree_leaving l = { .tree_id = "a", .to = "b",
				  .join_generation = JOIN_GENERATION,
				  .join_manifest_digest = "m",
				  .join_head_seq = JOIN_HEAD };
	bool order, due, no_state, no_state_again, steps, snapshot;
	__u32 first_failure;
	int ret, k;

	by_snapshot = snapshot;
	if (by_snapshot) {
		l.join_seq = JOIN_SEQ;
		l.join_history_root[0] = 'h';
		l.join_snapshot_digest[0] = 's';
	}
	any_leave();
	for (k = 0; k < ITEMS; k++) {
		archives_were[k] = archived[k];
		loaded_were[k] = loaded[k];
	}
	state_unreadable = no_state;
	swapped = order;
	due = dir_present && !leave_measured;
	fail_at = first_failure;
	fail_call = 0;
	failed = false;
	/* The steps run again unless the state of the tree joined is read. */
	steps = dir_present || (joined && no_state);
	ret = tree_leave_run(&l);
	others_stay();
	if (steps && listing_stopped()) {
		__CPROVER_assert(ret && intent_present &&
				 last_unloaded == -1 && !extends,
				 "an archive that cannot be read stops the leave whole");
		return;
	}
	__CPROVER_assert(failed == (ret != 0),
			 "fails exactly when a call below it failed");
	if (!failed) {
		__CPROVER_assert(!dir_present && !left_present &&
				 !intent_present && joined,
				 "a leave nothing stops is over, on the tree joined");
		__CPROVER_assert(extends == due,
				 "measured once, unless it was before");
		return;
	}
	__CPROVER_assume(!torn);
	/* Such an archive stops every run that lists the archives, as above. */
	__CPROVER_assume(!listing_stopped());

	/* The next sync finishes what this one left. */
	fail_at = UINT32_MAX;
	fail_call = 0;
	failed = false;
	last_unloaded = -1;
	state_unreadable = no_state_again;
	ret = tree_leave_run(&l);
	__CPROVER_assert(!ret && !dir_present && !left_present &&
			 !intent_present && joined,
			 "a second run finishes the leave, on the tree joined");
	for (k = 0; k < ITEMS; k++)
		__CPROVER_assert(!of_the_tree(k),
				 "with no archive of the tree left on the node");
	others_stay();
	__CPROVER_assert(extends == due, "and the leave measured once");
}

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Target-side upatch tree state: selector matching, persisted cursor,
 * event log and the dedicated TPM projection chain.
 */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <zlib.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "bpm_oci.h"
#include "bpm_tree.h"
#include "chain.h"
#include "crypto.h"
#include "identity.h"
#include "io.h"
#include "json.h"
#include "kconfig.h"
#include "kernel_build_id.h"
#include "kernel_release.h"
#include "log.h"
#include "malloc.h"
#include "paths.h"
#include "seal.h"

static int kv_add(struct tree_kv *dst, int *n, int max,
		  const char *key, const char *value)
{
	if (*n >= max)
		return -E2BIG;
	if (strscpy(dst[*n].key, key, sizeof(dst[0].key)) < 0 ||
	    strscpy(dst[*n].value, value, sizeof(dst[0].value)) < 0)
		return -ENOSPC;
	(*n)++;
	return 0;
}

static const char *kv_value(const struct tree_kv *v, int n,
			    const char *key)
{
	for (int i = 0; i < n; i++) {
		if (!strcmp(v[i].key, key))
			return v[i].value;
	}
	return NULL;
}

static int selector_values_match(const struct tree_selector_kv *v,
				 const char *want)
{
	if (!v || !want)
		return 0;
	for (int i = 0; i < v->n_values; i++) {
		if (!strcmp(v->values[i], want))
			return 1;
	}
	return 0;
}

bool tree_configured(void)
{
	int fd;

	if (!image_config_active())
		return access(BPM_TREE_ETC_PATH, R_OK) == 0;
	fd = image_open(IMAGE_TREE_CONF, O_RDONLY);
	if (fd < 0)
		return false;
	close(fd);
	return true;
}

/* The stream is consumed and closed. */
static int read_config_stream(FILE *f, struct tree_kv *out, int *n,
			      int max)
{
	size_t capacity = 0;
	char *line = NULL;
	int got, ret = 0;

	*n = 0;
	while ((got = read_text_line(f, &line, &capacity, 511)) != 0) {
		char *start = line, *end, *eq;

		if (got < 0) {
			ret = got;
			break;
		}

		while (*start && isspace((__u8)*start))
			start++;
		if (*start == '#' || *start == '\0')
			continue;
		end = start + strlen(start);
		while (end > start && isspace((__u8)end[-1]))
			*--end = '\0';
		eq = strchr(start, '=');
		if (!eq)
			continue;
		*eq++ = '\0';
		while (*eq && isspace((__u8)*eq))
			eq++;
		ret = kv_add(out, n, max, start, eq);
		if (ret)
			break;
	}
	libc_free(line);
	fclose(f);
	return ret;
}

static int read_config_file(const char *path, struct tree_kv *out,
			    int *n, int max)
{
	FILE *f = fopen(path, "re");

	*n = 0;
	if (!f)
		return -errno;
	return read_config_stream(f, out, n, max);
}

static int read_config_fd(int fd, struct tree_kv *out, int *n,
			  int max)
{
	FILE *f = fdopen(fd, "r");

	if (!f) {
		int ret = -errno;

		close(fd);
		return ret;
	}
	return read_config_stream(f, out, n, max);
}

/*
 * The kernel config can contain thousands of entries.  Index only the
 * selector keys, then scan the complete config once and retain matching
 * values.  This avoids both an arbitrary config-entry cap and an O(N*M)
 * lookup for N config entries and M selector keys.
 */
#define TREE_SELECTOR_HASH_SIZE 128

static __u32 selector_hash(const char *key)
{
	__u32 hash = 2166136261u;

	for (; *key; key++)
		hash = (hash ^ (__u8)*key) * 16777619u;
	return hash;
}

static void selector_hash_build(const struct tree_selector *s,
				int slots[TREE_SELECTOR_HASH_SIZE])
{
	memset(slots, 0xff, sizeof(int) * TREE_SELECTOR_HASH_SIZE);
	for (int i = 0; i < s->n_kconfig; i++) {
		__u32 slot = selector_hash(s->kconfig[i].key) &
			(TREE_SELECTOR_HASH_SIZE - 1);

		while (slots[slot] >= 0 &&
		       strcmp(s->kconfig[slots[slot]].key, s->kconfig[i].key))
			slot = (slot + 1) & (TREE_SELECTOR_HASH_SIZE - 1);
		if (slots[slot] < 0)
			slots[slot] = i;
	}
}

static int selector_hash_find(const struct tree_selector *s,
			      const int slots[TREE_SELECTOR_HASH_SIZE],
			      const char *key)
{
	__u32 slot = selector_hash(key) &
		(TREE_SELECTOR_HASH_SIZE - 1);

	for (int probes = 0; probes < TREE_SELECTOR_HASH_SIZE;
	     probes++, slot = (slot + 1) &
	     (TREE_SELECTOR_HASH_SIZE - 1)) {
		if (slots[slot] < 0)
			return -1;
		if (!strcmp(s->kconfig[slots[slot]].key, key))
			return slots[slot];
	}
	return -1;
}

static int selector_config_line(char *line, const struct tree_selector *s,
				const int slots[TREE_SELECTOR_HASH_SIZE],
				char values[][TREE_STRING_MAX],
				bool found[])
{
	const char *key, *value;
	int index;

	if (!kconfig_line(line, &key, &value))
		return 0;
	index = selector_hash_find(s, slots, key);
	if (index < 0)
		return 0;
	if (strscpy(values[index], value, TREE_STRING_MAX) < 0)
		return -ENOSPC;
	found[index] = true;
	return 0;
}

#define KCONFIG_MAX	(4U << 20)	/* a distribution's is some 300 KiB */

/*
 * The one gzip member of the len bytes at in, with nothing behind it,
 * into *out, NUL-terminated, of *cap + 1 bytes. Not through gzgets():
 * zlib 1.3.2 reads on past the end of a member into a next one, finds
 * that cut short, and has gzclose() fail the whole file for it.
 */
static int gunzip(char *in, size_t len, char **out, size_t *out_len,
		  size_t *cap)
{
	size_t have = 0, size = 0, want;
	z_stream z = {};
	char *buf = NULL, *grown;
	int zret, ret = 0;

	if (inflateInit2(&z, 16 + MAX_WBITS) != Z_OK)
		return -ENOMEM;
	z.next_in = (Bytef *)in;
	z.avail_in = (uInt)len;
	do {
		if (have == size) {
			if (size >= KCONFIG_MAX) {
				ret = -EFBIG;
				break;
			}
			want = min(size ? size * 2 : 65536U, KCONFIG_MAX);
			grown = xreallocarray(buf, size ? size + 1 : 0, want + 1, 1);
			if (!grown) {
				ret = -ENOMEM;
				break;
			}
			buf = grown;
			size = want;
		}
		z.next_out = (Bytef *)buf + have;
		z.avail_out = (uInt)(size - have);
		zret = inflate(&z, Z_NO_FLUSH);
		have = size - z.avail_out;
		if (zret == Z_MEM_ERROR)
			ret = -ENOMEM;
		else if (zret != Z_OK && zret != Z_STREAM_END)
			ret = -EINVAL;
	} while (!ret && zret != Z_STREAM_END);
	if (!ret && z.avail_in)
		ret = -EINVAL;
	inflateEnd(&z);
	if (ret) {
		xfree(buf, size ? size + 1 : 0);
		return ret;
	}
	buf[have] = '\0';
	*out = buf;
	*out_len = have;
	*cap = size + 1;
	return 0;
}

/*
 * A line of sizeof(line) bytes or more with its newline is skipped whole,
 * as a part from the middle of a long string value would read as an
 * option of its own: its option reads as not set. A text with a NUL is
 * no config: the line that holds it would read as what stands ahead of
 * the NUL.
 */
static int selector_config_text(const char *text, size_t len,
				const struct tree_selector *s,
				const int slots[TREE_SELECTOR_HASH_SIZE],
				char values[][TREE_STRING_MAX], bool found[])
{
	char line[KCONFIG_LINE_MAX + 1];
	size_t off, n;
	int ret;

	for (off = 0; off < len; off += n + 1) {
		const char *nl = memchr(text + off, '\n', len - off);

		n = nl ? (size_t)(nl - text) - off : len - off;
		ret = span_to_str(line, sizeof(line), text + off, n);
		if (ret == -E2BIG)
			continue;
		if (!ret)
			ret = selector_config_line(line, s, slots, values,
						   found);
		if (ret)
			return ret;
	}
	return 0;
}

static int read_selector_config_file(const char *path,
				     const struct tree_selector *s,
				     const int slots[TREE_SELECTOR_HASH_SIZE],
				     char values[][TREE_STRING_MAX],
				     bool found[], bool gz)
{
	size_t len, text_len, cap;
	char *raw, *text;
	int ret;

	ret = read_file(path, KCONFIG_MAX, &raw, &len);
	if (ret)
		return ret;
	if (gz) {
		ret = gunzip(raw, len, &text, &text_len, &cap);
		xfree(raw, len + 1);
		if (ret)
			return ret;
	} else {
		text = raw;
		text_len = len;
		cap = len + 1;
	}
	ret = selector_config_text(text, text_len, s, slots, values, found);
	xfree(text, cap);
	return ret;
}

int tree_selector_matches(const struct tree_selector *s)
{
	struct utsname u;
	struct tree_kv labels[TREE_MAX_LABELS];
	char cfg_values[TREE_MAX_KCONFIG][TREE_STRING_MAX];
	int cfg_slots[TREE_SELECTOR_HASH_SIZE];
	bool cfg_found[TREE_MAX_KCONFIG] = {};
	int nl = 0, config_rc, ret;
	const char *v;
	char path[PATH_MAX];
	bool matched, config_any;

	/*
	 * An empty selector is the tree's explicit wildcard.  Evaluate this
	 * before consulting node metadata so an unconstrained operation is
	 * still applicable if uname(2) is unavailable.
	 */
	if (!s)
		return 0;
	if (!s->n_kernel_release_prefix && !s->n_kernel_build_id && !s->n_architecture &&
	    !s->n_kconfig && !s->n_labels)
		return 1;
	if (uname(&u) != 0)
		return 0;
	if (s->n_kernel_release_prefix) {
		matched = false;
		for (int i = 0; i < s->n_kernel_release_prefix; i++) {
			if (kernel_release_prefix_matches(u.release,
							  s->kernel_release_prefix[i])) {
				matched = true;
				break;
			}
		}
		if (!matched)
			return 0;
	}
	if (s->n_kernel_build_id) {
		char build_id[KERNEL_BUILD_ID_STRING_MAX];

		/*
		 * A selector carrying a build ID is deliberately fail-closed
		 * when the running kernel does not publish a GNU build ID.
		 */
		if (kernel_build_id_read(build_id))
			return 0;
		matched = false;
		for (int i = 0; i < s->n_kernel_build_id; i++) {
			if (!strcmp(build_id, s->kernel_build_id[i])) {
				matched = true;
				break;
			}
		}
		if (!matched)
			return 0;
	}
	if (s->n_architecture) {
		matched = false;
		for (int i = 0; i < s->n_architecture; i++) {
			if (!strcmp(u.machine, s->architecture[i])) {
				matched = true;
				break;
			}
		}
		if (!matched)
			return 0;
	}
	if (s->n_kconfig) {
		selector_hash_build(s, cfg_slots);
		config_rc = read_selector_config_file("/proc/config.gz", s,
						      cfg_slots, cfg_values, cfg_found,
						      true);
		config_any = false;
		for (int i = 0; i < s->n_kconfig; i++) {
			if (cfg_found[i])
				config_any = true;
		}
		if (config_rc || !config_any) {
			memset(cfg_found, 0, sizeof(cfg_found));
			if (strsprintf(path, sizeof(path), "/boot/config-%s",
				       u.release) < 0)
				return -ENAMETOOLONG;
			ret = read_selector_config_file(path, s, cfg_slots,
							cfg_values, cfg_found,
							false);
			/*
			 * No config to show, or a value longer than any
			 * selector names, matches nothing; a config that
			 * cannot be read is no answer, and the sync must not
			 * move past the operation on it.
			 */
			if (ret == -ENOENT || ret == -ENOSPC)
				return config_rc && config_rc != -ENOENT &&
				       config_rc != -ENOSPC ? config_rc : 0;
			if (ret)
				return ret;
		}
		/*
		 * The config is read into the first entry of a key, so a key
		 * named twice is matched there: left unfound, the operation
		 * was skipped and the tree moved past it for good.
		 */
		for (int i = 0; i < s->n_kconfig; i++) {
			int k = selector_hash_find(s, cfg_slots,
						   s->kconfig[i].key);

			if (k < 0 || !cfg_found[k] ||
			    !selector_values_match(&s->kconfig[i], cfg_values[k]))
				return 0;
		}
	}
	if (s->n_labels) {
		if (image_config_active()) {
			int fd = image_open(IMAGE_NODE_LABELS,
					    O_RDONLY);

			if (fd == -ENOENT)
				return 0;
			if (fd < 0)
				return fd;
			ret = read_config_fd(fd, labels, &nl, ARRAY_SIZE(labels));
		} else {
			ret = read_config_file("/etc/shirudo/node.labels",
					       labels, &nl, ARRAY_SIZE(labels));
		}
		if (ret == -ENOENT)
			return 0;
		if (ret)
			return ret;
		for (int i = 0; i < s->n_labels; i++) {
			v = kv_value(labels, nl, s->labels[i].key);
			if (!v || !selector_values_match(&s->labels[i], v))
				return 0;
		}
	}
	return 1;
}

/*
 * The file name of the state directory rel, which path names, below the
 * state root init sealed: with enforcement active, the one
 * state_dir_open() reaches without crossing a mount. read_fd() walks
 * path again by name, and a mount made after the open can hide it
 * there: the file was open, so that is -ESTALE, never -ENOENT, which a
 * caller takes for no such file.
 */
static int state_child_read(const char *rel, const char *name,
			    const char *path, size_t max, void *body,
			    size_t *len)
{
	int active, dir, fd, ret;

	active = enforcement_active();
	if (active <= 0)
		return active ? active : read_file(path, max, body, len);
	dir = state_dir_open(rel, false);
	if (dir < 0)
		return dir;
	fd = seal_open_child(dir, name, O_RDONLY | O_NONBLOCK);
	close(dir);
	if (fd < 0)
		return fd;
	ret = read_fd(fd, path, max, body, len);
	close(fd);
	return ret == -ENOENT ? -ESTALE : ret;
}

/* Before enforcement: by path, the directory made first. */
static int tree_path_write(const char *path, const void *data, size_t len,
			   bool append)
{
	const char *slash = strrchr(path, '/');
	char dir[PATH_MAX];
	int ret;

	if (!slash || (size_t)(slash - path) >= sizeof(dir))
		return -EINVAL;
	memcpy(dir, path, slash - path);
	dir[slash - path] = '\0';
	ret = seal_mkdir_p(dir, 0700);
	if (ret) {
		pr_err("tree state mkdir %s: %s", dir, strerror(-ret));
		return ret;
	}
	return append ? seal_append_line(path, data, len) :
			seal_write_file(path, data, len, 0600);
}

/*
 * Replace, or with append add the line data to, the file name of the
 * state directory rel, which path names, as state_child_read() reads it:
 * with enforcement active, through the directory state_dir_open() makes
 * below the state root, so that a mount over that directory or the file
 * fails the write instead of taking it elsewhere: -EXDEV, or -EBUSY for
 * the rename of a replacement onto a file bound over.
 */
static int state_child_write(const char *rel, const char *name,
			     const char *path, const void *data, size_t len,
			     bool append)
{
	int active, dir, ret;

	active = enforcement_active();
	if (active <= 0)
		return active ? active : tree_path_write(path, data, len,
							 append);
	dir = state_dir_open(rel, true);
	if (dir < 0)
		return dir;
	ret = append ? seal_append_line_at(dir, name, data, len) :
		       seal_write_file_at(dir, name, data, len, 0600);
	close(dir);
	return ret;
}

/* hex is exactly 64 hex digits: a SHA-256 digest. */
static bool hex32_valid(const char *hex)
{
	__u8 raw[32];

	return !hex_decode(hex, raw, sizeof(raw));
}

int tree_pending_parse(const char *body, size_t len,
		       struct tree_pending *out)
{
	__s64 schema = 0;
	struct json_field fields[] = {
		{ "schema", JSON_T_INT, &schema, 0, 0, NULL, 0 },
		{ "seq", JSON_T_INT, &out->seq, 0, 0, NULL, 0 },
		{ "id", JSON_T_STRING, out->id, sizeof(out->id), 0, NULL, 0 },
		{ "operation_digest", JSON_T_STRING, out->operation_digest,
		  sizeof(out->operation_digest), 0, NULL, 0 },
	};
	__u8 digest[32];
	int ret;

	*out = (struct tree_pending){};
	ret = json_parse(body, len, fields, ARRAY_SIZE(fields));
	if (!ret && (schema != 1 || out->seq <= 0 ||
		     !upatch_name_valid(out->id) ||
		     sha256_digest_decode(out->operation_digest, digest)))
		ret = -EINVAL;
	return ret;
}

int tree_pending_read(struct tree_pending *out)
{
	size_t len;
	char *body;
	int ret;

	ret = state_child_read("bpm/upatch-tree", "pending.json",
			       BPM_TREE_PENDING_PATH, 64u * 1024u, &body, &len);
	if (ret)
		return ret;
	ret = tree_pending_parse(body, len, out);
	xfree(body, len + 1);
	return ret;
}

bool tree_pending_found(void)
{
	struct tree_pending p;

	return tree_pending_read(&p) != -ENOENT;
}

int tree_pending_write(const struct tree_operation *op)
{
	char buf[1024];
	struct json_emit e = { .buf = buf, .cap = sizeof(buf) };

	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_int(&e, "seq", op->seq);
	json_kv_string(&e, "id", op->id);
	json_kv_string(&e, "operation_digest", op->operation_digest);
	json_obj_close(&e);
	if (e.err)
		return e.err;
	return state_child_write("bpm/upatch-tree", "pending.json",
				 BPM_TREE_PENDING_PATH, buf, e.len, false);
}

/*
 * The snapshot a leave joins through is recorded whole, at a seq within
 * the segment that names it, or as seq 0 and nothing else.
 */
static bool tree_leaving_snapshot_valid(const struct tree_leaving *l)
{
	__u8 digest[32];

	if (!l->join_seq)
		return !l->join_history_root[0] && !l->join_snapshot_digest[0];
	return l->join_seq > 0 && l->join_seq <= l->join_head_seq &&
	       hex32_valid(l->join_history_root) &&
	       !sha256_digest_decode(l->join_snapshot_digest, digest);
}

int tree_leaving_parse(const char *body, size_t len,
		       struct tree_leaving *out)
{
	__s64 schema = 0;
	struct json_field fields[] = {
		{ "schema", JSON_T_INT, &schema, 0, 0, NULL, 0 },
		{ "tree_id", JSON_T_STRING, out->tree_id,
		  sizeof(out->tree_id), 0, NULL, 0 },
		{ "generation", JSON_T_INT, &out->generation, 0, 0, NULL, 0 },
		{ "last_seq", JSON_T_INT, &out->last_seq, 0, 0, NULL, 0 },
		{ "projection_root", JSON_T_STRING, out->projection_root,
		  sizeof(out->projection_root), 0, NULL, 0 },
		{ "to", JSON_T_STRING, out->to, sizeof(out->to), 0, NULL, 0 },
		{ "join_generation", JSON_T_INT, &out->join_generation, 0, 0,
		  NULL, 0 },
		{ "join_manifest_digest", JSON_T_STRING,
		  out->join_manifest_digest,
		  sizeof(out->join_manifest_digest), 0, NULL, 0 },
		{ "join_head_seq", JSON_T_INT, &out->join_head_seq, 0, 0, NULL,
		  0 },
		{ "join_seq", JSON_T_INT, &out->join_seq, 0, 0, NULL, 0 },
		{ "join_history_root", JSON_T_STRING, out->join_history_root,
		  sizeof(out->join_history_root), 0, NULL, 0 },
		{ "join_snapshot_digest", JSON_T_STRING,
		  out->join_snapshot_digest,
		  sizeof(out->join_snapshot_digest), 0, NULL, 0 },
	};
	__u8 digest[32];
	size_t i;
	int ret;

	*out = (struct tree_leaving){};
	ret = json_parse(body, len, fields, ARRAY_SIZE(fields));
	if (ret)
		return ret;
	for (i = 0; i < ARRAY_SIZE(fields); i++) {
		if (!fields[i].seen)
			return -EINVAL;
	}
	if (schema != 1 || out->generation < 0 || out->last_seq < 0 ||
	    !bpm_package_name_ok(out->tree_id) ||
	    !bpm_package_name_ok(out->to) || !strcmp(out->tree_id, out->to) ||
	    !hex32_valid(out->projection_root) || out->join_generation < 0 ||
	    out->join_head_seq < 0 ||
	    sha256_digest_decode(out->join_manifest_digest, digest) ||
	    !tree_leaving_snapshot_valid(out))
		return -EINVAL;
	return 0;
}

int tree_leaving_read(struct tree_leaving *out)
{
	size_t len;
	char *body;
	int ret;

	ret = state_child_read("bpm", BPM_TREE_LEAVING_NAME,
			       BPM_TREE_LEAVING_PATH, 64u * 1024u, &body, &len);
	if (ret)
		return ret;
	ret = tree_leaving_parse(body, len, out);
	xfree(body, len + 1);
	return ret;
}

int tree_leaving_write(const struct tree_leaving *l)
{
	char buf[1024];
	struct json_emit e = { .buf = buf, .cap = sizeof(buf) };
	int ret;

	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string(&e, "tree_id", l->tree_id);
	json_kv_int(&e, "generation", l->generation);
	json_kv_int(&e, "last_seq", l->last_seq);
	json_kv_string(&e, "projection_root", l->projection_root);
	json_kv_string(&e, "to", l->to);
	json_kv_int(&e, "join_generation", l->join_generation);
	json_kv_string(&e, "join_manifest_digest", l->join_manifest_digest);
	json_kv_int(&e, "join_head_seq", l->join_head_seq);
	json_kv_int(&e, "join_seq", l->join_seq);
	json_kv_string(&e, "join_history_root", l->join_history_root);
	json_kv_string(&e, "join_snapshot_digest", l->join_snapshot_digest);
	json_obj_close(&e);
	if (e.err)
		return e.err;
	ret = seal_mkdir_p(BPM_VAR_DIR, 0700);
	if (ret)
		return ret;
	return seal_write_file(BPM_TREE_LEAVING_PATH, buf, e.len, 0600);
}

/* The mark one element of "trees" is parsed into, for that element only. */
struct left_entry {
	struct tree_left	*left;
	struct tree_left_mark	mark;
	const struct json_field	*fields;
};

/* Where left holds tree_id, or -1. */
static int left_find(const struct tree_left *left, const char *tree_id)
{
	int i;

	for (i = 0; i < left->n; i++) {
		if (!strcmp(left->marks[i].tree_id, tree_id))
			return i;
	}
	return -1;
}

static int left_entry(void *arg)
{
	struct left_entry *e = arg;
	struct tree_left *left = e->left;
	int ret = 0;

	if (!e->fields[0].seen || !e->fields[1].seen || !e->fields[2].seen ||
	    !bpm_package_name_ok(e->mark.tree_id) || e->mark.generation < 0 ||
	    e->mark.last_seq < 0 || left_find(left, e->mark.tree_id) >= 0)
		ret = -EINVAL;
	else if (left->n == TREE_LEFT_MAX)
		ret = -E2BIG;
	else
		left->marks[left->n++] = e->mark;
	e->mark = (struct tree_left_mark){};
	return ret;
}

int tree_left_parse(const char *body, size_t len, struct tree_left *out)
{
	struct left_entry entry = { .left = out };
	struct json_field mark[] = {
		{ "tree_id", JSON_T_STRING, entry.mark.tree_id,
		  sizeof(entry.mark.tree_id), 0, NULL, 0 },
		{ "generation", JSON_T_INT, &entry.mark.generation, 0, 0,
		  NULL, 0 },
		{ "last_seq", JSON_T_INT, &entry.mark.last_seq, 0, 0, NULL,
		  0 },
	};
	struct json_array trees = { left_entry, &entry };
	__s64 schema = 0;
	struct json_field fields[] = {
		{ "schema", JSON_T_INT, &schema, 0, 0, NULL, 0 },
		{ "trees", JSON_T_ARRAY, &trees, 0, 0, mark,
		  ARRAY_SIZE(mark) },
	};
	int ret;

	out->n = 0;
	entry.fields = mark;
	ret = json_parse(body, len, fields, ARRAY_SIZE(fields));
	if (!ret && (schema != 1 || !fields[1].seen))
		ret = -EINVAL;
	if (ret)
		out->n = 0;
	return ret;
}

int tree_left_read(struct tree_left *out)
{
	size_t len;
	char *body;
	int ret;

	out->n = 0;
	ret = read_file(BPM_TREE_LEFT_PATH, 64u * 1024u, &body, &len);
	if (ret)
		return ret == -ENOENT ? 0 : ret;
	ret = tree_left_parse(body, len, out);
	xfree(body, len + 1);
	return ret;
}

int tree_left_write(const struct tree_left *left)
{
	struct json_emit e = { .cap = 64u * 1024u };
	int i, ret;

	e.buf = xmalloc(e.cap);
	if (!e.buf)
		return -ENOMEM;
	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_arr_open(&e, "trees");
	for (i = 0; i < left->n; i++) {
		json_obj_value_open(&e);
		json_kv_string(&e, "tree_id", left->marks[i].tree_id);
		json_kv_int(&e, "generation", left->marks[i].generation);
		json_kv_int(&e, "last_seq", left->marks[i].last_seq);
		json_obj_close(&e);
	}
	json_arr_close(&e);
	json_obj_close(&e);
	ret = e.err;
	if (!ret)
		ret = seal_mkdir_p(BPM_VAR_DIR, 0700);
	if (!ret)
		ret = seal_write_file(BPM_TREE_LEFT_PATH, e.buf, e.len, 0600);
	xfree(e.buf, e.cap);
	return ret;
}

int tree_left_add(struct tree_left *left, const struct tree_leaving *l,
		  struct tree_left_mark *dropped)
{
	struct tree_left_mark mark = {};
	int i = left_find(left, l->tree_id);

	*dropped = (struct tree_left_mark){};
	if (strscpy(mark.tree_id, l->tree_id, sizeof(mark.tree_id)) < 0)
		return -EINVAL;
	if (i >= 0) {
		mark = left->marks[i];
	} else if (left->n == TREE_LEFT_MAX) {
		*dropped = left->marks[0];
		i = 0;
	}
	/* Out of its place, or the oldest out of a full record. */
	if (i >= 0) {
		memmove(&left->marks[i], &left->marks[i + 1],
			(size_t)(left->n - i - 1) * sizeof(mark));
		left->n--;
	}
	mark.generation = max(mark.generation, l->generation);
	mark.last_seq = max(mark.last_seq, l->last_seq);
	left->marks[left->n++] = mark;
	return 0;
}

int tree_left_allows(const struct tree_left *left,
		     const struct tree_publication *pub)
{
	int i = left_find(left, pub->tree_id);

	if (i >= 0 && (pub->generation < left->marks[i].generation ||
		       pub->head_seq < left->marks[i].last_seq))
		return -ERANGE;
	return 0;
}

/*
 * A join through a snapshot is recorded whole or not at all, its cursor
 * lies within the snapshot, and the node's own cursor is 0 until the
 * join is done and at or past the snapshot from then on.
 */
static bool tree_state_join_valid(const struct tree_state *s)
{
	__u8 digest[32];

	if (!s->join_seq)
		return !s->join_cursor && !s->join_history_root[0] &&
		       !s->join_manifest_digest[0];
	return s->join_seq > 0 && s->join_cursor >= 0 &&
	       s->join_cursor <= s->join_seq &&
	       (!s->last_seq || s->last_seq >= s->join_seq) &&
	       hex32_valid(s->join_history_root) &&
	       !sha256_digest_decode(s->join_manifest_digest, digest);
}

/* state.json, the record of what the tree applied. */
static int state_file_read(__u8 **body, size_t *len)
{
	return state_child_read("bpm/upatch-tree", "state.json",
				BPM_TREE_STATE_PATH, JSON_MAX_BYTES, body, len);
}

static int state_file_write(const void *data, size_t len)
{
	return state_child_write("bpm/upatch-tree", "state.json",
				 BPM_TREE_STATE_PATH, data, len, false);
}

int tree_state_read(struct tree_state *out)
{
	__u8 *body, digest[32];
	size_t len;
	__s64 schema = 0;
	struct json_field f[] = {
		{ "schema", JSON_T_INT, &schema, 0, 0, NULL, 0 },
		{ "tree_id", JSON_T_STRING, out->tree_id,
		  sizeof(out->tree_id), 0, NULL, 0 },
		{ "generation", JSON_T_INT, &out->generation, 0, 0, NULL, 0 },
		{ "last_seq", JSON_T_INT, &out->last_seq, 0, 0, NULL, 0 },
		{ "projection_root", JSON_T_STRING, out->projection_root,
		  sizeof(out->projection_root), 0, NULL, 0 },
		{ "projection_root_tpm", JSON_T_STRING,
		  out->projection_root_tpm, sizeof(out->projection_root_tpm), 0, NULL, 0 },
		{ "manifest_digest", JSON_T_STRING, out->manifest_digest,
		  sizeof(out->manifest_digest), 0, NULL, 0 },
		{ "head_seq", JSON_T_INT, &out->head_seq, 0, 0, NULL, 0 },
		{ "segment_base_seq", JSON_T_INT, &out->segment_base_seq, 0, 0,
		  NULL, 0 },
		{ "endpoint", JSON_T_STRING, out->endpoint,
		  sizeof(out->endpoint), 0, NULL, 0 },
		{ "reference", JSON_T_STRING, out->reference,
		  sizeof(out->reference), 0, NULL, 0 },
		{ "join_seq", JSON_T_INT, &out->join_seq, 0, 0, NULL, 0 },
		{ "join_cursor", JSON_T_INT, &out->join_cursor, 0, 0, NULL,
		  0 },
		{ "join_history_root", JSON_T_STRING, out->join_history_root,
		  sizeof(out->join_history_root), 0, NULL, 0 },
		{ "join_manifest_digest", JSON_T_STRING,
		  out->join_manifest_digest,
		  sizeof(out->join_manifest_digest), 0, NULL, 0 },
	};
	int ret;

	*out = (struct tree_state){};
	ret = state_file_read(&body, &len);
	if (ret)
		return ret;
	ret = json_parse((const char *)body, len, f, ARRAY_SIZE(f));
	if (!ret && (schema != 1 || !f[1].seen || !f[3].seen || !f[4].seen ||
		     !f[5].seen || !f[7].seen || !f[8].seen))
		ret = -EINVAL;
	if (!ret && (!hex32_valid(out->projection_root) ||
		     !hex32_valid(out->projection_root_tpm)))
		ret = -EINVAL;
	if (!ret && out->manifest_digest[0] &&
	    sha256_digest_decode(out->manifest_digest, digest))
		ret = -EINVAL;
	if (!ret && !tree_state_join_valid(out))
		ret = -EINVAL;
	out->schema = (int)schema;
	xfree(body, len + 1);
	return ret;
}

static struct tree_add *adds_find(const struct tree_adds *adds,
				  const char *id)
{
	for (size_t i = 0; i < adds->n; i++)
		if (!strcmp(adds->v[i].id, id))
			return &adds->v[i];
	return NULL;
}

static int adds_set(struct tree_adds *adds, const char *id,
		    const __u8 payload[32])
{
	struct tree_add *a = adds_find(adds, id), *v;
	size_t cap;

	if (!a) {
		if (adds->n == adds->cap) {
			cap = adds->cap ? 2 * adds->cap : 8;
			v = xreallocarray(adds->v, adds->cap, cap, sizeof(*v));
			if (!v)
				return -ENOMEM;
			adds->v = v;
			adds->cap = cap;
		}
		a = &adds->v[adds->n];
		if (strscpy(a->id, id, sizeof(a->id)) < 0)
			return -EINVAL;
		adds->n++;
	}
	memcpy(a->payload, payload, sizeof(a->payload));
	return 0;
}

int tree_adds_apply(struct tree_adds *adds, const struct tree_operation *op)
{
	struct tree_add *a;
	__u8 payload[32];

	if (!strcmp(op->op, "add")) {
		if (sha256_digest_decode(op->artifact.payload_sha256, payload))
			return -EINVAL;
		return adds_set(adds, op->id, payload);
	}
	a = adds_find(adds, op->id);
	if (a)
		*a = adds->v[--adds->n];
	return 0;
}

void tree_adds_free(struct tree_adds *adds)
{
	xfree(adds->v, adds->cap * sizeof(*adds->v));
	*adds = (struct tree_adds){};
}

struct adds_sink {
	struct tree_adds	*adds;
	char			id[TREE_STRING_MAX];
	char			payload[65];
};

static int on_add(void *ctx)
{
	struct adds_sink *s = ctx;
	__u8 payload[32];

	if (!upatch_name_valid(s->id) || adds_find(s->adds, s->id) ||
	    hex_decode(s->payload, payload, sizeof(payload)))
		return -EINVAL;
	return adds_set(s->adds, s->id, payload);
}

int tree_adds_read(struct tree_adds *out)
{
	struct adds_sink sink = { .adds = out };
	struct json_array arr = { on_add, &sink };
	struct json_field sub[] = {
		{ "id", JSON_T_STRING, sink.id, sizeof(sink.id), 0, NULL, 0 },
		{ "payload_sha256", JSON_T_STRING, sink.payload,
		  sizeof(sink.payload), 0, NULL, 0 },
	};
	struct json_field f[] = {
		{ "adds", JSON_T_ARRAY, &arr, 0, 0, sub, ARRAY_SIZE(sub) },
	};
	size_t len;
	__u8 *body;
	int ret;

	*out = (struct tree_adds){};
	ret = state_file_read(&body, &len);
	if (ret)
		return ret == -ENOENT ? 0 : ret;
	ret = json_parse((const char *)body, len, f, ARRAY_SIZE(f));
	xfree(body, len + 1);
	if (ret)
		tree_adds_free(out);
	return ret;
}

int tree_state_write(const struct tree_state *s, const struct tree_adds *adds)
{
	struct json_emit e = { .max = JSON_MAX_BYTES };
	char payload[65];
	int ret;

	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string(&e, "tree_id", s->tree_id);
	json_kv_int(&e, "generation", s->generation);
	json_kv_int(&e, "last_seq", s->last_seq);
	json_kv_string(&e, "projection_root", s->projection_root);
	json_kv_string(&e, "projection_root_tpm", s->projection_root_tpm);
	json_kv_string(&e, "manifest_digest", s->manifest_digest);
	json_kv_int(&e, "head_seq", s->head_seq);
	json_kv_int(&e, "segment_base_seq", s->segment_base_seq);
	json_kv_string(&e, "endpoint", s->endpoint);
	json_kv_string(&e, "reference", s->reference);
	if (s->join_seq) {
		json_kv_int(&e, "join_seq", s->join_seq);
		json_kv_int(&e, "join_cursor", s->join_cursor);
		json_kv_string(&e, "join_history_root", s->join_history_root);
		json_kv_string(&e, "join_manifest_digest",
			       s->join_manifest_digest);
	}
	json_arr_open(&e, "adds");
	for (size_t i = 0; i < adds->n; i++) {
		hex_encode(adds->v[i].payload, sizeof(adds->v[i].payload),
			   payload);
		json_obj_open(&e);
		json_kv_string(&e, "id", adds->v[i].id);
		json_kv_string(&e, "payload_sha256", payload);
		json_obj_close(&e);
	}
	json_arr_close(&e);
	json_obj_close(&e);
	ret = e.err ? e.err : state_file_write(e.buf, e.len);
	xfree(e.buf, e.cap);
	return ret;
}

int tree_event_append(__s64 seq, const char *operation_digest,
		      const __u8 projection_root[32])
{
	char buf[1024], root[65];
	struct json_emit e = { .buf = buf, .cap = sizeof(buf) };
	__u8 digest[32];

	if (sha256_digest_decode(operation_digest, digest))
		return -EINVAL;
	hex_encode(projection_root, 32, root);
	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_int(&e, "seq", seq);
	json_kv_string(&e, "digest", operation_digest);
	json_kv_string(&e, "projection_root", root);
	json_obj_close(&e);
	if (e.err)
		return e.err;
	return state_child_write("bpm/upatch-tree", "tree-eventlog",
				 BPM_TREE_EVENTLOG_PATH, buf, e.len, true);
}

int tree_event_replay(__u8 out[32])
{
	__u8 *body;
	size_t len, line_len;
	const char *line;
	__u8 chain[32] = {};
	__s64 previous_seq = 0;
	int ret = state_child_read("bpm/upatch-tree", "tree-eventlog",
				   BPM_TREE_EVENTLOG_PATH, JSON_MAX_BYTES, &body,
				   &len);

	if (ret)
		return ret;
	/* A NUL would end the walk early and replay a shorter chain. */
	ret = span_to_str((char *)body, len + 1, body, len);
	if (ret) {
		xfree(body, len + 1);
		return ret;
	}
	body[lines_len((const char *)body, len)] = '\0';
	for_each_token(line, line_len, (const char *)body,
		       strlen((const char *)body), "\n") {
		char digest[128] = {};
		char projection[65] = {};
		__s64 seq = 0;
		struct json_field f[] = {
			{ "seq", JSON_T_INT, &seq, 0, 0, NULL, 0 },
			{ "digest", JSON_T_STRING, digest, sizeof(digest),
			  0, NULL, 0 },
			{ "projection_root", JSON_T_STRING, projection,
			  sizeof(projection), 0, NULL, 0 },
		};
		__u8 d[32], next[64], recorded[32];

		ret = json_parse(line, line_len, f, ARRAY_SIZE(f));
		if (ret || !f[0].seen || !f[1].seen || !f[2].seen ||
		    seq <= previous_seq || strlen(projection) != 64 ||
		    hex_decode(projection, recorded, 32)) {
			ret = -EINVAL;
			break;
		}
		previous_seq = seq;
		if (sha256_digest_decode(digest, d)) {
			ret = -EINVAL;
			break;
		}
		memcpy(next, chain, 32);
		memcpy(next + 32, d, 32);
		ret = sha256_buffer(next, sizeof(next), chain);
		if (ret)
			break;
		if (memneq_explicit(chain, recorded, 32)) {
			ret = -EINVAL;
			break;
		}
	}
	if (!ret)
		memcpy(out, chain, 32);
	xfree(body, len + 1);
	return ret;
}

/* A line with the longest seq is 218 bytes, its newline included. */
#define OUTCOME_LINE_MAX	256

struct outcome_line {
	__s64	seq;
	__s64	outcome;
	/*
	 * The line of an operation of the snapshot the node joined
	 * through, which has no history root: the node's history starts
	 * where the snapshot ends.
	 */
	bool	snapshot;
	__u8	projection_root[32];
	__u8	history_root[32];
};

static bool outcome_valid(__s64 outcome)
{
	return outcome == TREE_OUTCOME_APPLIED ||
	       outcome == TREE_OUTCOME_UNMATCHED ||
	       outcome == TREE_OUTCOME_MODULE_ABSENT;
}

static int outcome_emit(const struct outcome_line *line, char *buf,
			size_t cap, size_t *len)
{
	struct json_emit e = { .buf = buf, .cap = cap };
	char root[65];

	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_int(&e, "seq", line->seq);
	json_kv_int(&e, "outcome", line->outcome);
	hex_encode(line->projection_root, 32, root);
	json_kv_string(&e, "projection_root", root);
	if (!line->snapshot) {
		hex_encode(line->history_root, 32, root);
		json_kv_string(&e, "history_root", root);
	}
	json_obj_close(&e);
	*len = e.len;
	return e.err;
}

static int outcome_parse(const char *text, size_t len,
			 struct outcome_line *out)
{
	char projection[65] = {}, history[65] = {};
	__s64 schema = 0;
	struct json_field f[] = {
		{ "schema", JSON_T_INT, &schema, 0, 0, NULL, 0 },
		{ "seq", JSON_T_INT, &out->seq, 0, 0, NULL, 0 },
		{ "outcome", JSON_T_INT, &out->outcome, 0, 0, NULL, 0 },
		{ "projection_root", JSON_T_STRING, projection,
		  sizeof(projection), 0, NULL, 0 },
		{ "history_root", JSON_T_STRING, history, sizeof(history),
		  0, NULL, 0 },
	};

	*out = (struct outcome_line){};
	if (json_parse(text, len, f, ARRAY_SIZE(f)) || schema != 1 ||
	    out->seq <= 0 ||
	    hex_decode(projection, out->projection_root, 32))
		return -EBADMSG;
	out->snapshot = !f[4].seen;
	if (out->snapshot)
		return outcome_valid(out->outcome) ? 0 : -EBADMSG;
	if ((!outcome_valid(out->outcome) &&
	     out->outcome != TREE_OUTCOME_JOINED) ||
	    hex_decode(history, out->history_root, 32))
		return -EBADMSG;
	return 0;
}

/* line starts as seq 0 with zero roots, where every tree starts. */
struct outcomes {
	int			fd;
	off_t			end;
	/* A line of the history was read, the line of a join included. */
	bool			history;
	struct outcome_line	line;
};

/*
 * The record of a node that joined through a snapshot starts with the
 * lines of the snapshot's operations, in rising seq, and the line of the
 * join after them, at the seq it joined at, which none of them is above.
 * Every seq of the history has its line, so each line after that, and
 * each line of a node that joined through none, is of seq + 1.
 */
static bool outcome_follows(const struct outcomes *o,
			    const struct outcome_line *next)
{
	if (next->snapshot)
		return !o->history && next->seq > o->line.seq;
	if (next->outcome == TREE_OUTCOME_JOINED)
		return !o->history && next->seq >= o->line.seq;
	return (o->history || !o->end) && next->seq == o->line.seq + 1;
}

/*
 * The next line, whole and in its place, or the record is not one. A
 * last line without its newline is an append that did not finish, and
 * counts as no line.
 */
static int outcomes_next(struct outcomes *o)
{
	char buf[OUTCOME_LINE_MAX];
	struct outcome_line next;
	const char *newline;
	size_t have = 0;
	ssize_t got;

	while (have < sizeof(buf)) {
		got = pread(o->fd, buf + have, sizeof(buf) - have,
			    o->end + (off_t)have);
		if (got < 0 && errno == EINTR)
			continue;
		if (got < 0)
			return -errno;
		if (!got)
			break;
		have += (size_t)got;
	}
	newline = memchr(buf, '\n', have);
	if (!newline || outcome_parse(buf, (size_t)(newline - buf), &next) ||
	    !outcome_follows(o, &next))
		return -EBADMSG;
	o->history = o->history || !next.snapshot;
	o->line = next;
	o->end += newline - buf + 1;
	return 0;
}

/* The next line of the history, past the lines of a snapshot's operations. */
static int outcomes_next_history(struct outcomes *o)
{
	int ret;

	do {
		ret = outcomes_next(o);
	} while (!ret && o->line.snapshot);
	return ret;
}

static int outcomes_seek(struct outcomes *o, __s64 seq)
{
	int ret = 0;

	while (!ret && o->line.seq < seq)
		ret = outcomes_next_history(o);
	/* The node joined past seq, and has no line for it. */
	if (!ret && o->line.seq > seq)
		ret = -ERANGE;
	return ret;
}

static int outcome_append(const struct outcome_line *line)
{
	char buf[OUTCOME_LINE_MAX];
	size_t len;
	int ret;

	if (line->seq <= 0)
		return -EINVAL;
	ret = outcome_emit(line, buf, sizeof(buf), &len);
	if (ret)
		return ret;
	return state_child_write("bpm/upatch-tree", "outcomes",
				 BPM_TREE_OUTCOMES_PATH, buf, len, true);
}

int tree_outcomes_join(__s64 seq, const __u8 projection_root[32],
		       const __u8 history_root[32])
{
	struct outcome_line line = {
		.seq = seq,
		.outcome = TREE_OUTCOME_JOINED,
	};

	memcpy(line.projection_root, projection_root, 32);
	memcpy(line.history_root, history_root, 32);
	return outcome_append(&line);
}

int tree_outcome_append_snapshot(__s64 seq, enum tree_outcome outcome,
				 const __u8 projection_root[32])
{
	struct outcome_line line = {
		.seq = seq,
		.outcome = outcome,
		.snapshot = true,
	};

	if (!outcome_valid(outcome))
		return -EINVAL;
	memcpy(line.projection_root, projection_root, 32);
	return outcome_append(&line);
}

int tree_outcome_append(__s64 seq, enum tree_outcome outcome,
			const __u8 projection_root[32],
			const __u8 history_root[32])
{
	struct outcome_line line = { .seq = seq, .outcome = outcome };

	if (!outcome_valid(outcome))
		return -EINVAL;
	memcpy(line.projection_root, projection_root, 32);
	memcpy(line.history_root, history_root, 32);
	return outcome_append(&line);
}

int tree_outcomes_read(__s64 from, __s64 to, __u8 *codes,
		       __u8 projection_root[32], __u8 history_root[32])
{
	struct outcomes o = {};
	int ret;

	if (from < 0 || to < from)
		return -EINVAL;
	o.fd = seal_open_read(BPM_TREE_OUTCOMES_PATH);
	if (o.fd == -ENOENT && !to) {
		memset(projection_root, 0, 32);
		memset(history_root, 0, 32);
		return 0;
	}
	if (o.fd < 0)
		return o.fd;
	ret = outcomes_seek(&o, from);
	if (!ret) {
		memcpy(projection_root, o.line.projection_root, 32);
		memcpy(history_root, o.line.history_root, 32);
	}
	while (!ret && o.line.seq < to) {
		ret = outcomes_next_history(&o);
		/* From seq 0 on a record that starts at a join. */
		if (!ret && o.line.outcome == TREE_OUTCOME_JOINED)
			ret = -ERANGE;
		if (!ret)
			*codes++ = (__u8)o.line.outcome;
	}
	close(o.fd);
	return ret;
}

/*
 * How many lines of a snapshot's operations the record of a node that
 * joined at join_seq starts with, the line of the join after them.
 */
static int outcomes_snapshot_lines(int fd, __s64 join_seq, __s64 *lines)
{
	struct outcomes o = { .fd = fd };
	int ret;

	*lines = 0;
	ret = outcomes_next(&o);
	while (!ret && o.line.snapshot) {
		(*lines)++;
		ret = outcomes_next(&o);
	}
	if (!ret && (o.line.outcome != TREE_OUTCOME_JOINED ||
		     o.line.seq != join_seq))
		ret = -EBADMSG;
	return ret;
}

/*
 * The lines of a snapshot's operations and the line of the join after
 * them, as outcomes_snapshot_lines() counted them. The window starts
 * past the first skip of them: the last of those is the base in w, and
 * the outcomes of the lines after them go to *codes.
 */
static int outcomes_window_snapshot(struct outcomes *o, __s64 lines,
				    __s64 skip, __u8 **codes,
				    struct tree_window *w)
{
	int ret;

	for (__s64 i = 0; i < lines; i++) {
		ret = outcomes_next(o);
		if (!ret && !o->line.snapshot)
			ret = -EBADMSG;
		if (ret)
			return ret;
		if (i + 1 == skip) {
			w->base_seq = o->line.seq;
			memcpy(w->base_root, o->line.projection_root, 32);
		}
		if (i >= skip)
			*(*codes)++ = (__u8)o->line.outcome;
	}
	ret = outcomes_next(o);
	if (!ret && o->line.outcome != TREE_OUTCOME_JOINED)
		ret = -EBADMSG;
	return ret;
}

int tree_outcomes_window(__s64 join_seq, __s64 last_seq, __s64 head_seq,
			 size_t window, __u8 *codes, struct tree_window *w)
{
	__s64 from = join_seq, lines = 0, kept = 0, ahead;
	struct outcomes o = {};
	int ret = 0;

	*w = (struct tree_window){};
	if (join_seq < 0 || last_seq < join_seq || head_seq < last_seq ||
	    !window || window > INT_MAX)
		return -EINVAL;
	memset(codes, 0, window);
	ahead = head_seq - join_seq;
	if (ahead > (__s64)window)
		from = head_seq - (__s64)window;
	/* The node is further behind the head than the window reaches. */
	if (last_seq < from)
		return -EBADMSG;
	o.fd = seal_open_read(BPM_TREE_OUTCOMES_PATH);
	if (o.fd == -ENOENT && !last_seq) {
		w->n = (size_t)head_seq;
		return 0;
	}
	if (o.fd < 0)
		return o.fd;
	if (join_seq) {
		ret = outcomes_snapshot_lines(o.fd, join_seq, &lines);
		if (!ret && ahead < (__s64)window)
			kept = min(lines, (__s64)window - ahead);
		if (!ret)
			ret = outcomes_window_snapshot(&o, lines, lines - kept,
						       &codes, w);
	}
	if (!ret)
		ret = outcomes_seek(&o, from);
	/* The window starts past the join, after an operation of the history. */
	if (!ret && from > join_seq) {
		w->base_seq = from;
		memcpy(w->base_root, o.line.projection_root, 32);
	}
	while (!ret && o.line.seq < last_seq) {
		ret = outcomes_next_history(&o);
		/* A join the state does not name. */
		if (!ret && o.line.outcome == TREE_OUTCOME_JOINED)
			ret = -ERANGE;
		if (!ret)
			*codes++ = (__u8)o.line.outcome;
	}
	if (!ret)
		w->n = (size_t)(kept + head_seq - from);
	close(o.fd);
	return ret;
}

static int outcomes_cut(struct outcomes *o)
{
	struct stat st;

	if (fstat(o->fd, &st))
		return -errno;
	if (st.st_size == o->end)
		return 0;
	if (ftruncate(o->fd, o->end) || fsync(o->fd))
		return -errno;
	return 0;
}

int tree_outcomes_resume(__s64 last_seq, __u8 history_root[32])
{
	struct outcomes o = {};
	int ret;

	if (last_seq < 0)
		return -EINVAL;
	o.fd = seal_open(BPM_TREE_OUTCOMES_PATH, O_RDWR, 0);
	if (o.fd == -ENOENT && !last_seq) {
		memset(history_root, 0, 32);
		return 0;
	}
	if (o.fd < 0)
		return o.fd;
	ret = lock_exclusive(o.fd);
	if (!ret)
		ret = outcomes_seek(&o, last_seq);
	if (!ret)
		ret = outcomes_cut(&o);
	if (!ret)
		memcpy(history_root, o.line.history_root, 32);
	if (close(o.fd) && !ret)
		ret = -errno;
	return ret;
}

int tree_outcomes_join_resume(__s64 join_cursor)
{
	struct outcomes o = {};
	int ret;

	if (join_cursor < 0)
		return -EINVAL;
	o.fd = seal_open(BPM_TREE_OUTCOMES_PATH, O_RDWR, 0);
	if (o.fd == -ENOENT && !join_cursor)
		return 0;
	if (o.fd < 0)
		return o.fd;
	ret = lock_exclusive(o.fd);
	while (!ret && o.line.seq < join_cursor) {
		ret = outcomes_next(&o);
		if (!ret && (!o.line.snapshot || o.line.seq > join_cursor))
			ret = -EBADMSG;
	}
	if (!ret)
		ret = outcomes_cut(&o);
	if (close(o.fd) && !ret)
		ret = -errno;
	return ret;
}

int tree_eventlog_matches(const struct tree_state *s, int state_rc,
			  __u8 replay[32], bool *matches)
{
	__u8 live[32];
	int ret;

	ret = tree_event_replay(replay);
	if (ret)
		return ret;
	*matches = !state_rc && !hex_decode(s->projection_root, live, 32) &&
		   !memneq_explicit(live, replay, 32);
	return 0;
}

void tree_leaving_emit(struct json_emit *e, const struct tree_leaving *l)
{
	json_obj_open_key(e, "leaving");
	json_kv_string(e, "tree_id", l->tree_id);
	json_kv_int(e, "last_seq", l->last_seq);
	json_kv_string(e, "to", l->to);
	json_obj_close(e);
}

/* The leave in progress: null without one, empty when it cannot be read. */
static void tree_emit_leaving(struct json_emit *e)
{
	struct tree_leaving l;
	int ret = tree_leaving_read(&l);

	if (ret == -ENOENT) {
		json_kv_null(e, "leaving");
	} else if (ret) {
		json_obj_open_key(e, "leaving");
		json_obj_close(e);
	} else {
		tree_leaving_emit(e, &l);
	}
}

void tree_emit_status(struct json_emit *e)
{
	struct tree_state s = {};
	bool configured = tree_configured();
	bool matches = false;
	__u8 replay[32];
	char hex[65];
	int state_rc;

	json_obj_open_key(e, "upatch_tree");
	json_kv_bool(e, "configured", configured);
	json_kv_bool(e, "pending", tree_pending_found());
	state_rc = tree_state_read(&s);
	if (!state_rc) {
		json_kv_string(e, "tree_id", s.tree_id);
		json_kv_int(e, "generation", s.generation);
		json_kv_int(e, "last_seq", s.last_seq);
		json_kv_string(e, "projection_root", s.projection_root);
		json_kv_string(e, "manifest_digest", s.manifest_digest);
	} else {
		json_kv_null(e, "state");
	}
	if (!tree_eventlog_matches(&s, state_rc, replay, &matches)) {
		hex_encode(replay, 32, hex);
		json_kv_string(e, "eventlog_projection_root", hex);
		json_kv_bool(e, "eventlog_matches_state", matches);
	} else {
		json_kv_null(e, "eventlog_projection_root");
		json_kv_null(e, "eventlog_matches_state");
	}
	tree_emit_leaving(e);
	json_obj_close(e);
}

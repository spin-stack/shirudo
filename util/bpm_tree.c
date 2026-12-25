// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "bpm_oci.h"
#include "bpm_tree.h"
#include "crypto.h"
#include "hex.h"
#include "json.h"
#include "malloc.h"
#include "upatch.h"

int tree_selector_kv_add(struct tree_selector_kv **kvs, int *n, int max,
			 struct tree_selector_kv **kv)
{
	struct tree_selector_kv *grown;

	if (*n >= max)
		return -E2BIG;
	grown = xreallocarray(*kvs, (size_t)*n, (size_t)*n + 1,
			      sizeof(**kvs));
	if (!grown)
		return -ENOMEM;
	*kvs = grown;
	*kv = &grown[(*n)++];
	return 0;
}

static int tree_selector_values_copy(char (**dst)[TREE_STRING_MAX],
				     const char (*src)[TREE_STRING_MAX], int n)
{
	if (!n)
		return 0;
	if (n < 0 || n > TREE_MAX_SELECTOR_VALUES)
		return -E2BIG;
	*dst = xcalloc((size_t)n, sizeof(**dst));
	if (!*dst)
		return -ENOMEM;
	memcpy(*dst, src, (size_t)n * sizeof(**dst));
	return 0;
}

static int tree_kvs_copy(struct tree_selector_kv **dst,
			 const struct tree_selector_kv *src, int n)
{
	int ret = 0;

	if (!n)
		return 0;
	*dst = xcalloc((size_t)n, sizeof(**dst));
	if (!*dst)
		return -ENOMEM;
	for (int i = 0; !ret && i < n; i++) {
		struct tree_selector_kv *kv = &(*dst)[i];

		memcpy(kv->key, src[i].key, sizeof(kv->key));
		kv->n_values = src[i].n_values;
		ret = tree_selector_values_copy(&kv->values, src[i].values,
						kv->n_values);
	}
	return ret;
}

int tree_selector_copy(struct tree_selector *dst,
		       const struct tree_selector *src)
{
	int ret;

	*dst = (struct tree_selector){
		.n_kernel_release_prefix = src->n_kernel_release_prefix,
		.n_kernel_build_id = src->n_kernel_build_id,
		.n_architecture = src->n_architecture,
		.n_kconfig = src->n_kconfig, .n_labels = src->n_labels,
	};
	ret = tree_selector_values_copy(&dst->kernel_release_prefix,
					src->kernel_release_prefix,
					src->n_kernel_release_prefix);
	if (!ret)
		ret = tree_selector_values_copy(&dst->kernel_build_id,
						src->kernel_build_id,
						src->n_kernel_build_id);
	if (!ret)
		ret = tree_selector_values_copy(&dst->architecture,
						src->architecture,
						src->n_architecture);
	if (!ret)
		ret = tree_kvs_copy(&dst->kconfig, src->kconfig, src->n_kconfig);
	if (!ret)
		ret = tree_kvs_copy(&dst->labels, src->labels, src->n_labels);
	if (ret)
		tree_selector_free(dst);
	return ret;
}

static void tree_kvs_free(struct tree_selector_kv *kvs, int n)
{
	for (int i = 0; kvs && i < n; i++)
		xfree(kvs[i].values,
		      (size_t)kvs[i].n_values * sizeof(*kvs[i].values));
	xfree(kvs, (size_t)n * sizeof(*kvs));
}

void tree_selector_free(struct tree_selector *s)
{
	if (!s)
		return;
	xfree(s->kernel_release_prefix,
	      (size_t)s->n_kernel_release_prefix * sizeof(*s->kernel_release_prefix));
	xfree(s->kernel_build_id,
	      (size_t)s->n_kernel_build_id * sizeof(*s->kernel_build_id));
	xfree(s->architecture,
	      (size_t)s->n_architecture * sizeof(*s->architecture));
	tree_kvs_free(s->kconfig, s->n_kconfig);
	tree_kvs_free(s->labels, s->n_labels);
	*s = (struct tree_selector){};
}

void tree_publication_free(struct tree_publication *pub)
{
	if (!pub)
		return;
	/* A slot past n_operations may hold an operation that failed to parse. */
	for (int i = 0; i < pub->operations_capacity; i++)
		tree_selector_free(&pub->operations[i].selector);
	xfree(pub->operations,
	      (size_t)pub->operations_capacity * sizeof(*pub->operations));
	*pub = (struct tree_publication){};
}

/* Room for one more operation, of max at most. */
static int tree_operations_reserve(struct tree_publication *pub, int max)
{
	struct tree_operation *operations;
	int old_capacity = pub->operations_capacity;
	int new_capacity = old_capacity ? old_capacity * 2 : 16;

	if (pub->n_operations >= max)
		return -E2BIG;
	if (pub->n_operations < old_capacity)
		return 0;
	if (new_capacity > max)
		new_capacity = max;
	operations = xreallocarray(pub->operations, (size_t)old_capacity,
				   (size_t)new_capacity, sizeof(*operations));
	if (!operations)
		return -ENOMEM;
	pub->operations = operations;
	pub->operations_capacity = new_capacity;
	return 0;
}

static int tree_operations_append(struct tree_publication *pub,
				  const struct tree_operation *op, int max)
{
	int ret;

	if (!pub || !op)
		return -EINVAL;
	ret = tree_operations_reserve(pub, max);
	if (ret)
		return ret;
	pub->operations[pub->n_operations] = *op;
	ret = tree_selector_copy(&pub->operations[pub->n_operations].selector,
				 &op->selector);
	if (ret) {
		memset(&pub->operations[pub->n_operations], 0,
		       sizeof(pub->operations[pub->n_operations]));
		return ret;
	}
	pub->n_operations++;
	return 0;
}

int tree_publication_append(struct tree_publication *pub,
			    const struct tree_operation *op)
{
	return tree_operations_append(pub, op, TREE_MAX_OPS);
}

int tree_snapshot_append(struct tree_publication *snap,
			 const struct tree_operation *op)
{
	return tree_operations_append(snap, op, TREE_MAX_LIVE_OPS);
}

/* The operation the parse fills before tree_read() keeps it. */
struct tree_reader {
	struct tree_publication	*pub;
	int			max_operations;
	struct tree_operation	op;
	struct json_field	*lists;		/* the selector's three lists */
	char			value[TREE_STRING_MAX];
	char			release[TREE_MAX_SELECTOR_VALUES][TREE_STRING_MAX];
	char			build_id[TREE_MAX_SELECTOR_VALUES][TREE_STRING_MAX];
	char			arch[TREE_MAX_SELECTOR_VALUES][TREE_STRING_MAX];
	char			pair[TREE_MAX_SELECTOR_VALUES][TREE_STRING_MAX];
	int			n_pair;
};

struct tree_list {
	struct tree_reader	*r;
	char			(*values)[TREE_STRING_MAX];
	int			*n;
};

struct tree_map {
	struct tree_reader	*r;
	struct tree_selector_kv	**kvs;
	int			*n;
	int			max;
};

static int tree_list_value(void *ctx)
{
	struct tree_list *l = ctx;

	if (*l->n >= TREE_MAX_SELECTOR_VALUES ||
	    strscpy(l->values[*l->n], l->r->value, sizeof(l->values[0])) < 0)
		return -E2BIG;
	(*l->n)++;
	return 0;
}

/*
 * Each key of a kconfig or labels map once, with a list of one value or
 * more: a key twice would order the canonical form by however qsort()
 * places equal keys.
 */
static int tree_map_pair(void *ctx, const char *key)
{
	struct tree_map *m = ctx;
	struct tree_reader *r = m->r;
	struct tree_selector_kv *kv;
	char (*values)[TREE_STRING_MAX] = NULL;
	size_t key_len = strlen(key);
	int ret;

	if (!r->n_pair)
		return -EINVAL;
	for (int i = 0; i < *m->n; i++)
		if (!strcmp((*m->kvs)[i].key, key))
			return -EINVAL;
	if (*m->n >= m->max || key_len >= TREE_STRING_MAX)
		return -E2BIG;
	ret = tree_selector_values_copy(&values, r->pair, r->n_pair);
	if (ret)
		return ret;
	ret = tree_selector_kv_add(m->kvs, m->n, m->max, &kv);
	if (ret) {
		xfree(values, (size_t)r->n_pair * sizeof(*values));
		return ret;
	}
	memcpy(kv->key, key, key_len + 1);
	kv->values = values;
	kv->n_values = r->n_pair;
	r->n_pair = 0;
	return 0;
}

static int tree_take_operation(void *ctx)
{
	struct tree_reader *r = ctx;
	struct tree_operation *o = &r->op;
	struct tree_selector *s = &o->selector;
	const int counts[] = {
		s->n_kernel_release_prefix, s->n_kernel_build_id,
		s->n_architecture,
	};
	int ret;

	if (!o->id[0] || !o->op[0] || o->seq <= 0 ||
	    !o->operation_digest[0] || !o->artifact.repository[0] ||
	    !o->artifact.manifest_digest[0] ||
	    !o->artifact.layer_digest[0] ||
	    !o->artifact.payload_sha256[0])
		return -EINVAL;
	/* A selector list is one value or more, never []. */
	for (size_t i = 0; i < ARRAY_SIZE(counts); i++)
		if (r->lists[i].seen && !counts[i])
			return -EINVAL;
	ret = tree_selector_values_copy(&s->kernel_release_prefix, r->release,
					s->n_kernel_release_prefix);
	if (!ret)
		ret = tree_selector_values_copy(&s->kernel_build_id, r->build_id,
						s->n_kernel_build_id);
	if (!ret)
		ret = tree_selector_values_copy(&s->architecture, r->arch,
						s->n_architecture);
	if (!ret)
		ret = tree_operations_reserve(r->pub, r->max_operations);
	if (ret)
		return ret;
	/* The publication takes over the operation's pairs. */
	r->pub->operations[r->pub->n_operations++] = *o;
	memzero_explicit(o, sizeof(*o));
	return 0;
}

/*
 * Reads a publication, or a snapshot as the publication that holds it,
 * with the keys either needs and schema 1: 0, -EINVAL, -E2BIG or -ENOMEM.
 * What it read of a document it refuses stays in out for the caller to
 * free.
 */
static int tree_read(const char *body, size_t len,
		     struct tree_publication *out, bool snapshot)
{
	struct tree_reader *r;
	struct tree_operation *o;
	__s64 schema = 0;
	int ret;

	if (!out)
		return -EINVAL;
	*out = (struct tree_publication){};
	if (!body || len > JSON_MAX_BYTES)
		return -EINVAL;
	r = xcalloc(1, sizeof(*r));
	if (!r)
		return -ENOMEM;
	r->pub = out;
	r->max_operations = snapshot ? TREE_MAX_LIVE_OPS : TREE_MAX_OPS;
	o = &r->op;
	{
		struct tree_list release = {
			r, r->release,
			&o->selector.n_kernel_release_prefix,
		};
		struct tree_list build_id = {
			r, r->build_id,
			&o->selector.n_kernel_build_id,
		};
		struct tree_list arch = {
			r, r->arch, &o->selector.n_architecture,
		};
		struct tree_list pair = { r, r->pair, &r->n_pair };
		struct tree_map kconfig = {
			r, &o->selector.kconfig, &o->selector.n_kconfig,
			TREE_MAX_KCONFIG,
		};
		struct tree_map labels = {
			r, &o->selector.labels, &o->selector.n_labels,
			TREE_MAX_LABELS,
		};
		struct json_array release_sink = { tree_list_value, &release };
		struct json_array build_id_sink = { tree_list_value, &build_id };
		struct json_array arch_sink = { tree_list_value, &arch };
		struct json_array pair_sink = { tree_list_value, &pair };
		struct json_map kconfig_map = { tree_map_pair, &kconfig };
		struct json_map labels_map = { tree_map_pair, &labels };
		struct tree_list accepts = { r, out->accepts, &out->n_accepts };
		struct json_array accepts_sink = { tree_list_value, &accepts };
		struct json_array operations = { tree_take_operation, r };
		struct json_field value[] = {
			{ "", JSON_T_STRING, r->value, sizeof(r->value), 0, NULL,
			  0 },
		};
		struct json_field pair_value[] = {
			{ "", JSON_T_ARRAY, &pair_sink, 0, 0, value,
			  ARRAY_SIZE(value) },
		};
		struct json_field selector[] = {
			{ "kernel_release_prefix", JSON_T_ARRAY, &release_sink,
			  0, 0, value, ARRAY_SIZE(value) },
			{ "kernel_build_id", JSON_T_ARRAY, &build_id_sink, 0, 0,
			  value, ARRAY_SIZE(value) },
			{ "architecture", JSON_T_ARRAY, &arch_sink, 0, 0, value,
			  ARRAY_SIZE(value) },
			{ "kconfig", JSON_T_MAP, &kconfig_map, 0, 0, pair_value,
			  ARRAY_SIZE(pair_value) },
			{ "kernel_config", JSON_T_MAP, &kconfig_map, 0, 0,
			  pair_value, ARRAY_SIZE(pair_value) },
			{ "labels", JSON_T_MAP, &labels_map, 0, 0, pair_value,
			  ARRAY_SIZE(pair_value) },
		};
		struct json_field artifact[] = {
			{ "repository", JSON_T_STRING, o->artifact.repository,
			  sizeof(o->artifact.repository), 0, NULL, 0 },
			{ "manifest_digest", JSON_T_STRING,
			  o->artifact.manifest_digest,
			  sizeof(o->artifact.manifest_digest), 0, NULL, 0 },
			{ "layer_digest", JSON_T_STRING, o->artifact.layer_digest,
			  sizeof(o->artifact.layer_digest), 0, NULL, 0 },
			{ "payload_sha256", JSON_T_STRING,
			  o->artifact.payload_sha256,
			  sizeof(o->artifact.payload_sha256), 0, NULL, 0 },
		};
		struct json_field operation[] = {
			{ "seq", JSON_T_INT, &o->seq, 0, 0, NULL, 0 },
			{ "op", JSON_T_STRING, o->op, sizeof(o->op), 0, NULL, 0 },
			{ "id", JSON_T_STRING, o->id, sizeof(o->id), 0, NULL, 0 },
			{ "selector", JSON_T_OBJECT, NULL, 0, 0, selector,
			  ARRAY_SIZE(selector) },
			{ "artifact", JSON_T_OBJECT, NULL, 0, 0, artifact,
			  ARRAY_SIZE(artifact) },
			{ "operation_digest", JSON_T_STRING, o->operation_digest,
			  sizeof(o->operation_digest), 0, NULL, 0 },
		};
		struct json_field link[] = {
			{ "manifest_digest", JSON_T_STRING,
			  out->snapshot_manifest_digest,
			  sizeof(out->snapshot_manifest_digest), 0, NULL, 0 },
			{ "operations", JSON_T_INT, &out->snapshot_operations, 0,
			  0, NULL, 0 },
		};
		struct json_field base[] = {
			{ "seq", JSON_T_INT, &out->base_seq, 0, 0, NULL, 0 },
			{ "segment_manifest_digest", JSON_T_STRING,
			  out->segment_manifest_digest,
			  sizeof(out->segment_manifest_digest), 0, NULL, 0 },
			{ "history_root", JSON_T_STRING, out->history_root,
			  sizeof(out->history_root), 0, NULL, 0 },
			{ "snapshot", JSON_T_OBJECT, NULL, 0, 0, link,
			  ARRAY_SIZE(link) },
		};
		struct json_field head[] = {
			{ "seq", JSON_T_INT, &out->head_seq, 0, 0, NULL, 0 },
		};
		struct json_field root[] = {
			{ "schema", JSON_T_INT, &schema, 0, 0, NULL, 0 },
			{ "tree_id", JSON_T_STRING, out->tree_id,
			  sizeof(out->tree_id), 0, NULL, 0 },
			{ "generation", JSON_T_INT, &out->generation, 0, 0, NULL,
			  0 },
			{ "parent_manifest_digest", JSON_T_STRING,
			  out->parent_manifest_digest,
			  sizeof(out->parent_manifest_digest), 0, NULL, 0 },
			{ "base", JSON_T_OBJECT, NULL, 0, 0, base,
			  ARRAY_SIZE(base) },
			{ "operations", JSON_T_ARRAY, &operations, 0, 0,
			  operation, ARRAY_SIZE(operation) },
			{ "head", JSON_T_OBJECT, NULL, 0, 0, head,
			  ARRAY_SIZE(head) },
			{ "accepts", JSON_T_ARRAY, &accepts_sink, 0, 0, value,
			  ARRAY_SIZE(value) },
			{ "node", JSON_T_STRING, out->node, sizeof(out->node), 0,
			  NULL, 0 },
		};
		struct json_field snapshot_root[] = {
			{ "schema", JSON_T_INT, &schema, 0, 0, NULL, 0 },
			{ "tree_id", JSON_T_STRING, out->tree_id,
			  sizeof(out->tree_id), 0, NULL, 0 },
			{ "seq", JSON_T_INT, &out->base_seq, 0, 0, NULL, 0 },
			{ "history_root", JSON_T_STRING, out->history_root,
			  sizeof(out->history_root), 0, NULL, 0 },
			{ "operations", JSON_T_ARRAY, &operations, 0, 0,
			  operation, ARRAY_SIZE(operation) },
		};

		r->lists = selector;
		if (snapshot) {
			ret = json_parse(body, len, snapshot_root,
					 ARRAY_SIZE(snapshot_root));
			for (size_t i = 0; i < ARRAY_SIZE(snapshot_root); i++)
				if (!ret && !snapshot_root[i].seen)
					ret = -EINVAL;
		} else {
			ret = json_parse(body, len, root, ARRAY_SIZE(root));
			if (!ret && (!root[0].seen || !root[2].seen ||
				     !root[4].seen || !base[0].seen ||
				     !root[5].seen || !root[6].seen ||
				     !head[0].seen))
				ret = -EINVAL;
			/* A snapshot is named whole, and never by "". */
			if (!ret && base[3].seen &&
			    (!link[0].seen || !link[1].seen ||
			     !out->snapshot_manifest_digest[0]))
				ret = -EINVAL;
			/* Nor is a node by "", which would name none. */
			if (!ret && root[8].seen && !tree_node_valid(out->node))
				ret = -EINVAL;
		}
	}
	if (ret && ret != -E2BIG && ret != -ENOMEM)
		ret = -EINVAL;
	if (!ret && (schema != 1 || !out->tree_id[0]))
		ret = -EINVAL;
	out->schema = (int)schema;
	tree_selector_free(&r->op.selector);
	xfree(r, sizeof(*r));
	return ret;
}

int tree_parse(const char *body, size_t len,
	       struct tree_publication *out)
{
	int ret;

	ret = tree_read(body, len, out, false);
	if (!ret && (out->generation < 0 || out->generation == INT64_MAX ||
		     out->base_seq < 0 || out->head_seq < out->base_seq ||
		     out->head_seq == INT64_MAX))
		ret = -EINVAL;
	/* Every operation's seq is positive, so seq - 1 cannot overflow. */
	for (int i = 0; !ret && i < out->n_operations; i++) {
		if (i && out->operations[i].seq - 1 != out->operations[i - 1].seq)
			ret = -EINVAL;
	}
	if (ret)
		tree_publication_free(out);
	return ret;
}

int tree_snapshot_parse(const char *body, size_t len,
			struct tree_publication *out)
{
	int ret;

	ret = tree_read(body, len, out, true);
	if (!ret && (out->base_seq <= 0 || out->base_seq == INT64_MAX))
		ret = -EINVAL;
	if (ret)
		tree_publication_free(out);
	if (!ret)
		out->head_seq = out->base_seq;
	return ret;
}

static int tree_selector_kv_compare(const void *left, const void *right)
{
	const struct tree_selector_kv *a =
		*(const struct tree_selector_kv * const *)left;
	const struct tree_selector_kv *b =
		*(const struct tree_selector_kv * const *)right;
	return json_key_compare(a->key, b->key);
}

/*
 * A tree string holds no control character: the node cannot compute the
 * digest of an operation with one and refuses it, so a publication that
 * held one would go out signed and fail every later sync of the tree.
 */
static bool tree_text(const char *s)
{
	for (; *s; s++)
		if ((__u8)*s < 0x20)
			return false;
	return true;
}

static bool tree_texts(const char (*v)[TREE_STRING_MAX], int n)
{
	for (int i = 0; i < n; i++)
		if (!tree_text(v[i]))
			return false;
	return true;
}

static bool tree_kv_texts(const struct tree_selector_kv *kv, int n)
{
	for (int i = 0; i < n; i++)
		if (!tree_text(kv[i].key) ||
		    !tree_texts(kv[i].values, kv[i].n_values))
			return false;
	return true;
}

static bool tree_operation_text(const struct tree_operation *op)
{
	const struct tree_selector *s = &op->selector;
	const struct tree_artifact *a = &op->artifact;

	return tree_text(op->op) && tree_text(op->id) &&
	       tree_texts(s->kernel_release_prefix,
			  s->n_kernel_release_prefix) &&
	       tree_texts(s->kernel_build_id, s->n_kernel_build_id) &&
	       tree_texts(s->architecture, s->n_architecture) &&
	       tree_kv_texts(s->kconfig, s->n_kconfig) &&
	       tree_kv_texts(s->labels, s->n_labels) &&
	       tree_text(a->repository) && tree_text(a->manifest_digest) &&
	       tree_text(a->layer_digest) && tree_text(a->payload_sha256);
}

static int tree_emit_selector(struct json_emit *e,
			      const struct tree_selector *s)
{
	const struct tree_selector_kv *kconfig[TREE_MAX_KCONFIG];
	const struct tree_selector_kv *labels[TREE_MAX_LABELS];

	if (s->n_kconfig > (int)ARRAY_SIZE(kconfig) ||
	    s->n_labels > (int)ARRAY_SIZE(labels))
		return -E2BIG;
	for (int i = 0; i < s->n_kconfig; i++)
		kconfig[i] = &s->kconfig[i];
	for (int i = 0; i < s->n_labels; i++)
		labels[i] = &s->labels[i];
	qsort(kconfig, (size_t)s->n_kconfig, sizeof(kconfig[0]),
	      tree_selector_kv_compare);
	qsort(labels, (size_t)s->n_labels, sizeof(labels[0]),
	      tree_selector_kv_compare);

	json_obj_open_key(e, "selector");
	if (s->n_architecture) {
		json_arr_open(e, "architecture");
		for (int i = 0; i < s->n_architecture; i++)
			json_str(e, s->architecture[i]);
		json_arr_close(e);
	}
	if (s->n_kconfig) {
		json_obj_open_key(e, "kconfig");
		for (int i = 0; i < s->n_kconfig; i++) {
			json_arr_open(e, kconfig[i]->key);
			for (int j = 0; j < kconfig[i]->n_values; j++)
				json_str(e, kconfig[i]->values[j]);
			json_arr_close(e);
		}
		json_obj_close(e);
	}
	if (s->n_kernel_build_id) {
		json_arr_open(e, "kernel_build_id");
		for (int i = 0; i < s->n_kernel_build_id; i++)
			json_str(e, s->kernel_build_id[i]);
		json_arr_close(e);
	}
	if (s->n_kernel_release_prefix) {
		json_arr_open(e, "kernel_release_prefix");
		for (int i = 0; i < s->n_kernel_release_prefix; i++)
			json_str(e, s->kernel_release_prefix[i]);
		json_arr_close(e);
	}
	if (s->n_labels) {
		json_obj_open_key(e, "labels");
		for (int i = 0; i < s->n_labels; i++) {
			json_arr_open(e, labels[i]->key);
			for (int j = 0; j < labels[i]->n_values; j++)
				json_str(e, labels[i]->values[j]);
			json_arr_close(e);
		}
		json_obj_close(e);
	}
	json_obj_close(e);
	return 0;
}

static void tree_emit_artifact(struct json_emit *e,
			       const struct tree_artifact *a)
{
	json_obj_open_key(e, "artifact");
	json_kv_string(e, "layer_digest", a->layer_digest);
	json_kv_string(e, "manifest_digest", a->manifest_digest);
	json_kv_string(e, "payload_sha256", a->payload_sha256);
	json_kv_string(e, "repository", a->repository);
	json_obj_close(e);
}

/*
 * The five keys the operation digest covers, into an open object, in the
 * form of RFC 8785: every object's keys in its order and seq a number a
 * double holds. Targets recompute the digest from this form, so publisher
 * and consumer share one emitter, and a backend recomputes it with any
 * implementation of the RFC.
 */
static int tree_emit_operation_keys(struct json_emit *e,
				    const struct tree_operation *op)
{
	int ret;

	if (!tree_operation_text(op) || op->seq > JSON_MAX_SAFE_INTEGER)
		return -EINVAL;
	tree_emit_artifact(e, &op->artifact);
	json_kv_string(e, "id", op->id);
	json_kv_string(e, "op", op->op);
	ret = tree_emit_selector(e, &op->selector);
	if (ret)
		return ret;
	json_kv_int(e, "seq", op->seq);
	return 0;
}

static int tree_emit_operation(struct json_emit *e,
			       const struct tree_publication *pub, int index,
			       const struct tree_emit_extra *extra)
{
	const struct tree_operation *op = &pub->operations[index];
	int ret;

	json_obj_open(e);
	ret = tree_emit_operation_keys(e, op);
	if (!ret && extra)
		ret = extra->operation(e, index, extra->ctx);
	if (ret)
		return ret;
	json_kv_string(e, "operation_digest", op->operation_digest);
	json_obj_close(e);
	return e->err;
}

static size_t tree_json_bound(const char *s)
{
	return 2 * strlen(s) + 4;
}

static size_t tree_selector_kv_bound(const struct tree_selector_kv *kv)
{
	size_t n = 8 + tree_json_bound(kv->key);

	for (int i = 0; i < kv->n_values; i++)
		n += tree_json_bound(kv->values[i]);
	return n;
}

static size_t tree_operation_bound(const struct tree_operation *op)
{
	const struct tree_selector *s = &op->selector;
	size_t n = 512;

	n += tree_json_bound(op->op) + tree_json_bound(op->id) +
	     tree_json_bound(op->operation_digest) +
	     tree_json_bound(op->artifact.repository) +
	     tree_json_bound(op->artifact.manifest_digest) +
	     tree_json_bound(op->artifact.layer_digest) +
	     tree_json_bound(op->artifact.payload_sha256);
	for (int i = 0; i < s->n_kernel_release_prefix; i++)
		n += tree_json_bound(s->kernel_release_prefix[i]);
	for (int i = 0; i < s->n_kernel_build_id; i++)
		n += tree_json_bound(s->kernel_build_id[i]);
	for (int i = 0; i < s->n_architecture; i++)
		n += tree_json_bound(s->architecture[i]);
	for (int i = 0; i < s->n_kconfig; i++)
		n += tree_selector_kv_bound(&s->kconfig[i]);
	for (int i = 0; i < s->n_labels; i++)
		n += tree_selector_kv_bound(&s->labels[i]);
	return n;
}

/*
 * The five keys in the order digests were taken in before the RFC 8785
 * form. A node folds its history over the digests of the operations it
 * processed, so the ones of a tree published then never change.
 */
static int tree_emit_earlier_keys(struct json_emit *e,
				  const struct tree_operation *op)
{
	const struct tree_artifact *a = &op->artifact;
	int ret;

	if (!tree_operation_text(op))
		return -EINVAL;
	json_kv_int(e, "seq", op->seq);
	json_kv_string(e, "op", op->op);
	json_kv_string(e, "id", op->id);
	ret = tree_emit_selector(e, &op->selector);
	if (ret)
		return ret;
	json_obj_open_key(e, "artifact");
	json_kv_string(e, "repository", a->repository);
	json_kv_string(e, "manifest_digest", a->manifest_digest);
	json_kv_string(e, "layer_digest", a->layer_digest);
	json_kv_string(e, "payload_sha256", a->payload_sha256);
	json_obj_close(e);
	return 0;
}

static int tree_keys_digest(const struct tree_operation *op,
			    int (*emit_keys)(struct json_emit *,
					     const struct tree_operation *),
			    char out[72])
{
	size_t body_cap = tree_operation_bound(op);
	struct json_emit e;
	__u8 digest[32];
	char *body;
	int ret;

	body = xmalloc(body_cap);
	if (!body)
		return -ENOMEM;
	e = (struct json_emit){ .buf = body, .cap = body_cap };
	json_obj_open(&e);
	ret = emit_keys(&e, op);
	json_obj_close(&e);
	if (!ret)
		ret = e.err;
	if (!ret && sha256_buffer(body, e.len, digest))
		ret = -EIO;
	if (!ret)
		sha256_digest_encode(digest, out);
	xfree(body, body_cap);
	return ret;
}

/*
 * The operation digest covers the canonical operation without the digest
 * field itself: artifact, id, op, selector and seq.
 */
int tree_operation_digest(const struct tree_operation *op,
			  char out[72])
{
	return tree_keys_digest(op, tree_emit_operation_keys, out);
}

/* An emitter with room for pub's operations and extra bytes more. */
static int tree_emit_start(struct json_emit *e,
			   const struct tree_publication *pub, size_t extra)
{
	size_t cap = 4096 + extra;
	char *body;

	for (int i = 0; i < pub->n_operations; i++)
		cap += tree_operation_bound(&pub->operations[i]);
	body = xmalloc(cap);
	if (!body)
		return -ENOMEM;
	*e = (struct json_emit){
		.buf = body, .cap = cap, .max = JSON_MAX_BYTES + 1,
	};
	return 0;
}

/*
 * Hands the document over, or frees it on ret or a failed emit. The
 * readers, tree_parse() and tree_snapshot_parse(), take JSON_MAX_BYTES
 * at most.
 */
static int tree_emit_finish(struct json_emit *e, int ret, char **out,
			    size_t *out_len)
{
	if (!ret)
		ret = e->err;
	if (!ret && e->len > JSON_MAX_BYTES)
		ret = -E2BIG;
	if (ret) {
		xfree(e->buf, e->cap);
		return ret;
	}
	*out = e->buf;
	*out_len = e->len;
	return 0;
}

/*
 * Serialise a publication in the field order every publisher has used:
 * schema, tree_id, generation, parent_manifest_digest (when any), accepts
 * (when any), node (when any), base with its segment keys and snapshot
 * (when any), operations, head. The bound covers the published form; the
 * emitter grows past it only for keys extra adds.
 */
int tree_emit_publication(const struct tree_publication *pub,
			  const struct tree_emit_extra *extra,
			  char **out, size_t *out_len)
{
	struct json_emit e;
	int ret;

	/* A tree ID needs no escape: its bytes, two quotes and a comma. */
	ret = tree_emit_start(&e, pub,
			      (size_t)pub->n_accepts * (TREE_STRING_MAX + 3));
	if (ret)
		return ret;
	json_obj_open(&e);
	json_kv_int(&e, "schema", pub->schema);
	json_kv_string(&e, "tree_id", pub->tree_id);
	json_kv_int(&e, "generation", pub->generation);
	if (pub->parent_manifest_digest[0])
		json_kv_string(&e, "parent_manifest_digest",
			       pub->parent_manifest_digest);
	if (pub->n_accepts) {
		json_arr_open(&e, "accepts");
		for (int i = 0; i < pub->n_accepts; i++)
			json_str_value(&e, pub->accepts[i]);
		json_arr_close(&e);
	}
	if (pub->node[0])
		json_kv_string(&e, "node", pub->node);
	if (extra && extra->publication)
		ret = extra->publication(&e, extra->ctx);
	json_obj_open_key(&e, "base");
	json_kv_int(&e, "seq", pub->base_seq);
	if (pub->segment_manifest_digest[0])
		json_kv_string(&e, "segment_manifest_digest",
			       pub->segment_manifest_digest);
	if (pub->history_root[0])
		json_kv_string(&e, "history_root", pub->history_root);
	if (pub->snapshot_manifest_digest[0]) {
		json_obj_open_key(&e, "snapshot");
		json_kv_string(&e, "manifest_digest",
			       pub->snapshot_manifest_digest);
		json_kv_int(&e, "operations", pub->snapshot_operations);
		json_obj_close(&e);
	}
	json_obj_close(&e);
	json_arr_open(&e, "operations");
	for (int i = 0; !ret && i < pub->n_operations; i++)
		ret = tree_emit_operation(&e, pub, i, extra);
	json_arr_close(&e);
	json_obj_open_key(&e, "head");
	json_kv_int(&e, "seq", pub->head_seq);
	json_obj_close(&e);
	json_obj_close(&e);
	return tree_emit_finish(&e, ret, out, out_len);
}

int tree_snapshot_emit(const struct tree_publication *snap,
		       const struct tree_emit_extra *extra,
		       char **out, size_t *out_len)
{
	struct json_emit e;
	int ret;

	ret = tree_emit_start(&e, snap, 0);
	if (ret)
		return ret;
	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string(&e, "tree_id", snap->tree_id);
	json_kv_int(&e, "seq", snap->base_seq);
	json_kv_string(&e, "history_root", snap->history_root);
	json_arr_open(&e, "operations");
	for (int i = 0; !ret && i < snap->n_operations; i++)
		ret = tree_emit_operation(&e, snap, i, extra);
	json_arr_close(&e);
	json_obj_close(&e);
	return tree_emit_finish(&e, ret, out, out_len);
}

int tree_operation_validate(const struct tree_operation *op)
{
	char expected[72];
	__u8 digest[32];

	if (op->seq <= 0 || !upatch_name_valid(op->id) ||
	    (strcmp(op->op, "add") && strcmp(op->op, "delete")))
		return -EINVAL;
	if (sha256_digest_decode(op->operation_digest, digest) ||
	    sha256_digest_decode(op->artifact.manifest_digest, digest) ||
	    sha256_digest_decode(op->artifact.layer_digest, digest) ||
	    sha256_digest_decode(op->artifact.payload_sha256, digest))
		return -EINVAL;
	if (tree_operation_digest(op, expected))
		return -EINVAL;
	if (!strcmp(op->operation_digest, expected))
		return 0;
	if (tree_keys_digest(op, tree_emit_earlier_keys, expected))
		return -EINVAL;
	return strcmp(op->operation_digest, expected) ? -EKEYREJECTED : 0;
}

static bool tree_base_valid(const struct tree_publication *pub)
{
	__u8 digest[32];

	if (pub->base_seq < 0)
		return false;
	if (!pub->snapshot_manifest_digest[0]) {
		if (pub->snapshot_operations)
			return false;
	} else if (!pub->base_seq ||
		   sha256_digest_decode(pub->snapshot_manifest_digest, digest) ||
		   pub->snapshot_operations < 0 ||
		   pub->snapshot_operations > TREE_MAX_LIVE_OPS) {
		return false;
	}
	if (!pub->base_seq)
		return !pub->segment_manifest_digest[0] &&
		       !pub->history_root[0];
	return !sha256_digest_decode(pub->segment_manifest_digest, digest) &&
	       !hex_decode(pub->history_root, digest, sizeof(digest));
}

/* Each tree pub accepts nodes from is a tree ID, another one, named once. */
static bool tree_accepts_valid(const struct tree_publication *pub)
{
	int i, j;

	if (pub->n_accepts < 0 || pub->n_accepts > TREE_MAX_ACCEPTS)
		return false;
	for (i = 0; i < pub->n_accepts; i++) {
		if (!bpm_package_name_ok(pub->accepts[i]) ||
		    !strcmp(pub->accepts[i], pub->tree_id))
			return false;
		for (j = 0; j < i; j++) {
			if (!strcmp(pub->accepts[i], pub->accepts[j]))
				return false;
		}
	}
	return true;
}

int tree_accepts_add(struct tree_publication *pub, const char *tree_id)
{
	int i;

	if (!bpm_package_name_ok(tree_id) || !strcmp(tree_id, pub->tree_id))
		return -EINVAL;
	for (i = 0; i < pub->n_accepts; i++) {
		if (!strcmp(pub->accepts[i], tree_id))
			return 0;
	}
	if (pub->n_accepts >= TREE_MAX_ACCEPTS)
		return -E2BIG;
	if (strscpy(pub->accepts[pub->n_accepts], tree_id,
		    sizeof(pub->accepts[0])) < 0)
		return -EINVAL;
	pub->n_accepts++;
	return 0;
}

bool tree_publication_accepts(const struct tree_publication *pub,
			      const char *tree_id)
{
	int i;

	for (i = 0; i < pub->n_accepts && i < TREE_MAX_ACCEPTS; i++) {
		if (!strcmp(pub->accepts[i], tree_id))
			return true;
	}
	return false;
}

bool tree_node_valid(const char *node)
{
	/* A TPM name starts with its hash algorithm, 000b for SHA-256. */
	return str_has_prefix(node, "000b") &&
	       hex_is_lower(node, 2 * TPM_NAME_LEN) &&
	       !node[2 * TPM_NAME_LEN];
}

bool tree_publication_names(const struct tree_publication *pub,
			    const __u8 ak_name[TPM_NAME_LEN])
{
	char node[2 * TPM_NAME_LEN + 1];

	hex_encode(ak_name, TPM_NAME_LEN, node);
	return !strcmp(pub->node, node);
}

int tree_publication_check(const struct tree_publication *pub)
{
	__u8 digest[32];
	int n = pub->n_operations;

	if (pub->parent_manifest_digest[0] &&
	    sha256_digest_decode(pub->parent_manifest_digest, digest))
		return -EINVAL;
	if (!tree_accepts_valid(pub))
		return -EINVAL;
	if (!tree_base_valid(pub))
		return -EINVAL;
	if (n && (pub->operations[0].seq != pub->base_seq + 1 ||
		  pub->head_seq != pub->operations[n - 1].seq))
		return -EINVAL;
	if (!n && pub->head_seq != pub->base_seq)
		return -EINVAL;
	return 0;
}

/*
 * Each operation of pub passes tree_operation_validate(), in rising seq
 * up to last: 0 or the first failure, with its index in *bad_op.
 */
static int tree_operations_validate(const struct tree_publication *pub,
				    __s64 last, int *bad_op)
{
	__s64 before = 0;
	int ret;

	for (int i = 0; i < pub->n_operations; i++) {
		const struct tree_operation *op = &pub->operations[i];

		ret = tree_operation_validate(op);
		if (!ret && (op->seq <= before || op->seq > last))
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

int tree_publication_verify(const struct tree_publication *pub, int *bad_op)
{
	int ret;

	if (bad_op)
		*bad_op = -1;
	/*
	 * The node records the tree ID in its state, which takes names
	 * alone: one that is not would be applied, measured and logged
	 * and then never recorded, failing every later sync.
	 */
	if (!bpm_package_name_ok(pub->tree_id))
		return -EINVAL;
	ret = tree_publication_check(pub);
	if (ret)
		return ret;
	return tree_operations_validate(pub, pub->head_seq, bad_op);
}

int tree_snapshot_verify(const struct tree_publication *snap, int *bad_op)
{
	__u8 root[32];

	if (bad_op)
		*bad_op = -1;
	if (!bpm_package_name_ok(snap->tree_id) || snap->base_seq <= 0 ||
	    snap->n_operations < 0 || snap->n_operations > TREE_MAX_LIVE_OPS ||
	    hex_decode(snap->history_root, root, sizeof(root)))
		return -EINVAL;
	return tree_operations_validate(snap, snap->base_seq, bad_op);
}

int tree_snapshot_at(const struct tree_publication *snap, const char *tree_id,
		     __s64 seq, const char *history_root)
{
	__u8 expected[32], held[32];

	if (strcmp(snap->tree_id, tree_id) || snap->base_seq != seq ||
	    hex_decode(history_root, expected, sizeof(expected)) ||
	    hex_decode(snap->history_root, held, sizeof(held)) ||
	    memcmp(expected, held, sizeof(held)))
		return -EKEYREJECTED;
	return 0;
}

int tree_snapshot_of(const struct tree_publication *snap,
		     const char *manifest_digest,
		     const struct tree_publication *pub)
{
	if (!pub->snapshot_manifest_digest[0])
		return -ENOENT;
	if (strcmp(pub->snapshot_manifest_digest, manifest_digest) ||
	    snap->n_operations != pub->snapshot_operations)
		return -EKEYREJECTED;
	return tree_snapshot_at(snap, pub->tree_id, pub->base_seq,
				pub->history_root);
}

int tree_publication_follows(const struct tree_publication *pub,
			     const struct tree_state *state,
			     const char *manifest_digest)
{
	bool same;

	if (!state)
		return pub->base_seq ? TREE_FOLLOWS_WALK : 0;
	if (strcmp(state->tree_id, pub->tree_id))
		return -EINVAL;
	same = !strcmp(state->manifest_digest, manifest_digest);
	if (!same && pub->generation <= state->generation)
		return -ERANGE;
	/*
	 * Only a direct successor names the manifest this node recorded
	 * as its parent; one that missed a generation never saw the parent.
	 */
	if (!same && pub->generation - 1 == state->generation &&
	    pub->parent_manifest_digest[0] &&
	    strcmp(pub->parent_manifest_digest, state->manifest_digest))
		return -ERANGE;
	if (pub->head_seq < state->last_seq)
		return -ERANGE;
	return pub->base_seq > state->last_seq ? TREE_FOLLOWS_WALK : 0;
}

int tree_publication_expected(const struct tree_publication *pub,
			      const char *tree_id)
{
	return tree_id[0] && strcmp(pub->tree_id, tree_id) ? -EINVAL : 0;
}

/*
 * A predecessor that starts where succ starts holds no operation. The
 * walk's limit counts seqs, so it would not stop a chain of those, and
 * tree_publication_check() lets any publication past the first be empty:
 * this check is what bounds the walk.
 */
int tree_segment_precedes(const struct tree_publication *pred,
			  const char *pred_manifest_digest,
			  const struct tree_publication *succ)
{
	if (succ->base_seq <= 0 ||
	    strcmp(succ->segment_manifest_digest, pred_manifest_digest) ||
	    strcmp(pred->tree_id, succ->tree_id) ||
	    pred->head_seq != succ->base_seq ||
	    pred->base_seq >= succ->base_seq ||
	    pred->generation >= succ->generation)
		return -ERANGE;
	return 0;
}

int tree_walk_within(__s64 base_seq, __s64 last_seq)
{
	__s64 limit = last_seq ? TREE_MAX_WALK_OPS : TREE_MAX_JOIN_OPS;

	if (base_seq < 0 || last_seq < 0)
		return -EINVAL;
	return base_seq - last_seq > limit ? -E2BIG : 0;
}

int tree_history_at(const struct tree_publication *pub, __s64 seq,
		    __u8 out[32])
{
	__u8 digest[32];
	int ret;

	memset(out, 0, 32);
	if (seq < pub->base_seq || seq > pub->head_seq)
		return -EINVAL;
	if (pub->base_seq && hex_decode(pub->history_root, out, 32))
		return -EINVAL;
	for (int i = 0; i < pub->n_operations; i++) {
		if (pub->operations[i].seq > seq)
			break;
		if (sha256_digest_decode(pub->operations[i].operation_digest,
					 digest))
			return -EINVAL;
		ret = chain_history_step(out, digest, out);
		if (ret)
			return ret;
	}
	return 0;
}

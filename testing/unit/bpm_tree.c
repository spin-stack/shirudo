// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdint.h>

#include <shirudo/string.h>

#include "bpm_tree.h"
#include "chain.h"
#include "crypto.h"
#include "hex.h"
#include "json.h"
#include "malloc.h"
#include "tree-test.h"
#include "unit.h"

#define DIGEST "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define SEALED "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define ROOT "0123456789abcdef0123456789abcdef0123456789ABCDEF0123456789abcdef"
/* TPM names of two attestation keys. */
#define NAME_TAIL "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd"
#define NODE "000bee" NAME_TAIL
#define OTHER_NODE "000bef" NAME_TAIL

static void set(char *dst, size_t cap, const char *src)
{
	ASSERT_TRUE(strscpy(dst, src, cap) >= 0);
}

static struct tree_operation *operation(void)
{
	struct tree_operation *op = xcalloc(1, sizeof(*op));
	struct tree_selector_kv *label;

	ASSERT_TRUE(op);
	op->seq = 1;
	set(op->op, sizeof(op->op), "add");
	set(op->id, sizeof(op->id), "t");
	set(op->artifact.repository, sizeof(op->artifact.repository),
	    "oci://registry.example/t");
	set(op->artifact.manifest_digest, sizeof(op->artifact.manifest_digest),
	    DIGEST);
	set(op->artifact.layer_digest, sizeof(op->artifact.layer_digest),
	    DIGEST);
	set(op->artifact.payload_sha256, sizeof(op->artifact.payload_sha256),
	    DIGEST);
	ASSERT_EQ(tree_selector_kv_add(&op->selector.labels,
				       &op->selector.n_labels, TREE_MAX_LABELS,
				       &label), 0);
	set(label->key, sizeof(label->key), "site");
	tree_test_value(&label->values, &label->n_values, "a b");
	return op;
}

/* Digests of the RFC 8785 form with an ordinary, escaped and full label. */
static void operation_digest_keeps_its_canonical_bytes(void)
{
	struct tree_operation *op = operation();
	struct tree_selector_kv *label = &op->selector.labels[0];
	size_t row_size = sizeof(*label->values);
	char actual[72];

	ASSERT_EQ(tree_operation_digest(op, actual), 0);
	EXPECT_STREQ(actual,
		     "sha256:487d2ba3a8709288620650e0f7f687659c84a758947285e950942313c6440125");
	set(label->values[0], sizeof(*label->values), "a\"\\b");
	ASSERT_EQ(tree_operation_digest(op, actual), 0);
	EXPECT_STREQ(actual,
		     "sha256:b738ea0370bbd7ff4cc7a76154df28f05440a4adbd3ae0ac187a814f95f3aa02");

	xfree(label->values, row_size);
	label->n_values = TREE_MAX_SELECTOR_VALUES;
	label->values = xcalloc(label->n_values, row_size);
	ASSERT_FALSE(!label->values);
	for (int i = 0; i < label->n_values; i++)
		memset(label->values[i], '"', sizeof(*label->values) - 1);
	ASSERT_EQ(tree_operation_digest(op, actual), 0);
	EXPECT_STREQ(actual,
		     "sha256:98496ae19c50b5fd89ffb144f7e879f77ae123831bbba2f4c3053ae4002605c9");

	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/*
 * The node's parser refuses a control character, so a publication
 * holding one would go out, signed, and fail every node's sync.
 */
static void operation_takes_no_control_character(void)
{
	struct tree_operation *op = operation();
	struct tree_selector_kv *label = &op->selector.labels[0];
	char digest[72];

	EXPECT_EQ(tree_operation_digest(op, digest), 0);
	label->values[0][1] = '\t';
	EXPECT_EQ(tree_operation_digest(op, digest), -EINVAL);
	label->values[0][1] = ' ';
	label->key[0] = '\n';
	EXPECT_EQ(tree_operation_digest(op, digest), -EINVAL);
	label->key[0] = 's';
	op->artifact.repository[0] = '\r';
	EXPECT_EQ(tree_operation_digest(op, digest), -EINVAL);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/*
 * The trees a publication accepts nodes from: written when there are
 * any, read back in order, each a tree ID, another tree's, named once.
 */
static void accepted_trees_read_back(void)
{
	struct tree_publication pub = { .schema = 1, .generation = 1 };
	struct tree_publication back = {};
	char *doc = NULL, name[32];
	size_t len = 0;
	int i;

	set(pub.tree_id, sizeof(pub.tree_id), "moved");
	ASSERT_EQ(tree_emit_publication(&pub, NULL, &doc, &len), 0);
	EXPECT_FALSE(memmem(doc, len, "accepts", strlen("accepts")));
	xfree(doc, len);

	EXPECT_EQ(tree_accepts_add(&pub, "fleet-base"), 0);
	EXPECT_EQ(tree_accepts_add(&pub, "fleet-canary"), 0);
	EXPECT_EQ(tree_accepts_add(&pub, "fleet-base"), 0);
	EXPECT_EQ(pub.n_accepts, 2);
	EXPECT_EQ(tree_accepts_add(&pub, "moved"), -EINVAL);
	EXPECT_EQ(tree_accepts_add(&pub, "no/tree"), -EINVAL);
	EXPECT_EQ(tree_accepts_add(&pub, ""), -EINVAL);
	ASSERT_EQ(tree_emit_publication(&pub, NULL, &doc, &len), 0);
	ASSERT_EQ(tree_parse(doc, len, &back), 0);
	xfree(doc, len);
	ASSERT_EQ(back.n_accepts, 2);
	EXPECT_STREQ(back.accepts[0], "fleet-base");
	EXPECT_STREQ(back.accepts[1], "fleet-canary");
	EXPECT_EQ(tree_publication_check(&back), 0);

	set(back.accepts[1], sizeof(back.accepts[1]), "fleet-base");
	EXPECT_EQ(tree_publication_check(&back), -EINVAL);
	set(back.accepts[1], sizeof(back.accepts[1]), "moved");
	EXPECT_EQ(tree_publication_check(&back), -EINVAL);
	set(back.accepts[1], sizeof(back.accepts[1]), "no/tree");
	EXPECT_EQ(tree_publication_check(&back), -EINVAL);

	for (i = pub.n_accepts; i < TREE_MAX_ACCEPTS; i++) {
		ASSERT_TRUE(strsprintf(name, sizeof(name), "tree-%d", i) > 0);
		EXPECT_EQ(tree_accepts_add(&pub, name), 0);
	}
	EXPECT_EQ(tree_accepts_add(&pub, "one-more"), -E2BIG);
	EXPECT_EQ(tree_accepts_add(&pub, "tree-3"), 0);

	EXPECT_TRUE(tree_publication_accepts(&pub, "fleet-base"));
	EXPECT_TRUE(tree_publication_accepts(&pub, "tree-15"));
	EXPECT_FALSE(tree_publication_accepts(&pub, "fleet"));
	EXPECT_FALSE(tree_publication_accepts(&pub, "moved"));
	EXPECT_FALSE(tree_publication_accepts(&pub, "one-more"));
	EXPECT_FALSE(tree_publication_accepts(&pub, ""));
	pub.n_accepts = 0;
	EXPECT_FALSE(tree_publication_accepts(&pub, "fleet-base"));
	tree_publication_free(&back);
}

/*
 * The node a publication is for: absent from the document of one for any
 * node, whose bytes an earlier shirudo wrote the same, and otherwise
 * written before the base and read back.
 */
static void publication_writes_its_node(void)
{
	struct tree_publication pub = { .schema = 1, .generation = 1 };
	struct tree_publication back = {};
	char *doc = NULL;
	size_t len = 0;

	set(pub.tree_id, sizeof(pub.tree_id), "t");
	ASSERT_EQ(tree_emit_publication(&pub, NULL, &doc, &len), 0);
	EXPECT_STREQ(doc, "{\"schema\":1,\"tree_id\":\"t\",\"generation\":1,"
			  "\"base\":{\"seq\":0},\"operations\":[],"
			  "\"head\":{\"seq\":0}}");
	ASSERT_EQ(tree_parse(doc, len, &back), 0);
	EXPECT_STREQ(back.node, "");
	xfree(doc, len);

	set(pub.node, sizeof(pub.node), NODE);
	ASSERT_EQ(tree_accepts_add(&pub, "fleet"), 0);
	ASSERT_EQ(tree_emit_publication(&pub, NULL, &doc, &len), 0);
	EXPECT_STREQ(doc, "{\"schema\":1,\"tree_id\":\"t\",\"generation\":1,"
			  "\"accepts\":[\"fleet\"],\"node\":\"" NODE "\","
			  "\"base\":{\"seq\":0},\"operations\":[],"
			  "\"head\":{\"seq\":0}}");
	ASSERT_EQ(tree_parse(doc, len, &back), 0);
	EXPECT_STREQ(back.node, NODE);
	EXPECT_EQ(tree_publication_check(&back), 0);
	xfree(doc, len);
}

/* A node is named by a whole TPM name in lowercase, or the document fails. */
static void publication_refuses_malformed_node(void)
{
	static const char *const nodes[] = {
		"\"\"",
		"\"000b\"",
		"\"000bEE" NAME_TAIL "\"",
		"\"000be" NAME_TAIL "\"",
		"\"000beeg" NAME_TAIL "\"",
		"\"000bee" NAME_TAIL "00\"",
		"\"000cee" NAME_TAIL "\"",
		"\"0004ee" NAME_TAIL "\"",
		"7",
		"[\"" NODE "\"]",
	};
	struct tree_publication pub;
	char doc[512];
	int len;

	for (size_t i = 0; i < ARRAY_SIZE(nodes); i++) {
		len = strsprintf(doc, sizeof(doc),
				 "{\"schema\":1,\"tree_id\":\"t\",\"generation\":1,\"node\":%s,\"base\":{\"seq\":0},\"operations\":[],\"head\":{\"seq\":0}}",
				 nodes[i]);
		ASSERT_TRUE(len > 0);
		EXPECT_EQ(tree_parse(doc, (size_t)len, &pub), -EINVAL);
	}
	EXPECT_TRUE(tree_node_valid(NODE));
	EXPECT_FALSE(tree_node_valid(""));
	EXPECT_FALSE(tree_node_valid("000be" NAME_TAIL));
	EXPECT_FALSE(tree_node_valid(NODE "0"));
}

/* Which node a publication is for: one attestation key's, or no node's. */
static void publication_names_one_node(void)
{
	struct tree_publication pub = {};
	__u8 ak_name[TPM_NAME_LEN], other[TPM_NAME_LEN];

	ASSERT_EQ(hex_decode(NODE, ak_name, sizeof(ak_name)), 0);
	ASSERT_EQ(hex_decode(OTHER_NODE, other, sizeof(other)), 0);
	EXPECT_FALSE(tree_publication_names(&pub, ak_name));
	set(pub.node, sizeof(pub.node), NODE);
	EXPECT_TRUE(tree_publication_names(&pub, ak_name));
	EXPECT_FALSE(tree_publication_names(&pub, other));
}

/* What the publisher writes, the node reads back to the same digest. */
static void publication_reads_back(void)
{
	struct tree_publication pub = { .schema = 1, .generation = 1 };
	struct tree_publication back = {};
	struct tree_operation *op = operation();
	char *doc = NULL, again[72];
	size_t len = 0;

	set(pub.tree_id, sizeof(pub.tree_id), "t");
	ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
	ASSERT_EQ(tree_publication_append(&pub, op), 0);
	pub.head_seq = 1;
	ASSERT_EQ(tree_emit_publication(&pub, NULL, &doc, &len), 0);
	ASSERT_EQ(tree_parse(doc, len, &back), 0);
	EXPECT_EQ(back.schema, 1);
	ASSERT_EQ(back.n_operations, 1);
	ASSERT_EQ(tree_operation_digest(&back.operations[0], again), 0);
	EXPECT_STREQ(again, op->operation_digest);
	EXPECT_STREQ(back.operations[0].selector.labels[0].values[0], "a b");
	xfree(doc, len);
	tree_publication_free(&pub);
	tree_publication_free(&back);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/* Keys past the emitter's bound, as a publisher's fixes can be. */
static int emit_fixes(struct json_emit *e, int index, void *ctx)
{
	char id[201];

	if (ctx)
		return -EIO;
	memset(id, 'A' + index, sizeof(id) - 1);
	id[sizeof(id) - 1] = '\0';
	json_arr_open(e, "fixes");
	for (int i = 0; i < 64; i++)
		json_str(e, id);
	json_arr_close(e);
	return 0;
}

static void publication_carries_keys_outside_the_digest(void)
{
	struct tree_publication pub = { .schema = 1, .generation = 1 };
	struct tree_emit_extra extra = { .operation = emit_fixes };
	struct tree_publication back = {};
	struct tree_operation *op = operation();
	char *doc = NULL, again[72];
	const char *fixes, *digest;
	size_t len = 0;

	set(pub.tree_id, sizeof(pub.tree_id), "t");
	ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
	ASSERT_EQ(tree_publication_append(&pub, op), 0);
	pub.head_seq = 1;
	ASSERT_EQ(tree_emit_publication(&pub, &extra, &doc, &len), 0);
	EXPECT_GT(len, 64 * 200);
	fixes = span_find(doc, len, "\"seq\":1,\"fixes\":[\"AAAA");
	digest = span_find(doc, len, "\"],\"operation_digest\":");
	EXPECT_TRUE(fixes && digest && fixes < digest);
	ASSERT_EQ(tree_parse(doc, len, &back), 0);
	ASSERT_EQ(back.n_operations, 1);
	ASSERT_EQ(tree_operation_digest(&back.operations[0], again), 0);
	EXPECT_STREQ(again, op->operation_digest);
	EXPECT_STREQ(back.operations[0].operation_digest, op->operation_digest);
	xfree(doc, len);
	doc = NULL;
	extra.ctx = &extra;
	EXPECT_EQ(tree_emit_publication(&pub, &extra, &doc, &len), -EIO);
	EXPECT_FALSE(doc);
	tree_publication_free(&pub);
	tree_publication_free(&back);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

static int emit_malformed_fixes(struct json_emit *e, int index, void *ctx)
{
	json_obj_open_key(e, "fixes");
	json_arr_open(e, "n");
	json_raw_value(e, "null", 4);
	json_str(e, "\a");
	json_arr_close(e);
	json_obj_close(e);
	json_arr_open(e, "fixes");
	json_str(e, "");
	json_arr_close(e);
	return 0;
}

static void publication_reads_past_malformed_fixes(void)
{
	struct tree_emit_extra extra = { .operation = emit_malformed_fixes };
	struct tree_publication pub = { .schema = 1, .generation = 1 };
	struct tree_publication back = {};
	struct tree_operation *op = operation();
	char *doc = NULL;
	size_t len = 0;

	set(pub.tree_id, sizeof(pub.tree_id), "t");
	ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
	ASSERT_EQ(tree_publication_append(&pub, op), 0);
	pub.head_seq = 1;
	ASSERT_EQ(tree_emit_publication(&pub, &extra, &doc, &len), 0);
	EXPECT_TRUE(str_contains(doc, "\"fixes\":{\"n\":[null,\"\\u0007\"]}"));
	ASSERT_EQ(tree_parse(doc, len, &back), 0);
	EXPECT_EQ(tree_publication_check(&back), 0);
	ASSERT_EQ(back.n_operations, 1);
	EXPECT_EQ(tree_operation_validate(&back.operations[0]), 0);
	xfree(doc, len);
	tree_publication_free(&pub);
	tree_publication_free(&back);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/* A later segment names its sealed predecessor and the history before it. */
static void segment_reads_back(void)
{
	struct tree_publication pub = { .schema = 1, .generation = 4,
					.base_seq = 2, .head_seq = 3 };
	struct tree_publication back = {};
	struct tree_operation *op = operation();
	char *doc = NULL;
	size_t len = 0;

	set(pub.tree_id, sizeof(pub.tree_id), "t");
	set(pub.parent_manifest_digest, sizeof(pub.parent_manifest_digest),
	    SEALED);
	set(pub.segment_manifest_digest, sizeof(pub.segment_manifest_digest),
	    SEALED);
	set(pub.history_root, sizeof(pub.history_root), ROOT);
	op->seq = 3;
	ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
	ASSERT_EQ(tree_publication_append(&pub, op), 0);
	ASSERT_EQ(tree_emit_publication(&pub, NULL, &doc, &len), 0);
	EXPECT_TRUE(str_contains(doc, "\"base\":{\"seq\":2,"
			   "\"segment_manifest_digest\":\"" SEALED "\","
			   "\"history_root\":\"" ROOT "\"},"));
	ASSERT_EQ(tree_parse(doc, len, &back), 0);
	EXPECT_EQ(back.base_seq, 2);
	EXPECT_STREQ(back.segment_manifest_digest, SEALED);
	EXPECT_STREQ(back.history_root, ROOT);
	EXPECT_EQ(tree_publication_check(&back), 0);
	ASSERT_EQ(back.n_operations, 1);
	EXPECT_EQ(tree_operation_validate(&back.operations[0]), 0);
	xfree(doc, len);
	tree_publication_free(&back);
	pub.history_root[0] = '\0';
	ASSERT_EQ(tree_emit_publication(&pub, NULL, &doc, &len), 0);
	EXPECT_FALSE(str_contains(doc, "history_root"));
	xfree(doc, len);
	tree_publication_free(&pub);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/* A root too long for its key, or a digest that is no string, does not parse. */
static void segment_refuses_malformed_keys(void)
{
	static const char *const docs[] = {
		"{\"schema\":1,\"tree_id\":\"t\",\"generation\":1,"
		"\"base\":{\"seq\":0,\"history_root\":\"" ROOT "0\"},"
		"\"operations\":[],\"head\":{\"seq\":0}}",
		"{\"schema\":1,\"tree_id\":\"t\",\"generation\":1,"
		"\"base\":{\"seq\":0,\"segment_manifest_digest\":3},"
		"\"operations\":[],\"head\":{\"seq\":0}}",
	};
	struct tree_publication pub;

	for (size_t i = 0; i < ARRAY_SIZE(docs); i++)
		EXPECT_NE(tree_parse(docs[i], strlen(docs[i]), &pub), 0);
}

/* An add at seq in a snapshot of tree t at 9. */
static void snapshot_add(struct tree_publication *snap, __s64 seq)
{
	struct tree_operation *op = operation();

	op->seq = seq;
	ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
	ASSERT_EQ(tree_snapshot_append(snap, op), 0);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

static void snapshot_start(struct tree_publication *snap)
{
	*snap = (struct tree_publication){ .schema = 1, .base_seq = 9,
					   .head_seq = 9 };
	set(snap->tree_id, sizeof(snap->tree_id), "t");
	set(snap->history_root, sizeof(snap->history_root), ROOT);
}

static void snapshot_reads_back(void)
{
	struct tree_publication snap, back = {};
	char *doc = NULL;
	size_t len = 0;

	snapshot_start(&snap);
	snapshot_add(&snap, 2);
	snapshot_add(&snap, 9);
	ASSERT_EQ(tree_snapshot_emit(&snap, NULL, &doc, &len), 0);
	EXPECT_TRUE(str_has_prefix(doc, "{\"schema\":1,\"tree_id\":\"t\","
				   "\"seq\":9,\"history_root\":\"" ROOT "\","
				   "\"operations\":[{\"artifact\":{"));
	ASSERT_EQ(tree_snapshot_parse(doc, len, &back), 0);
	EXPECT_STREQ(back.tree_id, "t");
	EXPECT_EQ(back.base_seq, 9);
	EXPECT_EQ(back.head_seq, 9);
	EXPECT_STREQ(back.history_root, ROOT);
	ASSERT_EQ(back.n_operations, 2);
	EXPECT_EQ(back.operations[1].seq, 9);
	EXPECT_STREQ(back.operations[0].operation_digest,
		     snap.operations[0].operation_digest);
	EXPECT_EQ(tree_snapshot_verify(&back, NULL), 0);
	/* A snapshot is no publication, and a publication no snapshot. */
	EXPECT_EQ(tree_parse(doc, len, &back), -EINVAL);
	xfree(doc, len);
	ASSERT_EQ(tree_emit_publication(&snap, NULL, &doc, &len), 0);
	EXPECT_EQ(tree_snapshot_parse(doc, len, &back), -EINVAL);
	xfree(doc, len);
	tree_publication_free(&snap);
}

/* A tree may have more operations in effect than a publication holds. */
static void snapshot_holds_more_than_a_publication(void)
{
	struct tree_publication snap, back = {};
	struct tree_operation *op = operation();
	char *doc = NULL;
	size_t len = 0;

	snapshot_start(&snap);
	snap.base_seq = TREE_MAX_OPS + 1;
	/* Parsing wants a digest, and checks none. */
	ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
	for (__s64 seq = 1; seq <= TREE_MAX_OPS; seq++) {
		op->seq = seq;
		ASSERT_EQ(tree_snapshot_append(&snap, op), 0);
	}
	op->seq = TREE_MAX_OPS + 1;
	EXPECT_EQ(tree_publication_append(&snap, op), -E2BIG);
	ASSERT_EQ(tree_snapshot_append(&snap, op), 0);
	ASSERT_EQ(tree_snapshot_emit(&snap, NULL, &doc, &len), 0);
	ASSERT_EQ(tree_snapshot_parse(doc, len, &back), 0);
	EXPECT_EQ(back.n_operations, TREE_MAX_OPS + 1);
	xfree(doc, len);
	tree_publication_free(&back);
	tree_publication_free(&snap);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

static void snapshot_needs_its_keys(void)
{
	static const char *const docs[] = {
		"{\"schema\":1,\"tree_id\":\"t\",\"seq\":9,"
		"\"history_root\":\"" ROOT "\"}",
		"{\"schema\":1,\"tree_id\":\"t\",\"seq\":9,\"operations\":[]}",
		"{\"schema\":1,\"tree_id\":\"t\","
		"\"history_root\":\"" ROOT "\",\"operations\":[]}",
		"{\"schema\":1,\"seq\":9,"
		"\"history_root\":\"" ROOT "\",\"operations\":[]}",
		"{\"schema\":2,\"tree_id\":\"t\",\"seq\":9,"
		"\"history_root\":\"" ROOT "\",\"operations\":[]}",
		"{\"schema\":1,\"tree_id\":\"t\",\"seq\":0,"
		"\"history_root\":\"" ROOT "\",\"operations\":[]}",
		"{\"schema\":1,\"tree_id\":\"t\",\"seq\":9,"
		"\"history_root\":\"" ROOT "0\",\"operations\":[]}",
	};
	static const char whole[] =
		"{\"schema\":1,\"tree_id\":\"t\",\"seq\":9,"
		"\"history_root\":\"" ROOT "\",\"operations\":[]}";
	struct tree_publication snap;

	for (size_t i = 0; i < ARRAY_SIZE(docs); i++)
		EXPECT_EQ(tree_snapshot_parse(docs[i], strlen(docs[i]), &snap),
			  -EINVAL);
	ASSERT_EQ(tree_snapshot_parse(whole, strlen(whole), &snap), 0);
	EXPECT_EQ(tree_snapshot_verify(&snap, NULL), 0);
	tree_publication_free(&snap);
}

/* What a node checks of a snapshot before it loads anything from it. */
static void snapshot_verifies_as_a_join_does(void)
{
	struct tree_publication snap;
	int bad = 7;

	snapshot_start(&snap);
	snapshot_add(&snap, 2);
	snapshot_add(&snap, 5);
	snapshot_add(&snap, 9);
	EXPECT_EQ(tree_snapshot_verify(&snap, &bad), 0);
	EXPECT_EQ(bad, -1);
	/* Past the snapshot's own seq. */
	snap.base_seq = 8;
	EXPECT_EQ(tree_snapshot_verify(&snap, &bad), -EINVAL);
	EXPECT_EQ(bad, 2);
	snap.base_seq = 9;
	/* Twice, which is also out of order. */
	snap.operations[1].seq = 2;
	ASSERT_EQ(tree_operation_digest(&snap.operations[1],
					snap.operations[1].operation_digest), 0);
	EXPECT_EQ(tree_snapshot_verify(&snap, &bad), -EINVAL);
	EXPECT_EQ(bad, 1);
	/* A digest that is not the operation's. */
	snap.operations[1].seq = 5;
	EXPECT_EQ(tree_snapshot_verify(&snap, &bad), -EKEYREJECTED);
	EXPECT_EQ(bad, 1);
	/* A delete that takes an add back from some of its nodes stays. */
	set(snap.operations[1].op, sizeof(snap.operations[1].op), "delete");
	ASSERT_EQ(tree_operation_digest(&snap.operations[1],
					snap.operations[1].operation_digest), 0);
	ASSERT_EQ(tree_snapshot_verify(&snap, &bad), 0);
	set(snap.history_root, sizeof(snap.history_root), "00");
	EXPECT_EQ(tree_snapshot_verify(&snap, &bad), -EINVAL);
	EXPECT_EQ(bad, -1);
	set(snap.history_root, sizeof(snap.history_root), ROOT);
	set(snap.tree_id, sizeof(snap.tree_id), "../t");
	EXPECT_EQ(tree_snapshot_verify(&snap, &bad), -EINVAL);
	tree_publication_free(&snap);
}

/* A segment past the first may name the tree's snapshot at its base. */
static void segment_names_its_snapshot(void)
{
	struct tree_publication pub = { .schema = 1, .generation = 4,
					.base_seq = 9, .head_seq = 10 };
	struct tree_publication back = {}, snap;
	struct tree_operation *op = operation();
	char *doc = NULL;
	size_t len = 0;

	set(pub.tree_id, sizeof(pub.tree_id), "t");
	set(pub.segment_manifest_digest, sizeof(pub.segment_manifest_digest),
	    SEALED);
	set(pub.history_root, sizeof(pub.history_root), ROOT);
	set(pub.snapshot_manifest_digest,
	    sizeof(pub.snapshot_manifest_digest), DIGEST);
	pub.snapshot_operations = 2;
	op->seq = 10;
	ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
	ASSERT_EQ(tree_publication_append(&pub, op), 0);
	ASSERT_EQ(tree_emit_publication(&pub, NULL, &doc, &len), 0);
	EXPECT_TRUE(str_contains(doc, "\"history_root\":\"" ROOT "\","
			   "\"snapshot\":{\"manifest_digest\":\"" DIGEST "\","
			   "\"operations\":2}},"));
	ASSERT_EQ(tree_parse(doc, len, &back), 0);
	EXPECT_STREQ(back.snapshot_manifest_digest, DIGEST);
	EXPECT_EQ(back.snapshot_operations, 2);
	EXPECT_EQ(tree_publication_check(&back), 0);
	xfree(doc, len);

	snapshot_start(&snap);
	snapshot_add(&snap, 2);
	snapshot_add(&snap, 9);
	EXPECT_EQ(tree_snapshot_of(&snap, DIGEST, &back), 0);
	EXPECT_EQ(tree_snapshot_of(&snap, SEALED, &back), -EKEYREJECTED);
	/* The root is compared as bytes: ROOT holds letters of both cases. */
	for (char *c = snap.history_root; *c; c++)
		*c = *c >= 'A' && *c <= 'F' ? (char)(*c - 'A' + 'a') : *c;
	EXPECT_EQ(tree_snapshot_of(&snap, DIGEST, &back), 0);
	snap.history_root[0] = '1';
	EXPECT_EQ(tree_snapshot_of(&snap, DIGEST, &back), -EKEYREJECTED);
	snap.history_root[0] = '0';
	snap.base_seq = 8;
	EXPECT_EQ(tree_snapshot_of(&snap, DIGEST, &back), -EKEYREJECTED);
	snap.base_seq = 9;
	set(snap.tree_id, sizeof(snap.tree_id), "u");
	EXPECT_EQ(tree_snapshot_of(&snap, DIGEST, &back), -EKEYREJECTED);
	set(snap.tree_id, sizeof(snap.tree_id), "t");
	back.snapshot_operations = 3;
	EXPECT_EQ(tree_snapshot_of(&snap, DIGEST, &back), -EKEYREJECTED);
	back.snapshot_manifest_digest[0] = '\0';
	EXPECT_EQ(tree_snapshot_of(&snap, DIGEST, &back), -ENOENT);
	/* Tree, seq and root alone: neither the digest nor the count. */
	EXPECT_EQ(tree_snapshot_at(&snap, "t", 9, ROOT), 0);
	EXPECT_EQ(tree_snapshot_at(&snap, "u", 9, ROOT), -EKEYREJECTED);
	EXPECT_EQ(tree_snapshot_at(&snap, "t", 10, ROOT), -EKEYREJECTED);
	EXPECT_EQ(tree_snapshot_at(&snap, "t", 9, SEALED), -EKEYREJECTED);

	back.snapshot_operations = 0;
	EXPECT_EQ(tree_publication_check(&back), 0);
	back.snapshot_operations = 1;
	EXPECT_EQ(tree_publication_check(&back), -EINVAL);
	set(back.snapshot_manifest_digest,
	    sizeof(back.snapshot_manifest_digest), "sha256:aa");
	EXPECT_EQ(tree_publication_check(&back), -EINVAL);
	set(back.snapshot_manifest_digest,
	    sizeof(back.snapshot_manifest_digest), DIGEST);
	back.snapshot_operations = TREE_MAX_LIVE_OPS + 1;
	EXPECT_EQ(tree_publication_check(&back), -EINVAL);
	back.snapshot_operations = TREE_MAX_LIVE_OPS;
	EXPECT_EQ(tree_publication_check(&back), 0);
	tree_publication_free(&back);
	tree_publication_free(&snap);
	tree_publication_free(&pub);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/* The first segment has no snapshot, and one is named whole or not at all. */
static void snapshot_link_is_whole_and_past_the_first_segment(void)
{
	static const char *const docs[] = {
		"{\"schema\":1,\"tree_id\":\"t\",\"generation\":1,"
		"\"base\":{\"seq\":0,\"snapshot\":{\"operations\":0}},"
		"\"operations\":[],\"head\":{\"seq\":0}}",
		"{\"schema\":1,\"tree_id\":\"t\",\"generation\":1,"
		"\"base\":{\"seq\":0,\"snapshot\":{\"manifest_digest\":\""
		DIGEST "\"}},\"operations\":[],\"head\":{\"seq\":0}}",
		"{\"schema\":1,\"tree_id\":\"t\",\"generation\":1,"
		"\"base\":{\"seq\":0,\"snapshot\":{\"manifest_digest\":\"\","
		"\"operations\":0}},\"operations\":[],\"head\":{\"seq\":0}}",
	};
	static const char at_first[] =
		"{\"schema\":1,\"tree_id\":\"t\",\"generation\":1,"
		"\"base\":{\"seq\":0,\"snapshot\":{\"manifest_digest\":\""
		DIGEST "\",\"operations\":0}},"
		"\"operations\":[],\"head\":{\"seq\":0}}";
	/* A key of base a node does not know is skipped, as this one was. */
	static const char unknown[] =
		"{\"schema\":1,\"tree_id\":\"t\",\"generation\":1,"
		"\"base\":{\"seq\":0,\"later\":{\"manifest_digest\":3}},"
		"\"operations\":[],\"head\":{\"seq\":0}}";
	struct tree_publication pub;

	for (size_t i = 0; i < ARRAY_SIZE(docs); i++)
		EXPECT_EQ(tree_parse(docs[i], strlen(docs[i]), &pub), -EINVAL);
	ASSERT_EQ(tree_parse(at_first, strlen(at_first), &pub), 0);
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	tree_publication_free(&pub);
	ASSERT_EQ(tree_parse(unknown, strlen(unknown), &pub), 0);
	EXPECT_EQ(tree_publication_check(&pub), 0);
	tree_publication_free(&pub);
}

/* What sync checks of an operation before it applies one. */
static void label_add(struct tree_operation *op, const char *key,
		      const char *value)
{
	struct tree_selector_kv *label;

	ASSERT_EQ(tree_selector_kv_add(&op->selector.labels,
				       &op->selector.n_labels, TREE_MAX_LABELS,
				       &label), 0);
	set(label->key, sizeof(label->key), key);
	tree_test_value(&label->values, &label->n_values, value);
}

/*
 * A backend recomputes the digest with any implementation of RFC 8785,
 * this one the SHA-256 of
 *
 *   {"artifact":{"layer_digest":DIGEST,"manifest_digest":DIGEST,
 *   "payload_sha256":DIGEST,"repository":"oci://registry.example/t"},
 *   "id":"t","op":"add","selector":{"labels":{"site":["a b"],
 *   "\U0001F600":["y"],"\uE000":["x"]}},"seq":9007199254740991}
 *
 * whose labels sort by UTF-16 code units: U+1F600 before U+E000.
 */
static void operation_digest_is_of_rfc8785(void)
{
	struct tree_operation *op = operation();
	char digest[72];

	label_add(op, "\xee\x80\x80", "x");
	label_add(op, "\xf0\x9f\x98\x80", "y");
	op->seq = JSON_MAX_SAFE_INTEGER;
	ASSERT_EQ(tree_operation_digest(op, digest), 0);
	EXPECT_STREQ(digest,
		     "sha256:f76700106516f4df838b38314d27ab90ea9b3ca82417ea5df1d6da4d5e496340");
	op->seq = JSON_MAX_SAFE_INTEGER + 1;
	EXPECT_EQ(tree_operation_digest(op, digest), -EINVAL);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

static void operation_validates_against_its_digest(void)
{
	struct tree_operation *op = operation();

	ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
	EXPECT_EQ(tree_operation_validate(op), 0);
	op->seq = 2;
	EXPECT_EQ(tree_operation_validate(op), -EKEYREJECTED);
	op->seq = 0;
	EXPECT_EQ(tree_operation_validate(op), -EINVAL);
	op->seq = 1;
	set(op->op, sizeof(op->op), "replace");
	EXPECT_EQ(tree_operation_validate(op), -EINVAL);
	set(op->op, sizeof(op->op), "add");
	set(op->id, sizeof(op->id), "../t");
	EXPECT_EQ(tree_operation_validate(op), -EINVAL);
	set(op->id, sizeof(op->id), "t");
	set(op->artifact.layer_digest, sizeof(op->artifact.layer_digest),
	    "sha256:aa");
	EXPECT_EQ(tree_operation_validate(op), -EINVAL);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/*
 * The digest is the one shirudo took of this operation before the RFC
 * 8785 form, with the keys in the order seq, op, id, selector, artifact
 * and the artifact's repository, manifest_digest, layer_digest,
 * payload_sha256.
 */
static void operation_validates_against_its_earlier_digest(void)
{
	struct tree_operation *op = operation();

	set(op->operation_digest, sizeof(op->operation_digest),
	    "sha256:d28f85b49f8e495760edadb49dbdacb746338cc0e1936199f74b399e529604be");
	EXPECT_EQ(tree_operation_validate(op), 0);
	op->seq = 2;
	EXPECT_EQ(tree_operation_validate(op), -EKEYREJECTED);
	op->seq = 1;
	set(op->id, sizeof(op->id), "u");
	EXPECT_EQ(tree_operation_validate(op), -EKEYREJECTED);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

static void publication_runs_from_base_to_head(void)
{
	struct tree_operation ops[2] = { { .seq = 1 }, { .seq = 2 } };
	struct tree_publication pub = { .operations = ops, .n_operations = 2,
					.head_seq = 2 };

	EXPECT_EQ(tree_publication_check(&pub), 0);
	pub.head_seq = 3;
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	pub.head_seq = 2;
	ops[0].seq = 2;
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	ops[0].seq = 1;
	set(pub.parent_manifest_digest, sizeof(pub.parent_manifest_digest),
	    "sha256:aa");
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	set(pub.parent_manifest_digest, sizeof(pub.parent_manifest_digest),
	    DIGEST);
	EXPECT_EQ(tree_publication_check(&pub), 0);
	pub.n_operations = 0;
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	pub.head_seq = 0;
	EXPECT_EQ(tree_publication_check(&pub), 0);
	pub.base_seq = -1;
	pub.head_seq = -1;
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
}

/*
 * What sync checks of a publication: a tree ID its state can record, the
 * numbers and each operation's digests, naming the operation that fails.
 */
static void publication_verifies_as_sync_does(void)
{
	struct tree_publication pub = { .schema = 1, .generation = 1,
					.head_seq = 2 };
	struct tree_operation *op = operation();
	int bad_op = 0;

	set(pub.tree_id, sizeof(pub.tree_id), "t");
	for (int seq = 1; seq <= 2; seq++) {
		op->seq = seq;
		ASSERT_EQ(tree_operation_digest(op, op->operation_digest), 0);
		ASSERT_EQ(tree_publication_append(&pub, op), 0);
	}
	EXPECT_EQ(tree_publication_verify(&pub, &bad_op), 0);
	EXPECT_EQ(bad_op, -1);
	set(pub.tree_id, sizeof(pub.tree_id), "../t");
	bad_op = 0;
	EXPECT_EQ(tree_publication_verify(&pub, &bad_op), -EINVAL);
	EXPECT_EQ(bad_op, -1);
	set(pub.tree_id, sizeof(pub.tree_id), "t");
	pub.head_seq = 3;
	bad_op = 0;
	EXPECT_EQ(tree_publication_verify(&pub, &bad_op), -EINVAL);
	EXPECT_EQ(bad_op, -1);
	pub.head_seq = 2;
	pub.operations[1].operation_digest[7] ^= 1;
	EXPECT_EQ(tree_publication_verify(&pub, &bad_op), -EKEYREJECTED);
	EXPECT_EQ(bad_op, 1);
	pub.operations[0].id[0] = '.';
	EXPECT_EQ(tree_publication_verify(&pub, &bad_op), -EINVAL);
	EXPECT_EQ(bad_op, 0);
	tree_publication_free(&pub);
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/*
 * A segment past the first names its sealed predecessor and the history
 * root at its base, with operations or none; the first names neither.
 */
static void segment_names_its_base(void)
{
	struct tree_operation ops[2] = { { .seq = 3 }, { .seq = 4 } };
	struct tree_publication pub = { .operations = ops, .n_operations = 2,
					.base_seq = 2, .head_seq = 4 };

	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	set(pub.segment_manifest_digest, sizeof(pub.segment_manifest_digest),
	    SEALED);
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	set(pub.history_root, sizeof(pub.history_root), ROOT);
	EXPECT_EQ(tree_publication_check(&pub), 0);
	pub.segment_manifest_digest[0] = '\0';
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	set(pub.segment_manifest_digest, sizeof(pub.segment_manifest_digest),
	    "sha256:bb");
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	set(pub.segment_manifest_digest, sizeof(pub.segment_manifest_digest),
	    "sha512:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	set(pub.segment_manifest_digest, sizeof(pub.segment_manifest_digest),
	    SEALED);
	set(pub.history_root, sizeof(pub.history_root),
	    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde");
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	set(pub.history_root, sizeof(pub.history_root),
	    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg");
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	set(pub.history_root, sizeof(pub.history_root), ROOT);
	EXPECT_EQ(tree_publication_check(&pub), 0);
	pub.n_operations = 0;
	pub.head_seq = 2;
	EXPECT_EQ(tree_publication_check(&pub), 0);
	pub.segment_manifest_digest[0] = '\0';
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);

	ops[0].seq = 1;
	ops[1].seq = 2;
	pub = (struct tree_publication){ .operations = ops, .n_operations = 2,
					 .head_seq = 2 };
	set(pub.segment_manifest_digest, sizeof(pub.segment_manifest_digest),
	    SEALED);
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	pub.segment_manifest_digest[0] = '\0';
	set(pub.history_root, sizeof(pub.history_root), ROOT);
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	set(pub.history_root, sizeof(pub.history_root),
	    "0000000000000000000000000000000000000000000000000000000000000000");
	EXPECT_EQ(tree_publication_check(&pub), -EINVAL);
	pub.history_root[0] = '\0';
	EXPECT_EQ(tree_publication_check(&pub), 0);
}

/* A node never goes back to an older tree, or skips past its cursor. */
static void publication_follows_the_recorded_state(void)
{
	struct tree_state state = { .generation = 5, .last_seq = 3 };
	struct tree_publication pub = { .generation = 6, .head_seq = 4 };

	set(state.tree_id, sizeof(state.tree_id), "t");
	set(state.manifest_digest, sizeof(state.manifest_digest), "m5");
	set(pub.tree_id, sizeof(pub.tree_id), "t");
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m6"), 0);
	EXPECT_EQ(tree_publication_follows(&pub, NULL, "m6"), 0);
	set(pub.parent_manifest_digest, sizeof(pub.parent_manifest_digest),
	    "m5");
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m6"), 0);
	set(pub.parent_manifest_digest, sizeof(pub.parent_manifest_digest),
	    "m4");
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m6"), -ERANGE);
	pub.generation = 7;
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m7"), 0);
	pub.generation = 5;
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m5"), 0);
	EXPECT_EQ(tree_publication_follows(&pub, &state, "other"), -ERANGE);
	pub.generation = 7;
	pub.head_seq = 2;
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m7"), -ERANGE);
	pub.head_seq = 4;
	set(pub.tree_id, sizeof(pub.tree_id), "u");
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m7"), -EINVAL);
	state.generation = INT64_MAX;
	set(pub.tree_id, sizeof(pub.tree_id), "t");
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m7"), -ERANGE);
}

/* A subscription that names a tree takes publications of that tree alone. */
static void publication_is_of_the_expected_tree(void)
{
	struct tree_publication pub = {};

	set(pub.tree_id, sizeof(pub.tree_id), "fleet-base");
	EXPECT_EQ(tree_publication_expected(&pub, ""), 0);
	EXPECT_EQ(tree_publication_expected(&pub, "fleet-base"), 0);
	EXPECT_EQ(tree_publication_expected(&pub, "fleet"), -EINVAL);
	EXPECT_EQ(tree_publication_expected(&pub, "fleet-base-canary"),
		  -EINVAL);
	EXPECT_EQ(tree_publication_expected(&pub, "Fleet-base"), -EINVAL);
}

/*
 * A node behind a segment's base walks back to it, once the publication
 * would otherwise follow; a node at or past the base does not.
 */
static void segment_asks_for_a_walk(void)
{
	struct tree_state state = { .generation = 5, .last_seq = 3,
				    .head_seq = 4 };
	struct tree_publication pub = { .generation = 8, .base_seq = 4,
					.head_seq = 6 };

	set(state.tree_id, sizeof(state.tree_id), "t");
	set(state.manifest_digest, sizeof(state.manifest_digest), "m5");
	set(pub.tree_id, sizeof(pub.tree_id), "t");
	EXPECT_EQ(tree_publication_follows(&pub, NULL, "m8"),
		  TREE_FOLLOWS_WALK);
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m8"),
		  TREE_FOLLOWS_WALK);
	state.last_seq = 4;
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m8"), 0);
	state.last_seq = 5;
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m8"), 0);
	state.last_seq = 6;
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m8"), 0);
	state.last_seq = 7;
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m8"), -ERANGE);

	state.last_seq = 3;
	pub.generation = 6;
	set(pub.parent_manifest_digest, sizeof(pub.parent_manifest_digest),
	    "m5");
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m6"),
		  TREE_FOLLOWS_WALK);
	set(pub.parent_manifest_digest, sizeof(pub.parent_manifest_digest),
	    "m4");
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m6"), -ERANGE);
	pub.generation = 5;
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m6"), -ERANGE);
	pub.generation = 8;
	set(pub.tree_id, sizeof(pub.tree_id), "u");
	EXPECT_EQ(tree_publication_follows(&pub, &state, "m8"), -EINVAL);
}

/*
 * One step back: the sealed segment the successor names, right before it
 * and holding an operation, behind a successor with operations or none.
 */
static void segment_precedes_its_successor(void)
{
	struct tree_publication pred = { .generation = 3, .base_seq = 0,
					 .head_seq = 2 };
	struct tree_publication succ = { .generation = 4, .base_seq = 2,
					 .head_seq = 4 };

	set(pred.tree_id, sizeof(pred.tree_id), "t");
	set(succ.tree_id, sizeof(succ.tree_id), "t");
	set(succ.segment_manifest_digest, sizeof(succ.segment_manifest_digest),
	    SEALED);
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), 0);
	EXPECT_EQ(tree_segment_precedes(&pred, DIGEST, &succ), -ERANGE);
	set(pred.tree_id, sizeof(pred.tree_id), "u");
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), -ERANGE);
	set(pred.tree_id, sizeof(pred.tree_id), "t");
	pred.head_seq = 1;
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), -ERANGE);
	pred.head_seq = 3;
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), -ERANGE);
	pred.head_seq = 2;
	pred.generation = 4;
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), -ERANGE);
	pred.generation = 5;
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), -ERANGE);
	pred.generation = 1;
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), 0);
	pred.base_seq = 2;
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), -ERANGE);
	pred.base_seq = 1;
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), 0);
	succ.head_seq = 2;
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), 0);
	succ.base_seq = 0;
	pred.head_seq = 0;
	EXPECT_EQ(tree_segment_precedes(&pred, SEALED, &succ), -ERANGE);
	succ.segment_manifest_digest[0] = '\0';
	EXPECT_EQ(tree_segment_precedes(&pred, "", &succ), -ERANGE);
}

/*
 * A joining node may walk further back than one that holds upatches of the
 * tree, and neither past its limit.
 */
static void walk_stays_within_its_limit(void)
{
	EXPECT_EQ(tree_walk_within(0, 0), 0);
	EXPECT_EQ(tree_walk_within(TREE_MAX_JOIN_OPS, 0), 0);
	EXPECT_EQ(tree_walk_within((__s64)TREE_MAX_JOIN_OPS + 1, 0), -E2BIG);
	EXPECT_EQ(tree_walk_within(1 + TREE_MAX_WALK_OPS, 1), 0);
	EXPECT_EQ(tree_walk_within(2 + TREE_MAX_WALK_OPS, 1), -E2BIG);
	EXPECT_EQ(tree_walk_within(INT64_MAX, 1), -E2BIG);
	EXPECT_EQ(tree_walk_within(3, 7), 0);
	EXPECT_EQ(tree_walk_within(-1, 0), -EINVAL);
	EXPECT_EQ(tree_walk_within(INT64_MAX, -1), -EINVAL);
}

/* The history root at any seq of a segment, folded from its base. */
static void history_folds_from_the_base(void)
{
	struct tree_publication pub = { .base_seq = 4, .head_seq = 6 };
	struct tree_operation *ops = xcalloc(2, sizeof(*ops));
	__u8 base[32], one[32], two[32], digest[32], out[32];

	ASSERT_TRUE(ops);
	pub.operations = ops;
	pub.n_operations = 2;
	ops[0].seq = 5;
	ops[1].seq = 6;
	set(ops[0].operation_digest, sizeof(ops[0].operation_digest), DIGEST);
	set(ops[1].operation_digest, sizeof(ops[1].operation_digest), SEALED);
	set(pub.history_root, sizeof(pub.history_root), ROOT);
	ASSERT_EQ(hex_decode(ROOT, base, sizeof(base)), 0);
	ASSERT_EQ(sha256_digest_decode(DIGEST, digest), 0);
	ASSERT_EQ(chain_history_step(base, digest, one), 0);
	ASSERT_EQ(sha256_digest_decode(SEALED, digest), 0);
	ASSERT_EQ(chain_history_step(one, digest, two), 0);

	EXPECT_EQ(tree_history_at(&pub, 4, out), 0);
	EXPECT_EQ(memcmp(out, base, 32), 0);
	EXPECT_EQ(tree_history_at(&pub, 5, out), 0);
	EXPECT_EQ(memcmp(out, one, 32), 0);
	EXPECT_EQ(tree_history_at(&pub, 6, out), 0);
	EXPECT_EQ(memcmp(out, two, 32), 0);
	EXPECT_EQ(tree_history_at(&pub, 3, out), -EINVAL);
	EXPECT_EQ(tree_history_at(&pub, 7, out), -EINVAL);

	/* The first segment starts from 32 zero bytes, whatever it holds. */
	pub.base_seq = 0;
	ops[0].seq = 1;
	ops[1].seq = 2;
	pub.head_seq = 2;
	memset(base, 0, sizeof(base));
	EXPECT_EQ(tree_history_at(&pub, 0, out), 0);
	EXPECT_EQ(memcmp(out, base, 32), 0);
	ASSERT_EQ(sha256_digest_decode(DIGEST, digest), 0);
	ASSERT_EQ(chain_history_step(base, digest, one), 0);
	EXPECT_EQ(tree_history_at(&pub, 1, out), 0);
	EXPECT_EQ(memcmp(out, one, 32), 0);

	pub.base_seq = 4;
	set(pub.history_root, sizeof(pub.history_root), "00");
	EXPECT_EQ(tree_history_at(&pub, 4, out), -EINVAL);
	set(pub.history_root, sizeof(pub.history_root), ROOT);
	ops[0].seq = 5;
	ops[1].seq = 6;
	pub.head_seq = 6;
	ops[1].operation_digest[7] = 'x';
	EXPECT_EQ(tree_history_at(&pub, 5, out), 0);
	EXPECT_EQ(tree_history_at(&pub, 6, out), -EINVAL);
	xfree(ops, 2 * sizeof(*ops));
}

static const struct unit_case cases[] = {
	UNIT_CASE(operation_digest_keeps_its_canonical_bytes),
	UNIT_CASE(operation_takes_no_control_character),
	UNIT_CASE(publication_reads_back),
	UNIT_CASE(publication_carries_keys_outside_the_digest),
	UNIT_CASE(publication_reads_past_malformed_fixes),
	UNIT_CASE(segment_reads_back),
	UNIT_CASE(segment_refuses_malformed_keys),
	UNIT_CASE(operation_digest_is_of_rfc8785),
	UNIT_CASE(operation_validates_against_its_digest),
	UNIT_CASE(operation_validates_against_its_earlier_digest),
	UNIT_CASE(publication_runs_from_base_to_head),
	UNIT_CASE(publication_verifies_as_sync_does),
	UNIT_CASE(segment_names_its_base),
	UNIT_CASE(publication_follows_the_recorded_state),
	UNIT_CASE(publication_is_of_the_expected_tree),
	UNIT_CASE(accepted_trees_read_back),
	UNIT_CASE(publication_writes_its_node),
	UNIT_CASE(publication_refuses_malformed_node),
	UNIT_CASE(publication_names_one_node),
	UNIT_CASE(segment_asks_for_a_walk),
	UNIT_CASE(segment_precedes_its_successor),
	UNIT_CASE(walk_stays_within_its_limit),
	UNIT_CASE(history_folds_from_the_base),
	UNIT_CASE(snapshot_reads_back),
	UNIT_CASE(snapshot_holds_more_than_a_publication),
	UNIT_CASE(snapshot_needs_its_keys),
	UNIT_CASE(snapshot_verifies_as_a_join_does),
	UNIT_CASE(segment_names_its_snapshot),
	UNIT_CASE(snapshot_link_is_whole_and_past_the_first_segment),
	{}
};

UNIT_SUITE(bpm_tree, cases);

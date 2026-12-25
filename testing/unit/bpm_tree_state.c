// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "../../util/paths.h"

static char tree_dir[4200], state_path[4300], outcomes_path[4300];
static char events_path[4300], pending_path[4300];
static char top_dir[4096], leaving_path[4300], left_path[4300];

#undef BPM_VAR_DIR
#define BPM_VAR_DIR top_dir
#undef BPM_TREE_LEAVING_PATH
#define BPM_TREE_LEAVING_PATH leaving_path
#undef BPM_TREE_LEFT_PATH
#define BPM_TREE_LEFT_PATH left_path
#undef BPM_TREE_VAR_DIR
#define BPM_TREE_VAR_DIR tree_dir
#undef BPM_TREE_STATE_PATH
#define BPM_TREE_STATE_PATH state_path
#undef BPM_TREE_EVENTLOG_PATH
#define BPM_TREE_EVENTLOG_PATH events_path
#undef BPM_TREE_PENDING_PATH
#define BPM_TREE_PENDING_PATH pending_path
#undef BPM_TREE_OUTCOMES_PATH
#define BPM_TREE_OUTCOMES_PATH outcomes_path

#include "../../util/bpm_tree_state.c"

#include "unit.h"

static char path[4096];

static void write_config_bytes(const char *text, size_t len, bool gz)
{
	const char *tmp = getenv("TMPDIR");
	int fd;

	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/shirudo-unit-kconfig-XXXXXX",
			       tmp && tmp[0] ? tmp : "/tmp") > 0);
	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	if (gz) {
		gzFile f = gzdopen(fd, "wb");

		ASSERT_TRUE(f);
		ASSERT_EQ(gzwrite(f, text, (__u32)len), (int)len);
		ASSERT_EQ(gzclose(f), Z_OK);
	} else {
		ASSERT_EQ(write_complete(fd, text, len), 0);
		ASSERT_EQ(close(fd), 0);
	}
}

static void write_config(const char *text, bool gz)
{
	write_config_bytes(text, strlen(text), gz);
}

/* What a config of len bytes reads as, with CONFIG_MODULES in *value. */
static int modules_read(const char *text, size_t len, bool gz,
			const char **value)
{
	static char values[TREE_MAX_KCONFIG][TREE_STRING_MAX];
	static int slots[TREE_SELECTOR_HASH_SIZE];
	static struct tree_selector sel;
	bool found[TREE_MAX_KCONFIG] = {};
	struct tree_selector_kv *kv;
	int ret;

	memset(&sel, 0, sizeof(sel));
	memset(values, 0, sizeof(values));
	ASSERT_EQ(tree_selector_kv_add(&sel.kconfig, &sel.n_kconfig,
				       TREE_MAX_KCONFIG, &kv), 0);
	strscpy_literal(kv->key, "CONFIG_MODULES");
	selector_hash_build(&sel, slots);
	write_config_bytes(text, len, gz);
	ret = read_selector_config_file(path, &sel, slots, values, found, gz);
	tree_selector_free(&sel);
	unlink(path);
	*value = found[0] ? values[0] : "-";
	return ret;
}

static const char *modules_in(const char *text, bool gz)
{
	const char *value;

	ASSERT_EQ(modules_read(text, strlen(text), gz, &value), 0);
	return value;
}

/*
 * A line longer than the read buffer came in parts, and the part from
 * the middle of a long string read as an option of its own.
 */
static void long_line_is_one_line(void)
{
	static const char head[] =
		"# CONFIG_MODULES is not set\nCONFIG_CMDLINE=\"";
	static const char tail[] = "CONFIG_MODULES=y\"\nCONFIG_X=y\n";
	char text[4096];

	memcpy(text, head, sizeof(head) - 1);
	memset(text + sizeof(head) - 1, ' ', 2014);
	memcpy(text + sizeof(head) - 1 + 2014, tail, sizeof(tail));
	EXPECT_STREQ(modules_in(text, false), "n");
	EXPECT_STREQ(modules_in(text, true), "n");
	EXPECT_STREQ(modules_in("CONFIG_MODULES=y\n", false), "y");
	EXPECT_STREQ(modules_in("CONFIG_MODULES=m", true), "m");
}

/*
 * A line is read as a string, which a NUL ends: the option of a line
 * that held one read as set to what stood ahead of it.
 */
static void config_with_a_nul_is_no_config(void)
{
	static const char text[] = "CONFIG_MODULES=y\0es\nCONFIG_X=y\n";
	const char *value;

	EXPECT_EQ(modules_read(text, sizeof(text) - 1, false, &value),
		  -EINVAL);
	EXPECT_EQ(modules_read(text, sizeof(text) - 1, true, &value), -EINVAL);
	ASSERT_EQ(modules_read(text, strlen(text), false, &value), 0);
	EXPECT_STREQ(value, "y");
}

/* A config written gzip'd or not, cut by cut bytes and extra appended. */
static int read_gz(bool gz, off_t cut, const char *extra)
{
	static char values[TREE_MAX_KCONFIG][TREE_STRING_MAX];
	static int slots[TREE_SELECTOR_HASH_SIZE];
	bool found[TREE_MAX_KCONFIG] = {};
	struct tree_selector sel = {};
	struct tree_selector_kv *kv;
	struct stat st;
	int fd, ret;

	ASSERT_EQ(tree_selector_kv_add(&sel.kconfig, &sel.n_kconfig,
				       TREE_MAX_KCONFIG, &kv), 0);
	strscpy_literal(kv->key, "CONFIG_MODULES");
	selector_hash_build(&sel, slots);
	write_config("CONFIG_MODULES=y\n", gz);
	ASSERT_EQ(stat(path, &st), 0);
	ASSERT_EQ(truncate(path, st.st_size - cut), 0);
	if (extra) {
		fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
		ASSERT_TRUE(fd >= 0);
		ASSERT_EQ(write_complete(fd, extra, strlen(extra)), 0);
		ASSERT_EQ(close(fd), 0);
	}
	ret = read_selector_config_file(path, &sel, slots, values, found, true);
	tree_selector_free(&sel);
	unlink(path);
	if (!ret && (!found[0] || strcmp(values[0], "y")))
		return 1;
	return ret;
}

static void gzip_config_is_one_whole_member(void)
{
	EXPECT_EQ(read_gz(true, 0, NULL), 0);
	EXPECT_EQ(read_gz(true, 1, NULL), -EINVAL);
	EXPECT_EQ(read_gz(true, 8, NULL), -EINVAL);
	EXPECT_EQ(read_gz(true, 0, "x"), -EINVAL);
	EXPECT_EQ(read_gz(false, 0, NULL), -EINVAL);
}

#define PENDING_DIGEST \
	"sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

static int pending(const char *doc, struct tree_pending *out)
{
	return tree_pending_parse(doc, strlen(doc), out);
}

static void pending_is_an_operation_in_flight(void)
{
	struct tree_pending p;

	ASSERT_EQ(pending("{\"schema\":1,\"seq\":3,\"id\":\"fix\","
			  "\"operation_digest\":\"" PENDING_DIGEST "\"}", &p), 0);
	EXPECT_EQ(p.seq, 3);
	EXPECT_STREQ(p.id, "fix");
	EXPECT_EQ(pending("{\"schema\":2,\"seq\":3,\"id\":\"fix\","
			  "\"operation_digest\":\"" PENDING_DIGEST "\"}", &p),
		  -EINVAL);
	EXPECT_EQ(pending("{\"schema\":1,\"seq\":0,\"id\":\"fix\","
			  "\"operation_digest\":\"" PENDING_DIGEST "\"}", &p),
		  -EINVAL);
	EXPECT_EQ(pending("{\"schema\":1,\"seq\":3,\"id\":\"../fix\","
			  "\"operation_digest\":\"" PENDING_DIGEST "\"}", &p),
		  -EINVAL);
	EXPECT_EQ(pending("{\"schema\":1,\"seq\":3,\"id\":\"fix\","
			  "\"operation_digest\":\"sha256:00\"}", &p), -EINVAL);
}

#define LEAVING_ROOT \
	"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
#define LEAVING_JOIN(schema, from, generation, seq, root, to, join) \
	"{\"schema\":" schema ",\"tree_id\":\"" from "\",\"generation\":" \
	generation ",\"last_seq\":" seq ",\"projection_root\":\"" root \
	"\",\"to\":\"" to "\"," join "}"
#define JOIN_AT(generation, manifest, head, seq, root, snapshot) \
	"\"join_generation\":" generation ",\"join_manifest_digest\":\"" \
	manifest "\",\"join_head_seq\":" head ",\"join_seq\":" seq \
	",\"join_history_root\":\"" root "\",\"join_snapshot_digest\":\"" \
	snapshot "\""
/* A join that starts at the tree's first segment, through no snapshot. */
#define JOIN(generation, manifest, head) \
	JOIN_AT(generation, manifest, head, "0", "", "")
#define LEAVING_MANIFEST "sha256:" LEAVING_ROOT
#define LEAVING(schema, from, generation, seq, root, to) \
	LEAVING_JOIN(schema, from, generation, seq, root, to, \
		     JOIN("7", LEAVING_MANIFEST, "3"))

static int leaving(const char *doc, struct tree_leaving *out)
{
	return tree_leaving_parse(doc, strlen(doc), out);
}

/* The tree left, where it was left, and the tree it is left for. */
static void leaving_is_a_leave_in_progress(void)
{
	struct tree_leaving l;

	ASSERT_EQ(leaving(LEAVING("1", "fleet-base", "5", "12", LEAVING_ROOT,
				  "fleet-canary"), &l), 0);
	EXPECT_STREQ(l.tree_id, "fleet-base");
	EXPECT_EQ(l.generation, 5);
	EXPECT_EQ(l.last_seq, 12);
	EXPECT_STREQ(l.projection_root, LEAVING_ROOT);
	EXPECT_STREQ(l.to, "fleet-canary");
	EXPECT_EQ(l.join_generation, 7);
	EXPECT_STREQ(l.join_manifest_digest, LEAVING_MANIFEST);
	EXPECT_EQ(l.join_head_seq, 3);
	EXPECT_EQ(l.join_seq, 0);
	EXPECT_STREQ(l.join_history_root, "");
	EXPECT_STREQ(l.join_snapshot_digest, "");
	/* A tree left before it applied anything is left at 0. */
	EXPECT_EQ(leaving(LEAVING("1", "a", "0", "0", LEAVING_ROOT, "b"), &l),
		  0);
	EXPECT_EQ(leaving(LEAVING("2", "a", "5", "12", LEAVING_ROOT, "b"), &l),
		  -EINVAL);
	EXPECT_EQ(leaving(LEAVING("1", "a", "5", "12", LEAVING_ROOT, "a"), &l),
		  -EINVAL);
	EXPECT_EQ(leaving(LEAVING("1", "../a", "5", "12", LEAVING_ROOT, "b"),
			  &l), -EINVAL);
	EXPECT_EQ(leaving(LEAVING("1", "a", "5", "12", LEAVING_ROOT, ""), &l),
		  -EINVAL);
	EXPECT_EQ(leaving(LEAVING("1", "a", "-1", "12", LEAVING_ROOT, "b"),
			  &l), -EINVAL);
	EXPECT_EQ(leaving(LEAVING("1", "a", "5", "-1", LEAVING_ROOT, "b"), &l),
		  -EINVAL);
	EXPECT_EQ(leaving(LEAVING("1", "a", "5", "12", "0011", "b"), &l),
		  -EINVAL);
	EXPECT_EQ(leaving("{\"schema\":1,\"tree_id\":\"a\",\"generation\":5,"
			  "\"last_seq\":12,\"projection_root\":\""
			  LEAVING_ROOT "\"}", &l), -EINVAL);
	/* The tree joined, at a first segment that may hold no operation. */
	EXPECT_EQ(leaving(LEAVING_JOIN("1", "a", "5", "12", LEAVING_ROOT, "b",
				       JOIN("1", LEAVING_MANIFEST, "0")), &l),
		  0);
	EXPECT_EQ(leaving(LEAVING_JOIN("1", "a", "5", "12", LEAVING_ROOT, "b",
				       JOIN("-1", LEAVING_MANIFEST, "3")), &l),
		  -EINVAL);
	EXPECT_EQ(leaving(LEAVING_JOIN("1", "a", "5", "12", LEAVING_ROOT, "b",
				       JOIN("7", LEAVING_MANIFEST, "-1")), &l),
		  -EINVAL);
	EXPECT_EQ(leaving(LEAVING_JOIN("1", "a", "5", "12", LEAVING_ROOT, "b",
				       JOIN("7", LEAVING_ROOT, "3")), &l),
		  -EINVAL);
	EXPECT_EQ(leaving(LEAVING_JOIN("1", "a", "5", "12", LEAVING_ROOT, "b",
				       "\"join_generation\":7"), &l), -EINVAL);
	EXPECT_NE(leaving("", &l), 0);
}

static void use_tree(void);
static void drop_tree(void);

static void leaving_is_emitted_with_its_trees_and_its_cursor(void)
{
	struct tree_leaving l = { .generation = 5, .last_seq = 12 };
	char buf[128];
	struct json_emit e = { .buf = buf, .cap = sizeof(buf) };

	strscpy_literal(l.tree_id, "fleet-base");
	strscpy_literal(l.to, "fleet-canary");
	json_obj_open(&e);
	tree_leaving_emit(&e, &l);
	json_obj_close(&e);
	ASSERT_EQ(e.err, 0);
	EXPECT_STREQ(buf, "{\"leaving\":{\"tree_id\":\"fleet-base\","
			  "\"last_seq\":12,\"to\":\"fleet-canary\"}}");
}

static void leaving_reads_back_as_written(void)
{
	struct tree_leaving l = { .generation = 5, .last_seq = 12,
				  .join_generation = 7, .join_head_seq = 3 };
	struct tree_leaving back;

	use_tree();
	EXPECT_EQ(tree_leaving_read(&back), -ENOENT);
	strscpy_literal(l.tree_id, "fleet-base");
	strscpy_literal(l.projection_root, LEAVING_ROOT);
	strscpy_literal(l.to, "fleet-canary");
	strscpy_literal(l.join_manifest_digest, LEAVING_MANIFEST);
	ASSERT_EQ(tree_leaving_write(&l), 0);
	ASSERT_EQ(tree_leaving_read(&back), 0);
	EXPECT_STREQ(back.tree_id, "fleet-base");
	EXPECT_EQ(back.generation, 5);
	EXPECT_EQ(back.last_seq, 12);
	EXPECT_STREQ(back.projection_root, LEAVING_ROOT);
	EXPECT_STREQ(back.to, "fleet-canary");
	EXPECT_EQ(back.join_generation, 7);
	EXPECT_STREQ(back.join_manifest_digest, LEAVING_MANIFEST);
	EXPECT_EQ(back.join_head_seq, 3);
	EXPECT_EQ(back.join_seq, 0);
	EXPECT_STREQ(back.join_history_root, "");
	EXPECT_STREQ(back.join_snapshot_digest, "");
	drop_tree();
}

#define LEAVING_AT(head, seq, root, snapshot) \
	LEAVING_JOIN("1", "a", "5", "12", LEAVING_ROOT, "b", \
		     JOIN_AT("7", LEAVING_MANIFEST, head, seq, root, snapshot))

/*
 * A leave for a tree the node joins through a snapshot names the
 * snapshot, whole and within the segment that names it, and one that
 * joins by a walk names none.
 */
static void leaving_names_the_snapshot_of_its_join(void)
{
	struct tree_leaving l, back;

	ASSERT_EQ(leaving(LEAVING_AT("9", "4", LEAVING_ROOT, LEAVING_MANIFEST),
			  &l), 0);
	EXPECT_EQ(l.join_head_seq, 9);
	EXPECT_EQ(l.join_seq, 4);
	EXPECT_STREQ(l.join_history_root, LEAVING_ROOT);
	EXPECT_STREQ(l.join_snapshot_digest, LEAVING_MANIFEST);
	/* A segment that holds no operation of its own yet. */
	EXPECT_EQ(leaving(LEAVING_AT("4", "4", LEAVING_ROOT, LEAVING_MANIFEST),
			  &back), 0);
	EXPECT_EQ(leaving(LEAVING_AT("3", "4", LEAVING_ROOT, LEAVING_MANIFEST),
			  &back), -EINVAL);
	EXPECT_EQ(leaving(LEAVING_AT("9", "-4", LEAVING_ROOT, LEAVING_MANIFEST),
			  &back), -EINVAL);
	EXPECT_EQ(leaving(LEAVING_AT("9", "4", "0011", LEAVING_MANIFEST),
			  &back), -EINVAL);
	EXPECT_EQ(leaving(LEAVING_AT("9", "4", LEAVING_ROOT, LEAVING_ROOT),
			  &back), -EINVAL);
	EXPECT_EQ(leaving(LEAVING_AT("9", "4", LEAVING_ROOT, ""), &back),
		  -EINVAL);
	EXPECT_EQ(leaving(LEAVING_AT("9", "4", "", LEAVING_MANIFEST), &back),
		  -EINVAL);
	/* Without a snapshot, nothing of one. */
	EXPECT_EQ(leaving(LEAVING_AT("9", "0", LEAVING_ROOT, ""), &back),
		  -EINVAL);
	EXPECT_EQ(leaving(LEAVING_AT("9", "0", "", LEAVING_MANIFEST), &back),
		  -EINVAL);
	/* The record of a leave always says which of the two it is. */
	EXPECT_EQ(leaving(LEAVING_JOIN("1", "a", "5", "12", LEAVING_ROOT, "b",
				       "\"join_generation\":7,"
				       "\"join_manifest_digest\":\""
				       LEAVING_MANIFEST "\","
				       "\"join_head_seq\":9"), &back),
		  -EINVAL);

	use_tree();
	ASSERT_EQ(tree_leaving_write(&l), 0);
	ASSERT_EQ(tree_leaving_read(&back), 0);
	EXPECT_EQ(back.join_head_seq, 9);
	EXPECT_EQ(back.join_seq, 4);
	EXPECT_STREQ(back.join_history_root, LEAVING_ROOT);
	EXPECT_STREQ(back.join_snapshot_digest, LEAVING_MANIFEST);
	drop_tree();
}

static void publication_of(struct tree_publication *pub, const char *tree_id,
			   __s64 generation, __s64 head_seq)
{
	*pub = (struct tree_publication){ .generation = generation,
					  .head_seq = head_seq };
	ASSERT_TRUE(strscpy(pub->tree_id, tree_id, sizeof(pub->tree_id)) >= 0);
}

/*
 * A node that joins a tree again has no state to hold an older
 * publication against: the mark of its leave refuses one.
 */
static void left_tree_refuses_an_older_rejoin(void)
{
	static struct tree_left left, back;
	static struct tree_publication pub;
	struct tree_leaving l = { .generation = 5, .last_seq = 12 };
	struct tree_left_mark dropped;

	use_tree();
	ASSERT_EQ(tree_left_read(&left), 0);
	EXPECT_EQ(left.n, 0);
	publication_of(&pub, "fleet-base", 1, 0);
	EXPECT_EQ(tree_left_allows(&left, &pub), 0);

	strscpy_literal(l.tree_id, "fleet-base");
	ASSERT_EQ(tree_left_add(&left, &l, &dropped), 0);
	EXPECT_STREQ(dropped.tree_id, "");
	ASSERT_EQ(tree_left_write(&left), 0);
	ASSERT_EQ(tree_left_read(&back), 0);
	ASSERT_EQ(back.n, 1);
	EXPECT_STREQ(back.marks[0].tree_id, "fleet-base");
	EXPECT_EQ(back.marks[0].generation, 5);
	EXPECT_EQ(back.marks[0].last_seq, 12);

	publication_of(&pub, "fleet-base", 5, 12);
	EXPECT_EQ(tree_left_allows(&back, &pub), 0);
	publication_of(&pub, "fleet-base", 9, 40);
	EXPECT_EQ(tree_left_allows(&back, &pub), 0);
	publication_of(&pub, "fleet-base", 4, 12);
	EXPECT_EQ(tree_left_allows(&back, &pub), -ERANGE);
	publication_of(&pub, "fleet-base", 5, 11);
	EXPECT_EQ(tree_left_allows(&back, &pub), -ERANGE);
	publication_of(&pub, "fleet-canary", 1, 0);
	EXPECT_EQ(tree_left_allows(&back, &pub), 0);

	/* A second leave of the tree raises its mark and never lowers it. */
	l.generation = 3;
	l.last_seq = 20;
	ASSERT_EQ(tree_left_add(&back, &l, &dropped), 0);
	EXPECT_STREQ(dropped.tree_id, "");
	EXPECT_EQ(back.n, 1);
	EXPECT_EQ(back.marks[0].generation, 5);
	EXPECT_EQ(back.marks[0].last_seq, 20);
	drop_tree();
}

/* A full record drops the tree left longest ago, never the leave. */
static void left_trees_drop_the_oldest(void)
{
	static struct tree_left left, back;
	static struct tree_publication pub;
	struct tree_leaving l = { .generation = 5, .last_seq = 12 };
	struct tree_left_mark dropped;
	int i;

	use_tree();
	for (i = 0; i < TREE_LEFT_MAX; i++) {
		ASSERT_TRUE(strsprintf(l.tree_id, sizeof(l.tree_id), "tree-%d",
				       i) > 0);
		ASSERT_EQ(tree_left_add(&left, &l, &dropped), 0);
		EXPECT_STREQ(dropped.tree_id, "");
	}
	EXPECT_EQ(left.n, TREE_LEFT_MAX);
	EXPECT_STREQ(left.marks[0].tree_id, "tree-0");
	/* A tree left again is the one left last, with its mark raised. */
	strscpy_literal(l.tree_id, "tree-0");
	l.generation = 7;
	l.last_seq = 3;
	ASSERT_EQ(tree_left_add(&left, &l, &dropped), 0);
	EXPECT_STREQ(dropped.tree_id, "");
	EXPECT_EQ(left.n, TREE_LEFT_MAX);
	EXPECT_STREQ(left.marks[0].tree_id, "tree-1");
	EXPECT_STREQ(left.marks[TREE_LEFT_MAX - 1].tree_id, "tree-0");
	EXPECT_EQ(left.marks[TREE_LEFT_MAX - 1].generation, 7);
	EXPECT_EQ(left.marks[TREE_LEFT_MAX - 1].last_seq, 12);
	/* One more tree takes the place of tree-1, which is forgotten. */
	strscpy_literal(l.tree_id, "one-more");
	ASSERT_EQ(tree_left_add(&left, &l, &dropped), 0);
	EXPECT_STREQ(dropped.tree_id, "tree-1");
	EXPECT_EQ(dropped.generation, 5);
	EXPECT_EQ(dropped.last_seq, 12);
	EXPECT_EQ(left.n, TREE_LEFT_MAX);
	EXPECT_STREQ(left.marks[0].tree_id, "tree-2");
	EXPECT_STREQ(left.marks[TREE_LEFT_MAX - 2].tree_id, "tree-0");
	EXPECT_STREQ(left.marks[TREE_LEFT_MAX - 1].tree_id, "one-more");
	publication_of(&pub, "tree-1", 1, 0);
	EXPECT_EQ(tree_left_allows(&left, &pub), 0);
	publication_of(&pub, "tree-0", 6, 12);
	EXPECT_EQ(tree_left_allows(&left, &pub), -ERANGE);
	publication_of(&pub, "tree-2", 4, 12);
	EXPECT_EQ(tree_left_allows(&left, &pub), -ERANGE);

	/* The file keeps the order, so the next drop is still the oldest. */
	ASSERT_EQ(tree_left_write(&left), 0);
	ASSERT_EQ(tree_left_read(&back), 0);
	ASSERT_EQ(back.n, TREE_LEFT_MAX);
	EXPECT_STREQ(back.marks[0].tree_id, "tree-2");
	EXPECT_STREQ(back.marks[TREE_LEFT_MAX - 1].tree_id, "one-more");
	strscpy_literal(l.tree_id, "two-more");
	ASSERT_EQ(tree_left_add(&back, &l, &dropped), 0);
	EXPECT_STREQ(dropped.tree_id, "tree-2");
	drop_tree();
}

static int left(const char *doc, struct tree_left *out)
{
	return tree_left_parse(doc, strlen(doc), out);
}

static void left_record_names_each_tree_once(void)
{
	static struct tree_left l;

	ASSERT_EQ(left("{\"schema\":1,\"trees\":[]}", &l), 0);
	EXPECT_EQ(l.n, 0);
	ASSERT_EQ(left("{\"schema\":1,\"trees\":["
		       "{\"tree_id\":\"a\",\"generation\":1,\"last_seq\":2},"
		       "{\"tree_id\":\"b\",\"generation\":0,\"last_seq\":0}]}",
		       &l), 0);
	EXPECT_EQ(l.n, 2);
	EXPECT_STREQ(l.marks[1].tree_id, "b");
	EXPECT_EQ(left("{\"schema\":2,\"trees\":[]}", &l), -EINVAL);
	EXPECT_EQ(left("{\"schema\":1}", &l), -EINVAL);
	EXPECT_EQ(left("{\"schema\":1,\"trees\":["
		       "{\"tree_id\":\"a\",\"generation\":1,\"last_seq\":2},"
		       "{\"tree_id\":\"a\",\"generation\":3,\"last_seq\":4}]}",
		       &l), -EINVAL);
	EXPECT_EQ(l.n, 0);
	EXPECT_EQ(left("{\"schema\":1,\"trees\":["
		       "{\"tree_id\":\"../a\",\"generation\":1,\"last_seq\":2}]}",
		       &l), -EINVAL);
	EXPECT_EQ(left("{\"schema\":1,\"trees\":["
		       "{\"tree_id\":\"a\",\"generation\":-1,\"last_seq\":2}]}",
		       &l), -EINVAL);
	EXPECT_EQ(left("{\"schema\":1,\"trees\":["
		       "{\"tree_id\":\"a\",\"generation\":1}]}", &l), -EINVAL);
}

/* As the format has it: blanks go but for those between a key and its =. */
static void labels_are_cut_at_the_first_equals(void)
{
	static struct tree_kv labels[4];
	int n = -1;

	write_config("# site=x\n  site = a \t\nzone=b=c\njunk\nempty=\t\n",
		     false);
	ASSERT_EQ(read_config_file(path, labels, &n, ARRAY_SIZE(labels)), 0);
	unlink(path);
	ASSERT_EQ(n, 3);
	EXPECT_STREQ(labels[0].key, "site ");
	EXPECT_STREQ(labels[0].value, "a");
	EXPECT_STREQ(labels[1].key, "zone");
	EXPECT_STREQ(labels[1].value, "b=c");
	EXPECT_STREQ(labels[2].key, "empty");
	EXPECT_STREQ(labels[2].value, "");
	EXPECT_EQ(read_config_file("/nonexistent/node.labels", labels, &n,
				   ARRAY_SIZE(labels)), -ENOENT);
	EXPECT_EQ(n, 0);
}

static void use_tree(void)
{
	const char *tmp = getenv("TMPDIR");

	ASSERT_TRUE(strsprintf(top_dir, sizeof(top_dir),
			       "%s/shirudo-unit-tree-XXXXXX",
			       tmp && tmp[0] ? tmp : "/tmp") > 0);
	ASSERT_TRUE(mkdtemp(top_dir));
	ASSERT_TRUE(strsprintf(tree_dir, sizeof(tree_dir), "%s/upatch-tree",
			       top_dir) > 0);
	ASSERT_TRUE(strsprintf(state_path, sizeof(state_path),
			       "%s/state.json", tree_dir) > 0);
	ASSERT_TRUE(strsprintf(outcomes_path, sizeof(outcomes_path),
			       "%s/outcomes", tree_dir) > 0);
	ASSERT_TRUE(strsprintf(events_path, sizeof(events_path),
			       "%s/tree-eventlog", tree_dir) > 0);
	ASSERT_TRUE(strsprintf(pending_path, sizeof(pending_path),
			       "%s/pending.json", tree_dir) > 0);
	ASSERT_TRUE(strsprintf(leaving_path, sizeof(leaving_path),
			       "%s/tree-leaving.json", top_dir) > 0);
	ASSERT_TRUE(strsprintf(left_path, sizeof(left_path),
			       "%s/tree-left.json", top_dir) > 0);
}

static void drop_tree(void)
{
	unlink(state_path);
	unlink(outcomes_path);
	unlink(leaving_path);
	unlink(left_path);
	rmdir(tree_dir);
	rmdir(top_dir);
}

static void write_text(const char *file, const char *text, int flags)
{
	int fd;

	ASSERT_TRUE(mkdir(tree_dir, 0700) == 0 || errno == EEXIST);
	fd = open(file, O_WRONLY | O_CREAT | O_CLOEXEC | flags, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, text, strlen(text)), 0);
	ASSERT_EQ(close(fd), 0);
}

static off_t outcomes_size(void)
{
	struct stat st;

	ASSERT_EQ(stat(outcomes_path, &st), 0);
	return st.st_size;
}

/* The roots a test gives the line of seq: every byte seq, or seq + 100. */
static void append_outcome(__s64 seq, enum tree_outcome outcome)
{
	__u8 projection[32], history[32];

	memset(projection, (int)seq, sizeof(projection));
	memset(history, (int)seq + 100, sizeof(history));
	ASSERT_EQ(tree_outcome_append(seq, outcome, projection, history), 0);
}

static void expect_roots(const __u8 projection[32], const __u8 history[32],
			 __s64 seq)
{
	__u8 want_projection[32] = {}, want_history[32] = {};

	if (seq) {
		memset(want_projection, (int)seq, sizeof(want_projection));
		memset(want_history, (int)seq + 100, sizeof(want_history));
	}
	EXPECT_MEMEQ(projection, want_projection, 32);
	EXPECT_MEMEQ(history, want_history, 32);
}

#define OUTCOME_LINE(seq, outcome)					\
	"{\"schema\":1,\"seq\":" #seq ",\"outcome\":" #outcome ","	\
	"\"projection_root\":\""					\
	"0101010101010101010101010101010101010101010101010101010101010101" \
	"\",\"history_root\":\""					\
	"6565656565656565656565656565656565656565656565656565656565656565" \
	"\"}\n"

/* The line of an operation of a snapshot, which has no history root. */
#define SNAPSHOT_LINE(seq, outcome)					\
	"{\"schema\":1,\"seq\":" #seq ",\"outcome\":" #outcome ","	\
	"\"projection_root\":\""					\
	"0101010101010101010101010101010101010101010101010101010101010101" \
	"\"}\n"

/* The root a test gives a snapshot's line and the join's: every byte 1. */
static void append_snapshot_outcome(__s64 seq, enum tree_outcome outcome)
{
	__u8 projection[32];

	memset(projection, 1, sizeof(projection));
	ASSERT_EQ(tree_outcome_append_snapshot(seq, outcome, projection), 0);
}

static void append_join(__s64 seq)
{
	__u8 projection[32], history[32];

	memset(projection, 1, sizeof(projection));
	memset(history, 101, sizeof(history));
	ASSERT_EQ(tree_outcomes_join(seq, projection, history), 0);
}

static void expect_outcomes(const char *want)
{
	char *text;
	size_t len;

	ASSERT_EQ(read_file(outcomes_path, 4096, &text, &len), 0);
	EXPECT_STREQ(text, want);
	xfree(text, len + 1);
}

static void outcomes_append_and_read_back(void)
{
	__u8 codes[3] = {}, projection[32], history[32];
	char *text;
	size_t len;

	use_tree();
	append_outcome(1, TREE_OUTCOME_APPLIED);
	ASSERT_EQ(read_file(outcomes_path, 4096, &text, &len), 0);
	EXPECT_STREQ(text, OUTCOME_LINE(1, 1));
	xfree(text, len + 1);
	append_outcome(2, TREE_OUTCOME_UNMATCHED);
	append_outcome(3, TREE_OUTCOME_MODULE_ABSENT);

	ASSERT_EQ(tree_outcomes_read(0, 3, codes, projection, history), 0);
	EXPECT_EQ(codes[0], 1);
	EXPECT_EQ(codes[1], 2);
	EXPECT_EQ(codes[2], 3);
	expect_roots(projection, history, 0);

	memset(codes, 0, sizeof(codes));
	ASSERT_EQ(tree_outcomes_read(1, 3, codes, projection, history), 0);
	EXPECT_EQ(codes[0], 2);
	EXPECT_EQ(codes[1], 3);
	EXPECT_EQ(codes[2], 0);
	expect_roots(projection, history, 1);

	ASSERT_EQ(tree_outcomes_read(3, 3, codes, projection, history), 0);
	expect_roots(projection, history, 3);
	ASSERT_EQ(tree_outcomes_read(0, 0, codes, projection, history), 0);
	expect_roots(projection, history, 0);

	EXPECT_EQ(tree_outcomes_read(2, 1, codes, projection, history),
		  -EINVAL);
	EXPECT_EQ(tree_outcomes_read(-1, 1, codes, projection, history),
		  -EINVAL);
	EXPECT_EQ(tree_outcome_append(0, TREE_OUTCOME_APPLIED, projection,
				      history), -EINVAL);
	EXPECT_EQ(tree_outcome_append(4, 0, projection, history), -EINVAL);
	EXPECT_EQ(tree_outcome_append(4, 4, projection, history), -EINVAL);
	drop_tree();
}

static void outcomes_torn_last_line_is_dropped(void)
{
	__u8 codes[3], projection[32], history[32];
	off_t whole;

	use_tree();
	append_outcome(1, TREE_OUTCOME_APPLIED);
	append_outcome(2, TREE_OUTCOME_UNMATCHED);
	whole = outcomes_size();
	write_text(outcomes_path, "{\"schema\":1,\"seq\":3,\"outc", O_APPEND);

	ASSERT_EQ(tree_outcomes_read(0, 2, codes, projection, history), 0);
	EXPECT_EQ(tree_outcomes_read(0, 3, codes, projection, history),
		  -EBADMSG);
	EXPECT_EQ(tree_outcomes_resume(3, history), -EBADMSG);
	ASSERT_EQ(tree_outcomes_resume(2, history), 0);
	EXPECT_EQ(outcomes_size(), whole);

	write_text(outcomes_path, "{\"schema\":1,\"seq\":3,\"outc", O_APPEND);
	append_outcome(3, TREE_OUTCOME_APPLIED);
	ASSERT_EQ(tree_outcomes_read(0, 3, codes, projection, history), 0);
	EXPECT_EQ(codes[2], 1);
	drop_tree();
}

static void outcomes_resume_cuts_past_last_seq(void)
{
	__u8 codes[4], projection[32], history[32], want[32] = {};
	off_t two;

	use_tree();
	memset(history, 0xff, sizeof(history));
	ASSERT_EQ(tree_outcomes_resume(0, history), 0);
	EXPECT_MEMEQ(history, want, sizeof(history));
	EXPECT_EQ(access(outcomes_path, F_OK), -1);
	EXPECT_EQ(tree_outcomes_resume(2, history), -ENOENT);
	EXPECT_EQ(tree_outcomes_resume(-1, history), -EINVAL);

	append_outcome(1, TREE_OUTCOME_APPLIED);
	append_outcome(2, TREE_OUTCOME_UNMATCHED);
	two = outcomes_size();
	append_outcome(3, TREE_OUTCOME_MODULE_ABSENT);
	append_outcome(4, TREE_OUTCOME_APPLIED);

	ASSERT_EQ(tree_outcomes_resume(2, history), 0);
	memset(want, 2 + 100, sizeof(want));
	EXPECT_MEMEQ(history, want, sizeof(history));
	EXPECT_EQ(outcomes_size(), two);
	ASSERT_EQ(tree_outcomes_read(0, 2, codes, projection, history), 0);
	EXPECT_EQ(codes[0], 1);
	EXPECT_EQ(codes[1], 2);
	EXPECT_EQ(tree_outcomes_read(0, 3, codes, projection, history),
		  -EBADMSG);

	EXPECT_EQ(tree_outcomes_resume(5, history), -EBADMSG);
	EXPECT_EQ(outcomes_size(), two);

	/* What follows last_seq goes unread: it need not be a line. */
	write_text(outcomes_path, "not a line\n" OUTCOME_LINE(9, 1),
		   O_APPEND);
	ASSERT_EQ(tree_outcomes_resume(2, history), 0);
	EXPECT_EQ(outcomes_size(), two);

	ASSERT_EQ(tree_outcomes_resume(0, history), 0);
	memset(want, 0, sizeof(want));
	EXPECT_MEMEQ(history, want, sizeof(history));
	EXPECT_EQ(outcomes_size(), 0);
	drop_tree();
}

static int read_outcomes(const char *text, __s64 to)
{
	__u8 codes[8], projection[32], history[32];

	write_text(outcomes_path, text, O_TRUNC);
	return tree_outcomes_read(0, to, codes, projection, history);
}

static void outcomes_gap_and_missing_line(void)
{
	__u8 codes[2], projection[32], history[32];

	use_tree();
	EXPECT_EQ(tree_outcomes_read(0, 1, codes, projection, history),
		  -ENOENT);
	EXPECT_EQ(read_outcomes(OUTCOME_LINE(1, 1), 1), 0);
	EXPECT_EQ(read_outcomes(OUTCOME_LINE(1, 1), 2), -EBADMSG);
	EXPECT_EQ(read_outcomes("", 1), -EBADMSG);

	EXPECT_EQ(read_outcomes(OUTCOME_LINE(1, 1) OUTCOME_LINE(3, 1), 3),
		  -EBADMSG);
	EXPECT_EQ(read_outcomes(OUTCOME_LINE(1, 1) OUTCOME_LINE(3, 1), 1), 0);
	EXPECT_EQ(read_outcomes(OUTCOME_LINE(2, 1), 2), -EBADMSG);
	EXPECT_EQ(read_outcomes(OUTCOME_LINE(1, 1) OUTCOME_LINE(1, 1), 2),
		  -EBADMSG);
	EXPECT_EQ(tree_outcomes_resume(2, history), -EBADMSG);

	EXPECT_EQ(read_outcomes(OUTCOME_LINE(1, 0), 1), -EBADMSG);
	EXPECT_EQ(read_outcomes(OUTCOME_LINE(1, 5), 1), -EBADMSG);
	EXPECT_EQ(read_outcomes(OUTCOME_LINE(0, 1), 1), -EBADMSG);
	EXPECT_EQ(read_outcomes("\n" OUTCOME_LINE(1, 1), 1), -EBADMSG);
	EXPECT_EQ(read_outcomes("not a line\n", 1), -EBADMSG);
	EXPECT_EQ(read_outcomes("{\"schema\":2,\"seq\":1,\"outcome\":1,"
				"\"projection_root\":\"\","
				"\"history_root\":\"\"}\n", 1), -EBADMSG);
	EXPECT_EQ(read_outcomes("{\"schema\":1,\"seq\":1,\"outcome\":1,"
				"\"projection_root\":\"01\","
				"\"history_root\":\"65\"}\n", 1), -EBADMSG);
	EXPECT_EQ(read_outcomes("{\"schema\":1,\"seq\":1,\"outcome\":1}\n", 1),
		  -EBADMSG);
	drop_tree();
}

/*
 * The history of a node that joined through a snapshot starts at the seq
 * it joined at, and has no line below it. A join starts from an empty
 * record, whatever an earlier one left.
 */
static void outcomes_start_at_a_join(void)
{
	__u8 codes[4] = {}, projection[32], history[32];

	use_tree();
	memset(projection, 1, sizeof(projection));
	memset(history, 101, sizeof(history));
	EXPECT_EQ(tree_outcomes_join(0, projection, history), -EINVAL);
	EXPECT_EQ(tree_outcomes_join_resume(0), 0);
	append_outcome(1, TREE_OUTCOME_APPLIED);
	ASSERT_EQ(tree_outcomes_join_resume(0), 0);
	EXPECT_EQ(outcomes_size(), 0);
	append_join(7);
	expect_outcomes(OUTCOME_LINE(7, 4));

	ASSERT_EQ(tree_outcomes_read(7, 7, codes, projection, history), 0);
	EXPECT_EQ(projection[0], 1);
	EXPECT_EQ(history[31], 101);
	EXPECT_EQ(tree_outcomes_read(7, 8, codes, projection, history),
		  -EBADMSG);
	append_outcome(8, TREE_OUTCOME_UNMATCHED);
	append_outcome(9, TREE_OUTCOME_APPLIED);
	ASSERT_EQ(tree_outcomes_read(7, 9, codes, projection, history), 0);
	EXPECT_EQ(codes[0], 2);
	EXPECT_EQ(codes[1], 1);
	EXPECT_EQ(projection[0], 1);
	ASSERT_EQ(tree_outcomes_read(8, 9, codes, projection, history), 0);
	expect_roots(projection, history, 8);

	EXPECT_EQ(tree_outcomes_read(0, 9, codes, projection, history),
		  -ERANGE);
	EXPECT_EQ(tree_outcomes_read(0, 0, codes, projection, history), 0);
	EXPECT_EQ(tree_outcomes_read(6, 9, codes, projection, history),
		  -ERANGE);
	EXPECT_EQ(tree_outcomes_resume(6, history), -ERANGE);
	ASSERT_EQ(tree_outcomes_resume(8, history), 0);
	EXPECT_EQ(history[0], 108);
	EXPECT_EQ(tree_outcomes_read(7, 9, codes, projection, history),
		  -EBADMSG);
	ASSERT_EQ(tree_outcomes_resume(7, history), 0);
	EXPECT_EQ(history[0], 101);

	/* Only the first line is a join. */
	EXPECT_EQ(read_outcomes(OUTCOME_LINE(1, 1) OUTCOME_LINE(2, 4), 2),
		  -EBADMSG);
	EXPECT_EQ(read_outcomes(OUTCOME_LINE(7, 4) OUTCOME_LINE(9, 1), 9),
		  -ERANGE);
	EXPECT_EQ(tree_outcomes_read(7, 9, codes, projection, history),
		  -EBADMSG);
	drop_tree();
}

/*
 * The lines of a snapshot's operations come before the line of the
 * join, in rising seq and none above it, and are no lines of the
 * history: a read by seq passes over them.
 */
static void outcomes_of_a_snapshot_come_before_the_join(void)
{
	__u8 codes[4] = {}, projection[32], history[32];

	use_tree();
	memset(projection, 1, sizeof(projection));
	EXPECT_EQ(tree_outcome_append_snapshot(0, TREE_OUTCOME_APPLIED,
					       projection), -EINVAL);
	EXPECT_EQ(tree_outcome_append_snapshot(2, 0, projection), -EINVAL);
	EXPECT_EQ(tree_outcome_append_snapshot(2, TREE_OUTCOME_JOINED,
					       projection), -EINVAL);
	append_snapshot_outcome(2, TREE_OUTCOME_APPLIED);
	append_snapshot_outcome(5, TREE_OUTCOME_UNMATCHED);
	append_snapshot_outcome(7, TREE_OUTCOME_MODULE_ABSENT);
	expect_outcomes(SNAPSHOT_LINE(2, 1) SNAPSHOT_LINE(5, 2)
			SNAPSHOT_LINE(7, 3));
	EXPECT_EQ(tree_outcomes_read(0, 0, codes, projection, history), 0);
	expect_roots(projection, history, 0);
	/* The history has no line before the join is done. */
	EXPECT_EQ(tree_outcomes_read(7, 7, codes, projection, history),
		  -EBADMSG);
	EXPECT_EQ(tree_outcomes_resume(7, history), -EBADMSG);

	append_join(7);
	ASSERT_EQ(tree_outcomes_read(7, 7, codes, projection, history), 0);
	EXPECT_EQ(projection[0], 1);
	EXPECT_EQ(history[31], 101);
	append_outcome(8, TREE_OUTCOME_UNMATCHED);
	append_outcome(9, TREE_OUTCOME_APPLIED);
	ASSERT_EQ(tree_outcomes_read(7, 9, codes, projection, history), 0);
	EXPECT_EQ(codes[0], 2);
	EXPECT_EQ(codes[1], 1);
	EXPECT_EQ(tree_outcomes_read(0, 9, codes, projection, history),
		  -ERANGE);
	EXPECT_EQ(tree_outcomes_read(5, 9, codes, projection, history),
		  -ERANGE);
	EXPECT_EQ(tree_outcomes_resume(5, history), -ERANGE);
	ASSERT_EQ(tree_outcomes_resume(8, history), 0);
	EXPECT_EQ(history[0], 108);
	ASSERT_EQ(tree_outcomes_resume(7, history), 0);
	EXPECT_EQ(history[0], 101);
	expect_outcomes(SNAPSHOT_LINE(2, 1) SNAPSHOT_LINE(5, 2)
			SNAPSHOT_LINE(7, 3) OUTCOME_LINE(7, 4));

	/* No line of a snapshot follows a line of the history. */
	append_snapshot_outcome(8, TREE_OUTCOME_APPLIED);
	EXPECT_EQ(tree_outcomes_read(7, 8, codes, projection, history),
		  -EBADMSG);
	EXPECT_EQ(read_outcomes(OUTCOME_LINE(1, 1) SNAPSHOT_LINE(2, 1)
				OUTCOME_LINE(2, 1), 2), -EBADMSG);

	EXPECT_EQ(read_outcomes(SNAPSHOT_LINE(5, 1) OUTCOME_LINE(5, 4), 0), 0);
	EXPECT_EQ(tree_outcomes_read(5, 5, codes, projection, history), 0);
	EXPECT_EQ(read_outcomes(SNAPSHOT_LINE(5, 1) SNAPSHOT_LINE(5, 1)
				OUTCOME_LINE(7, 4), 0), 0);
	EXPECT_EQ(tree_outcomes_read(7, 7, codes, projection, history),
		  -EBADMSG);
	EXPECT_EQ(read_outcomes(SNAPSHOT_LINE(5, 1) SNAPSHOT_LINE(3, 1)
				OUTCOME_LINE(7, 4), 0), 0);
	EXPECT_EQ(tree_outcomes_read(7, 7, codes, projection, history),
		  -EBADMSG);
	/* The join is not below an operation of its snapshot. */
	EXPECT_EQ(read_outcomes(SNAPSHOT_LINE(5, 1) OUTCOME_LINE(4, 4), 0), 0);
	EXPECT_EQ(tree_outcomes_read(4, 4, codes, projection, history),
		  -EBADMSG);
	/* Only the line of the join follows them. */
	EXPECT_EQ(read_outcomes(SNAPSHOT_LINE(1, 1) OUTCOME_LINE(2, 1), 2),
		  -EBADMSG);
	EXPECT_EQ(read_outcomes(SNAPSHOT_LINE(1, 1), 1), -EBADMSG);
	EXPECT_EQ(read_outcomes(SNAPSHOT_LINE(1, 4) OUTCOME_LINE(1, 4), 0), 0);
	EXPECT_EQ(tree_outcomes_read(1, 1, codes, projection, history),
		  -EBADMSG);
	drop_tree();
}

/*
 * A join that stopped goes on from the lines its cursor covers: the
 * lines after the one at the cursor are dropped, the line of the join
 * included.
 */
static void outcomes_join_resume_keeps_the_committed_lines(void)
{
	__u8 history[32];

	use_tree();
	EXPECT_EQ(tree_outcomes_join_resume(-1), -EINVAL);
	EXPECT_EQ(tree_outcomes_join_resume(3), -ENOENT);
	EXPECT_EQ(tree_outcomes_join_resume(0), 0);

	append_snapshot_outcome(2, TREE_OUTCOME_APPLIED);
	append_snapshot_outcome(5, TREE_OUTCOME_UNMATCHED);
	append_snapshot_outcome(7, TREE_OUTCOME_APPLIED);
	append_join(7);
	EXPECT_EQ(tree_outcomes_join_resume(3), -EBADMSG);
	EXPECT_EQ(tree_outcomes_join_resume(9), -EBADMSG);
	expect_outcomes(SNAPSHOT_LINE(2, 1) SNAPSHOT_LINE(5, 2)
			SNAPSHOT_LINE(7, 1) OUTCOME_LINE(7, 4));
	ASSERT_EQ(tree_outcomes_join_resume(7), 0);
	expect_outcomes(SNAPSHOT_LINE(2, 1) SNAPSHOT_LINE(5, 2)
			SNAPSHOT_LINE(7, 1));
	ASSERT_EQ(tree_outcomes_join_resume(2), 0);
	expect_outcomes(SNAPSHOT_LINE(2, 1));

	/* A line that did not finish is dropped with the lines after the cursor. */
	write_text(outcomes_path, "{\"schema\":1,\"seq\":5", O_APPEND);
	ASSERT_EQ(tree_outcomes_join_resume(2), 0);
	expect_outcomes(SNAPSHOT_LINE(2, 1));
	append_snapshot_outcome(5, TREE_OUTCOME_APPLIED);
	append_join(5);
	ASSERT_EQ(tree_outcomes_resume(5, history), 0);
	EXPECT_EQ(history[0], 101);
	ASSERT_EQ(tree_outcomes_join_resume(0), 0);
	EXPECT_EQ(outcomes_size(), 0);

	/* The lines up to the cursor are those of a snapshot's operations. */
	write_text(outcomes_path, OUTCOME_LINE(1, 1) OUTCOME_LINE(2, 1),
		   O_TRUNC);
	EXPECT_EQ(tree_outcomes_join_resume(1), -EBADMSG);
	write_text(outcomes_path, OUTCOME_LINE(7, 4), O_TRUNC);
	EXPECT_EQ(tree_outcomes_join_resume(7), -EBADMSG);
	write_text(outcomes_path, SNAPSHOT_LINE(2, 1) "not a line\n"
		   SNAPSHOT_LINE(5, 1), O_TRUNC);
	EXPECT_EQ(tree_outcomes_join_resume(5), -EBADMSG);
	ASSERT_EQ(tree_outcomes_join_resume(2), 0);
	expect_outcomes(SNAPSHOT_LINE(2, 1));
	drop_tree();
}

/* The window over the record: its return, and what it gave in w and codes. */
static int window_of(__s64 join_seq, __s64 last_seq, __s64 head_seq,
		     size_t window, struct tree_window *w, __u8 codes[8])
{
	memset(codes, 0xa5, 8);
	return tree_outcomes_window(join_seq, last_seq, head_seq, window,
				    codes, w);
}

static void expect_window(const struct tree_window *w, const __u8 *codes,
			  __s64 base_seq, __u8 base_root, const char *want)
{
	__u8 root[32];

	memset(root, base_root, sizeof(root));
	EXPECT_EQ(w->base_seq, base_seq);
	EXPECT_MEMEQ(w->base_root, root, sizeof(root));
	EXPECT_UEQ(w->n, strlen(want));
	for (size_t i = 0; want[i]; i++)
		EXPECT_EQ(codes[i], want[i] - '0');
}

/*
 * The window of a node that took its tree from the first operation is
 * the last operations up to the head, the ones it has not reached among
 * them, and its base the seq before them.
 */
static void window_ends_at_the_head(void)
{
	struct tree_window w;
	__u8 codes[8];

	use_tree();
	ASSERT_EQ(window_of(0, 0, 3, 8, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "000");
	EXPECT_EQ(window_of(0, 0, 9, 8, &w, codes), -EBADMSG);
	EXPECT_EQ(window_of(0, 1, 3, 8, &w, codes), -ENOENT);
	EXPECT_EQ(window_of(-1, 0, 3, 8, &w, codes), -EINVAL);
	EXPECT_EQ(window_of(2, 1, 3, 8, &w, codes), -EINVAL);
	EXPECT_EQ(window_of(0, 4, 3, 8, &w, codes), -EINVAL);
	EXPECT_EQ(window_of(0, 0, 3, 0, &w, codes), -EINVAL);

	append_outcome(1, TREE_OUTCOME_APPLIED);
	append_outcome(2, TREE_OUTCOME_UNMATCHED);
	append_outcome(3, TREE_OUTCOME_MODULE_ABSENT);
	append_outcome(4, TREE_OUTCOME_UNMATCHED);
	append_outcome(5, TREE_OUTCOME_APPLIED);
	ASSERT_EQ(window_of(0, 5, 5, 8, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "12321");
	EXPECT_EQ(codes[5], 0);
	EXPECT_EQ(codes[7], 0);
	ASSERT_EQ(window_of(0, 5, 7, 8, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "1232100");
	ASSERT_EQ(window_of(0, 5, 5, 5, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "12321");
	ASSERT_EQ(window_of(0, 5, 5, 3, &w, codes), 0);
	expect_window(&w, codes, 2, 2, "321");
	EXPECT_EQ(codes[3], 0xa5);
	/* The lines past last_seq are those of a sync that stopped. */
	ASSERT_EQ(window_of(0, 3, 5, 3, &w, codes), 0);
	expect_window(&w, codes, 2, 2, "300");
	ASSERT_EQ(window_of(0, 2, 5, 3, &w, codes), 0);
	expect_window(&w, codes, 2, 2, "000");
	EXPECT_EQ(window_of(0, 1, 5, 3, &w, codes), -EBADMSG);
	EXPECT_EQ(window_of(0, 6, 6, 8, &w, codes), -EBADMSG);
	drop_tree();
}

/* The root a window test gives the line of a snapshot's operation: seq + 50. */
static void append_snapshot_at(__s64 seq, enum tree_outcome outcome)
{
	__u8 projection[32];

	memset(projection, (int)seq + 50, sizeof(projection));
	ASSERT_EQ(tree_outcome_append_snapshot(seq, outcome, projection), 0);
}

/*
 * The operations of the snapshot a node joined through come before the
 * ones past the join, and the window is the last of them all: its base
 * is 0 when it holds every one, else the operation before it, of the
 * snapshot or past the join.
 */
static void window_reaches_into_the_snapshot(void)
{
	struct tree_window w;
	__u8 codes[8];

	use_tree();
	append_snapshot_at(2, TREE_OUTCOME_APPLIED);
	append_snapshot_at(5, TREE_OUTCOME_UNMATCHED);
	append_snapshot_at(7, TREE_OUTCOME_MODULE_ABSENT);
	/* A join that is not done has no window. */
	EXPECT_EQ(window_of(7, 7, 7, 8, &w, codes), -EBADMSG);
	append_join(7);
	ASSERT_EQ(window_of(7, 7, 7, 8, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "123");
	ASSERT_EQ(window_of(7, 7, 9, 8, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "12300");
	append_outcome(8, TREE_OUTCOME_UNMATCHED);
	append_outcome(9, TREE_OUTCOME_APPLIED);
	ASSERT_EQ(window_of(7, 9, 9, 8, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "12321");
	ASSERT_EQ(window_of(7, 9, 9, 5, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "12321");
	ASSERT_EQ(window_of(7, 9, 9, 4, &w, codes), 0);
	expect_window(&w, codes, 2, 52, "2321");
	ASSERT_EQ(window_of(7, 9, 10, 4, &w, codes), 0);
	expect_window(&w, codes, 5, 55, "3210");
	/* Right past the snapshot, the base is its last operation. */
	ASSERT_EQ(window_of(7, 9, 9, 2, &w, codes), 0);
	expect_window(&w, codes, 7, 57, "21");
	ASSERT_EQ(window_of(7, 9, 11, 4, &w, codes), 0);
	expect_window(&w, codes, 7, 57, "2100");
	ASSERT_EQ(window_of(7, 9, 9, 1, &w, codes), 0);
	expect_window(&w, codes, 8, 8, "1");
	ASSERT_EQ(window_of(7, 8, 9, 3, &w, codes), 0);
	expect_window(&w, codes, 5, 55, "320");
	EXPECT_EQ(window_of(7, 7, 9, 1, &w, codes), -EBADMSG);

	/* The state names the join the record starts at. */
	EXPECT_EQ(window_of(5, 9, 9, 8, &w, codes), -EBADMSG);
	EXPECT_EQ(window_of(0, 9, 9, 8, &w, codes), -ERANGE);
	EXPECT_EQ(window_of(0, 9, 9, 3, &w, codes), -ERANGE);
	EXPECT_EQ(window_of(7, 10, 10, 8, &w, codes), -EBADMSG);
	drop_tree();
}

/*
 * A snapshot without operations leaves the window to the operations
 * past the join, and a window that holds them all has the base 0.
 */
static void window_past_an_empty_snapshot(void)
{
	struct tree_window w;
	__u8 codes[8];

	use_tree();
	append_join(7);
	append_outcome(8, TREE_OUTCOME_APPLIED);
	append_outcome(9, TREE_OUTCOME_UNMATCHED);
	ASSERT_EQ(window_of(7, 9, 9, 8, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "12");
	ASSERT_EQ(window_of(7, 9, 9, 2, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "12");
	ASSERT_EQ(window_of(7, 9, 9, 1, &w, codes), 0);
	expect_window(&w, codes, 8, 8, "2");
	ASSERT_EQ(window_of(7, 7, 7, 8, &w, codes), 0);
	expect_window(&w, codes, 0, 0, "");
	/* A record without a join is not that node's. */
	write_text(outcomes_path, OUTCOME_LINE(1, 1), O_TRUNC);
	EXPECT_EQ(window_of(1, 1, 1, 8, &w, codes), -EBADMSG);
	drop_tree();
}

struct window_entry {
	__s64	seq;
	__u8	code;
	__u8	root;
};

#define WINDOW_SNAPSHOT_MAX	3
#define WINDOW_PAST_JOIN	9
#define WINDOW_LIST_MAX		(WINDOW_SNAPSHOT_MAX + WINDOW_PAST_JOIN)

/*
 * The operations a node processes up to head_seq, in the order it does,
 * after a join at join_seq through a snapshot of lines operations: the
 * root of a snapshot's operation is its seq + 50 and that of a later
 * one its seq, as append_snapshot_at() and append_outcome() write them,
 * and an operation past last_seq has no outcome.
 */
static size_t window_list(struct window_entry *e, __s64 join_seq,
			  size_t lines, __s64 last_seq, __s64 head_seq)
{
	static const __s64 snapshot[WINDOW_SNAPSHOT_MAX] = { 1, 3, 4 };
	size_t n = 0;

	for (size_t i = 0; i < lines; i++)
		e[n++] = (struct window_entry){
			.seq = snapshot[i],
			.code = (__u8)(i % 3 + 1),
			.root = (__u8)(snapshot[i] + 50),
		};
	for (__s64 seq = join_seq + 1; seq <= head_seq; seq++)
		e[n++] = (struct window_entry){
			.seq = seq,
			.code = seq <= last_seq ? (__u8)(seq % 3 + 1) : 0,
			.root = (__u8)seq,
		};
	return n;
}

static void window_record(__s64 join_seq, size_t lines, __s64 last_seq)
{
	struct window_entry e[WINDOW_LIST_MAX];
	size_t n = window_list(e, join_seq, lines, last_seq, last_seq);

	for (size_t i = 0; i < lines; i++)
		append_snapshot_at(e[i].seq, e[i].code);
	if (join_seq)
		append_join(join_seq);
	for (size_t i = lines; i < n; i++)
		append_outcome(e[i].seq, e[i].code);
}

/*
 * Whether the window is the last window entries of the list, and its
 * base the entry before them.
 */
static bool window_ends_the_list(__s64 join_seq, size_t lines,
				 __s64 last_seq, __s64 head_seq,
				 size_t window)
{
	struct window_entry e[WINDOW_LIST_MAX];
	size_t n = window_list(e, join_seq, lines, last_seq, head_seq);
	size_t first = n > window ? n - window : 0;
	__u8 codes[8], root[32] = {};
	struct tree_window w;
	__s64 base = 0;
	int ret;

	ret = window_of(join_seq, last_seq, head_seq, window, &w, codes);
	/* The node has not reached the operation before the window. */
	if (first > lines && last_seq < e[first - 1].seq)
		return ret == -EBADMSG;
	if (first) {
		base = e[first - 1].seq;
		memset(root, e[first - 1].root, sizeof(root));
	}
	if (ret || w.n != n - first || w.base_seq != base ||
	    memcmp(w.base_root, root, sizeof(root)))
		return false;
	for (size_t i = 0; i < sizeof(codes); i++) {
		__u8 want = i < window ? 0 : 0xa5;

		if (i < n - first)
			want = e[first + i].code;
		if (codes[i] != want)
			return false;
	}
	return true;
}

static int windows_that_differ(__s64 join_seq, size_t lines)
{
	__s64 end = join_seq + WINDOW_PAST_JOIN;
	int differ = 0;

	for (__s64 last = join_seq; last <= end - 3; last++)
		for (__s64 head = last; head <= end; head++)
			for (size_t window = 1; window <= 8; window++) {
				if (window_ends_the_list(join_seq, lines, last,
							 head, window))
					continue;
				fprintf(stderr, "join %lld, %zu of a snapshot, last %lld, head %lld, window %zu\n",
					(long long)join_seq, lines,
					(long long)last, (long long)head,
					window);
				differ++;
			}
	return differ;
}

/*
 * Every window of 1 to 8 operations over every small record: a node
 * that took its tree from seq 1, and one that joined at seq 4 through a
 * snapshot of 0 to 3 operations, at each seq up to 6 past where it
 * started and each head up to 9 past it.
 */
static void window_is_the_end_of_what_the_node_processes(void)
{
	int differ = 0;

	for (size_t lines = 0; lines <= WINDOW_SNAPSHOT_MAX; lines++) {
		use_tree();
		window_record(4, lines, 4 + WINDOW_PAST_JOIN - 3);
		differ += windows_that_differ(4, lines);
		drop_tree();
	}
	use_tree();
	window_record(0, 0, WINDOW_PAST_JOIN - 3);
	differ += windows_that_differ(0, 0);
	drop_tree();
	EXPECT_EQ(differ, 0);
}

static void outcomes_longer_line_is_malformed(void)
{
	char text[2 * OUTCOME_LINE_MAX];

	use_tree();
	memset(text, ' ', sizeof(text));
	text[sizeof(text) - 2] = '\n';
	text[sizeof(text) - 1] = '\0';
	EXPECT_EQ(read_outcomes(text, 1), -EBADMSG);
	text[sizeof(text) - 2] = ' ';
	EXPECT_EQ(read_outcomes(text, 1), -EBADMSG);
	drop_tree();
}

static void outcomes_cover_the_state(void)
{
	__u8 history[32], zero[32] = {};

	use_tree();
	EXPECT_EQ(tree_outcomes_resume(1, history), -ENOENT);

	write_text(outcomes_path, OUTCOME_LINE(1, 1) OUTCOME_LINE(2, 2),
		   O_TRUNC);
	EXPECT_EQ(tree_outcomes_resume(3, history), -EBADMSG);
	ASSERT_EQ(tree_outcomes_resume(2, history), 0);
	EXPECT_TRUE(memcmp(history, zero, sizeof(history)) != 0);

	write_text(outcomes_path, OUTCOME_LINE(1, 1) OUTCOME_LINE(3, 2),
		   O_TRUNC);
	EXPECT_EQ(tree_outcomes_resume(3, history), -EBADMSG);
	ASSERT_EQ(tree_outcomes_resume(1, history), 0);

	write_text(outcomes_path, "", O_TRUNC);
	EXPECT_EQ(tree_outcomes_resume(1, history), -EBADMSG);
	drop_tree();
}

#define STATE_ROOT \
	"5c7761b120a9cf59e79e5a078227b450b7a39294db74bb3ba28e28c6ae196d27"
#define STATE_HEAD \
	"{\"schema\":1,\"tree_id\":\"prod\",\"generation\":3,\"last_seq\":5," \
	"\"projection_root\":\"" STATE_ROOT "\","			\
	"\"projection_root_tpm\":\"" STATE_ROOT "\","			\
	"\"manifest_digest\":\"" PENDING_DIGEST "\""

static int read_state(const char *text, struct tree_state *out)
{
	write_text(state_path, text, O_TRUNC);
	return tree_state_read(out);
}

static void state_names_its_publication_head_and_base(void)
{
	struct tree_state s, back;

	use_tree();
	EXPECT_EQ(tree_state_read(&s), -ENOENT);
	EXPECT_EQ(read_state(STATE_HEAD "}", &s), -EINVAL);
	EXPECT_EQ(read_state(STATE_HEAD ",\"head_seq\":7}", &s), -EINVAL);
	EXPECT_EQ(read_state(STATE_HEAD ",\"segment_base_seq\":0}", &s),
		  -EINVAL);
	ASSERT_EQ(read_state(STATE_HEAD ",\"head_seq\":7,"
			     "\"segment_base_seq\":2}", &s), 0);
	EXPECT_EQ(s.last_seq, 5);
	EXPECT_EQ(s.head_seq, 7);
	EXPECT_EQ(s.segment_base_seq, 2);
	/* A node that has not synced yet has no place to read its tree at. */
	EXPECT_STREQ(s.endpoint, "");
	EXPECT_STREQ(s.reference, "");

	s.head_seq = 9;
	s.segment_base_seq = 4;
	strscpy_literal(s.endpoint, "oci://registry.example/trees/prod");
	strscpy_literal(s.reference, "stable");
	ASSERT_EQ(tree_state_write(&s, &(struct tree_adds){}), 0);
	ASSERT_EQ(tree_state_read(&back), 0);
	EXPECT_STREQ(back.tree_id, "prod");
	EXPECT_EQ(back.generation, 3);
	EXPECT_EQ(back.last_seq, 5);
	EXPECT_STREQ(back.projection_root, STATE_ROOT);
	EXPECT_STREQ(back.projection_root_tpm, STATE_ROOT);
	EXPECT_STREQ(back.manifest_digest, PENDING_DIGEST);
	EXPECT_EQ(back.head_seq, 9);
	EXPECT_STREQ(back.endpoint, "oci://registry.example/trees/prod");
	EXPECT_STREQ(back.reference, "stable");
	EXPECT_EQ(back.segment_base_seq, 4);
	drop_tree();
}

#define STATE_JOIN(last, join, cursor, root, digest)			\
	"{\"schema\":1,\"tree_id\":\"prod\",\"generation\":3,"		\
	"\"last_seq\":" #last ","					\
	"\"projection_root\":\"" STATE_ROOT "\","			\
	"\"projection_root_tpm\":\"" STATE_ROOT "\","			\
	"\"manifest_digest\":\"" PENDING_DIGEST "\",\"head_seq\":9,"	\
	"\"segment_base_seq\":7,\"join_seq\":" #join ","		\
	"\"join_cursor\":" #cursor ",\"join_history_root\":\"" root "\"," \
	"\"join_manifest_digest\":\"" digest "\"}"

static void state_records_a_join_whole(void)
{
	struct tree_state s, back;
	char *text;
	size_t len;

	use_tree();
	ASSERT_EQ(read_state(STATE_JOIN(0, 7, 3, STATE_ROOT, PENDING_DIGEST),
			     &s), 0);
	EXPECT_EQ(s.join_seq, 7);
	EXPECT_EQ(s.join_cursor, 3);
	EXPECT_STREQ(s.join_history_root, STATE_ROOT);
	EXPECT_STREQ(s.join_manifest_digest, PENDING_DIGEST);
	s.last_seq = 8;
	s.join_cursor = 7;
	ASSERT_EQ(tree_state_write(&s, &(struct tree_adds){}), 0);
	ASSERT_EQ(tree_state_read(&back), 0);
	EXPECT_EQ(back.last_seq, 8);
	EXPECT_EQ(back.join_seq, 7);
	EXPECT_EQ(back.join_cursor, 7);
	EXPECT_STREQ(back.join_history_root, STATE_ROOT);
	EXPECT_STREQ(back.join_manifest_digest, PENDING_DIGEST);

	/* A cursor below the join is one of a node that walked. */
	EXPECT_EQ(read_state(STATE_JOIN(5, 7, 7, STATE_ROOT, PENDING_DIGEST),
			     &s), -EINVAL);
	EXPECT_EQ(read_state(STATE_JOIN(0, 7, 8, STATE_ROOT, PENDING_DIGEST),
			     &s), -EINVAL);
	EXPECT_EQ(read_state(STATE_JOIN(0, 7, -1, STATE_ROOT, PENDING_DIGEST),
			     &s), -EINVAL);
	EXPECT_EQ(read_state(STATE_JOIN(0, -7, 0, STATE_ROOT, PENDING_DIGEST),
			     &s), -EINVAL);
	EXPECT_EQ(read_state(STATE_JOIN(0, 7, 3, "5c", PENDING_DIGEST), &s),
		  -EINVAL);
	EXPECT_EQ(read_state(STATE_JOIN(0, 7, 3, STATE_ROOT, "sha256:5c"),
			     &s), -EINVAL);
	EXPECT_EQ(read_state(STATE_JOIN(0, 7, 3, STATE_ROOT, ""), &s),
		  -EINVAL);
	/* Without a join, nothing of one. */
	EXPECT_EQ(read_state(STATE_JOIN(5, 0, 0, STATE_ROOT, ""), &s),
		  -EINVAL);
	EXPECT_EQ(read_state(STATE_JOIN(5, 0, 2, "", ""), &s), -EINVAL);
	ASSERT_EQ(read_state(STATE_JOIN(5, 0, 0, "", ""), &s), 0);
	ASSERT_EQ(tree_state_write(&s, &(struct tree_adds){}), 0);
	ASSERT_EQ(read_file(state_path, 4096, &text, &len), 0);
	EXPECT_TRUE(!span_find(text, len, "join"));
	xfree(text, len + 1);
	drop_tree();
}

#define STATE_TAIL \
	"\"manifest_digest\":\"" PENDING_DIGEST "\",\"head_seq\":7,"	\
	"\"segment_base_seq\":0}"
#define STATE_NO_TPM_ROOT \
	"{\"schema\":1,\"tree_id\":\"prod\",\"generation\":3,\"last_seq\":5," \
	"\"projection_root\":\"" STATE_ROOT "\","

static void state_needs_both_projection_roots(void)
{
	struct tree_state s;

	use_tree();
	EXPECT_EQ(read_state(STATE_NO_TPM_ROOT STATE_TAIL, &s), -EINVAL);
	EXPECT_EQ(read_state(STATE_NO_TPM_ROOT "\"projection_root_tpm\":\"\","
			     STATE_TAIL, &s), -EINVAL);
	EXPECT_EQ(read_state(STATE_NO_TPM_ROOT "\"projection_root_tpm\":\"5c\","
			     STATE_TAIL, &s), -EINVAL);
	ASSERT_EQ(read_state(STATE_NO_TPM_ROOT "\"projection_root_tpm\":\""
			     STATE_ROOT "\"," STATE_TAIL, &s), 0);
	EXPECT_STREQ(s.projection_root_tpm, STATE_ROOT);
	drop_tree();
}

/*
 * The tree eventlog matches a state that was read and holds its replay,
 * and no state that could not be read; a log that does not replay
 * leaves the answer unset.
 */
static void eventlog_matches_only_a_state_read(void)
{
	struct tree_state s = {};
	__u8 next[64] = {}, root[32], replay[32];
	bool matches = true;

	use_tree();
	EXPECT_EQ(tree_eventlog_matches(&s, 0, replay, &matches), -ENOENT);
	EXPECT_TRUE(matches);
	ASSERT_EQ(sha256_digest_decode(PENDING_DIGEST, next + 32), 0);
	ASSERT_EQ(sha256_buffer(next, sizeof(next), root), 0);
	ASSERT_EQ(tree_event_append(1, PENDING_DIGEST, root), 0);
	hex_encode(root, sizeof(root), s.projection_root);
	ASSERT_EQ(tree_eventlog_matches(&s, 0, replay, &matches), 0);
	EXPECT_TRUE(matches);
	EXPECT_MEMEQ(replay, root, sizeof(root));
	ASSERT_EQ(tree_eventlog_matches(&s, -EINVAL, replay, &matches), 0);
	EXPECT_FALSE(matches);
	s.projection_root[0] = s.projection_root[0] == '0' ? '1' : '0';
	ASSERT_EQ(tree_eventlog_matches(&s, 0, replay, &matches), 0);
	EXPECT_FALSE(matches);
	s.projection_root[0] = '\0';
	matches = true;
	ASSERT_EQ(tree_eventlog_matches(&s, 0, replay, &matches), 0);
	EXPECT_FALSE(matches);
	unlink(events_path);
	drop_tree();
}

/*
 * The state holds an add until its delete is applied, a later add of the
 * name replacing its payload, and a state written before any add holds
 * none.
 */
static void state_holds_an_add_until_its_delete(void)
{
	struct tree_operation op = { .op = "add", .id = "fix" };
	struct tree_adds adds = {}, back;
	__u8 payload[32];
	struct tree_state s;

	use_tree();
	ASSERT_EQ(tree_adds_read(&back), 0);
	EXPECT_EQ(back.n, 0);
	ASSERT_EQ(read_state(STATE_HEAD ",\"head_seq\":7,"
			     "\"segment_base_seq\":2}", &s), 0);
	ASSERT_EQ(tree_adds_read(&back), 0);
	EXPECT_EQ(back.n, 0);

	strscpy_literal(op.artifact.payload_sha256, PENDING_DIGEST);
	ASSERT_EQ(tree_adds_apply(&adds, &op), 0);
	strscpy_literal(op.id, "other");
	ASSERT_EQ(tree_adds_apply(&adds, &op), 0);
	strscpy_literal(op.id, "fix");
	strscpy_literal(op.artifact.payload_sha256, "sha256:" STATE_ROOT);
	ASSERT_EQ(tree_adds_apply(&adds, &op), 0);
	ASSERT_EQ(tree_state_write(&s, &adds), 0);
	ASSERT_EQ(tree_adds_read(&back), 0);
	ASSERT_EQ(back.n, 2);
	EXPECT_STREQ(back.v[0].id, "fix");
	ASSERT_EQ(sha256_digest_decode("sha256:" STATE_ROOT, payload), 0);
	EXPECT_TRUE(!memcmp(back.v[0].payload, payload, sizeof(payload)));
	EXPECT_STREQ(back.v[1].id, "other");
	tree_adds_free(&back);

	strscpy_literal(op.op, "delete");
	ASSERT_EQ(tree_adds_apply(&adds, &op), 0);
	ASSERT_EQ(tree_state_write(&s, &adds), 0);
	ASSERT_EQ(tree_adds_read(&back), 0);
	ASSERT_EQ(back.n, 1);
	EXPECT_STREQ(back.v[0].id, "other");
	EXPECT_EQ(tree_state_read(&s), 0);
	EXPECT_EQ(s.last_seq, 5);
	tree_adds_free(&back);
	tree_adds_free(&adds);
	drop_tree();
}

static const struct unit_case cases[] = {
	UNIT_CASE(long_line_is_one_line),
	UNIT_CASE(config_with_a_nul_is_no_config),
	UNIT_CASE(gzip_config_is_one_whole_member),
	UNIT_CASE(pending_is_an_operation_in_flight),
	UNIT_CASE(leaving_is_a_leave_in_progress),
	UNIT_CASE(leaving_is_emitted_with_its_trees_and_its_cursor),
	UNIT_CASE(leaving_reads_back_as_written),
	UNIT_CASE(leaving_names_the_snapshot_of_its_join),
	UNIT_CASE(left_tree_refuses_an_older_rejoin),
	UNIT_CASE(left_trees_drop_the_oldest),
	UNIT_CASE(left_record_names_each_tree_once),
	UNIT_CASE(labels_are_cut_at_the_first_equals),
	UNIT_CASE(outcomes_append_and_read_back),
	UNIT_CASE(outcomes_torn_last_line_is_dropped),
	UNIT_CASE(outcomes_resume_cuts_past_last_seq),
	UNIT_CASE(outcomes_gap_and_missing_line),
	UNIT_CASE(outcomes_start_at_a_join),
	UNIT_CASE(outcomes_of_a_snapshot_come_before_the_join),
	UNIT_CASE(outcomes_join_resume_keeps_the_committed_lines),
	UNIT_CASE(window_ends_at_the_head),
	UNIT_CASE(window_reaches_into_the_snapshot),
	UNIT_CASE(window_past_an_empty_snapshot),
	UNIT_CASE(window_is_the_end_of_what_the_node_processes),
	UNIT_CASE(outcomes_longer_line_is_malformed),
	UNIT_CASE(outcomes_cover_the_state),
	UNIT_CASE(state_names_its_publication_head_and_base),
	UNIT_CASE(state_records_a_join_whole),
	UNIT_CASE(state_holds_an_add_until_its_delete),
	UNIT_CASE(state_needs_both_projection_roots),
	UNIT_CASE(eventlog_matches_only_a_state_read),
	{}
};

UNIT_SUITE(bpm_tree_state, cases);

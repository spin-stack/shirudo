// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cert_test.h"

#include <shirudo/string.h>

#include "crypto.h"
#include "json.h"
#include "keys.h"
#include "unit.h"

static struct trusted_set set;

static void member_is_found_by_fingerprint(void)
{
	__u8 absent[32];

	memset(&set, 0, sizeof(set));
	set.n = 2;
	memset(set.certs[0].fingerprint, 0x11, 32);
	memset(set.certs[1].fingerprint, 0x22, 32);
	memset(absent, 0x33, sizeof(absent));

	EXPECT_TRUE(keys_member(&set, set.certs[1].fingerprint) ==
		    &set.certs[1]);
	EXPECT_TRUE(!keys_member(&set, absent));
}

/* Entries past n are a stale tail, not members. */
static void member_past_the_count_is_none(void)
{
	__u8 stale[32];

	memset(&set, 0, sizeof(set));
	set.n = 1;
	memset(set.certs[1].fingerprint, 0x22, 32);
	memset(stale, 0x22, sizeof(stale));

	EXPECT_TRUE(!keys_member(&set, stale));
}

static int required_of(const char *algorithm)
{
	struct test_signer s;
	int ret;

	ASSERT_TRUE(test_signer_new(&s, algorithm));
	ret = keys_require_mldsa87(s.der, s.der_len, algorithm);
	test_signer_free(&s);
	return ret;
}

static void only_an_mldsa87_certificate_is_taken(void)
{
	static const __u8 junk[] = "no certificate";
	int ret;

	EXPECT_EQ(required_of("ML-DSA-87"), 0);
	EXPECT_EQ(required_of("ML-DSA-65"), -EKEYREJECTED);
	EXPECT_EQ(required_of("RSA"), -EKEYREJECTED);
	ret = keys_require_mldsa87(junk, sizeof(junk), "junk");
	EXPECT_TRUE(ret && ret != -EKEYREJECTED);
}

static char set_dir[PATH_MAX];

static void set_path(char path[PATH_MAX], const char *name)
{
	ASSERT_TRUE(strsprintf(path, PATH_MAX, "%s/%s", set_dir, name) > 0);
}

static void put(const char *name, const void *data, size_t len)
{
	char path[PATH_MAX];
	int fd;

	set_path(path, name);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write(fd, data, len), (ssize_t)len);
	ASSERT_EQ(close(fd), 0);
}

static void put_dir(const char *name)
{
	char path[PATH_MAX];

	set_path(path, name);
	ASSERT_EQ(mkdir(path, 0755), 0);
}

static void drop(const char *name)
{
	char path[PATH_MAX];

	set_path(path, name);
	if (unlink(path))
		rmdir(path);
}

/*
 * A keys directory: the certificate of primary, and under trusted/ the
 * certificate of member with the primary's vouch for it.
 */
static void make_set(const char *primary, const char *member)
{
	static const char prefix[] = KEYS_VOUCH_PREFIX;
	static __u8 payload[sizeof(prefix) + KEYS_DER_MAX];
	const char *tmp = getenv("TMPDIR");
	struct test_signer p, m;
	size_t vouch_len;
	__u8 *vouch;

	ASSERT_TRUE(strsprintf(set_dir, sizeof(set_dir),
			       "%s/shirudo-unit-keys-XXXXXX",
			       tmp && tmp[0] ? tmp : "/tmp") > 0);
	ASSERT_TRUE(mkdtemp(set_dir));
	ASSERT_TRUE(test_signer_new(&p, primary));
	ASSERT_TRUE(test_signer_new(&m, member));
	ASSERT_TRUE(sizeof(prefix) + m.der_len <= sizeof(payload));
	memcpy(payload, prefix, sizeof(prefix));
	memcpy(payload + sizeof(prefix), m.der, m.der_len);
	ASSERT_TRUE(test_sign(&p, payload, sizeof(prefix) + m.der_len, &vouch,
			      &vouch_len));
	put("cert.der", p.der, p.der_len);
	put_dir("trusted");
	put("trusted/member.der", m.der, m.der_len);
	put("trusted/member.vouch", vouch, vouch_len);
	OPENSSL_free(vouch);
	test_signer_free(&m);
	test_signer_free(&p);
}

static void drop_set(void)
{
	drop("trusted/member.vouch");
	drop("trusted/member.der");
	drop("trusted");
	drop("cert.der");
	rmdir(set_dir);
}

/* What a host keys directory of these two loads as: its members, or -errno. */
static int host_set_of(const char *primary, const char *member)
{
	int ret;

	make_set(primary, member);
	ret = keys_load(set_dir, NULL, true, &set);
	drop_set();
	return ret ? ret : (int)set.n;
}

/* The same for a config image, whose keys/ is that directory. */
static int image_set_of(const char *primary, const char *member)
{
	char cert[PATH_MAX];
	int fd, ret;

	make_set(primary, member);
	set_path(cert, "cert.der");
	fd = open(set_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ASSERT_TRUE(fd >= 0);
	ret = keys_load_image_at(cert, fd, true, &set);
	close(fd);
	drop_set();
	return ret ? ret : (int)set.n;
}

static void a_host_set_takes_mldsa87_alone(void)
{
	EXPECT_EQ(host_set_of("ML-DSA-87", "ML-DSA-87"), 2);
	EXPECT_EQ(host_set_of("ML-DSA-87", "ML-DSA-65"), -EKEYREJECTED);
	EXPECT_EQ(host_set_of("ML-DSA-87", "RSA"), -EKEYREJECTED);
	EXPECT_EQ(host_set_of("RSA", "ML-DSA-87"), -EKEYREJECTED);
}

static void an_image_set_takes_mldsa87_alone(void)
{
	EXPECT_EQ(image_set_of("ML-DSA-87", "ML-DSA-87"), 2);
	EXPECT_EQ(image_set_of("ML-DSA-87", "ML-DSA-65"), -EKEYREJECTED);
	EXPECT_EQ(image_set_of("ML-DSA-87", "RSA"), -EKEYREJECTED);
	EXPECT_EQ(image_set_of("ML-DSA-65", "ML-DSA-87"), -EKEYREJECTED);
}

/* A revoked certificate is only named, so it may hold the key it was made with. */
static void a_revoked_certificate_keeps_any_key(void)
{
	struct test_signer rsa;

	make_set("ML-DSA-87", "ML-DSA-87");
	ASSERT_TRUE(test_signer_new(&rsa, "RSA"));
	put_dir("revoked");
	put("revoked/retired.der", rsa.der, rsa.der_len);
	test_signer_free(&rsa);
	EXPECT_EQ(keys_load(set_dir, NULL, true, &set), 0);
	EXPECT_EQ(set.n, 2);
	EXPECT_EQ(set.n_revoked, 1);
	drop("revoked/retired.der");
	drop("revoked");
	drop_set();
}

/* Without a config image an authority is a file of the host. */
static void an_authority_that_is_no_file_is_not_read(void)
{
	struct cert cert = {};

	EXPECT_EQ(keys_read_authority("/nonexistent/shirudo-unit-ca.pem",
				      &cert), -ENOENT);
	EXPECT_TRUE(!cert.impl);
}

static struct key_scope scope;

/* A member with the scope text parses to, as a load gives it. */
static int scoped(const char *text, struct trusted_cert *c)
{
	size_t bad_line;
	int ret;

	memset(c, 0, sizeof(*c));
	ret = keys_scope_parse(text, strlen(text), &scope, &bad_line);
	c->scope = &scope;
	return ret ? (int)bad_line : 0;
}

static void member_without_scope_may_do_anything(void)
{
	struct trusted_cert c = {};

	EXPECT_TRUE(keys_may_sign_name(&c, "spin-seal"));
	EXPECT_TRUE(keys_may_vouch(&c));
	EXPECT_TRUE(keys_may_publish_tree(&c));
}

static void no_member_may_do_nothing(void)
{
	EXPECT_FALSE(keys_may_sign_name(NULL, "spin-seal"));
	EXPECT_FALSE(keys_may_vouch(NULL));
	EXPECT_FALSE(keys_may_publish_tree(NULL));
}

static void scope_allows_only_the_names_it_lists(void)
{
	struct trusted_cert c;

	ASSERT_EQ(scoped("# the tree key\nupatch tree-a\nupatch import-*\n",
			 &c), 0);
	EXPECT_TRUE(keys_may_sign_name(&c, "tree-a"));
	EXPECT_TRUE(keys_may_sign_name(&c, "import-x"));
	EXPECT_TRUE(keys_may_sign_name(&c, "import-"));
	EXPECT_FALSE(keys_may_sign_name(&c, "tree-ab"));
	EXPECT_FALSE(keys_may_sign_name(&c, "tree-"));
	EXPECT_FALSE(keys_may_sign_name(&c, "spin-seal"));
	EXPECT_FALSE(keys_may_vouch(&c));
	EXPECT_FALSE(keys_may_publish_tree(&c));
}

static void a_deny_rule_wins_over_any_allow(void)
{
	struct trusted_cert c;

	ASSERT_EQ(scoped("upatch !spin-seal\nupatch *\nupatch !spin-guard*", &c),
		  0);
	EXPECT_TRUE(keys_may_sign_name(&c, "third-party"));
	EXPECT_FALSE(keys_may_sign_name(&c, "spin-seal"));
	EXPECT_FALSE(keys_may_sign_name(&c, "spin-guard-2"));
	EXPECT_TRUE(keys_may_sign_name(&c, "spin-seal2"));
}

static void vouch_and_tree_are_granted_by_name(void)
{
	struct trusted_cert c;

	ASSERT_EQ(scoped("tree\n", &c), 0);
	EXPECT_TRUE(keys_may_publish_tree(&c));
	EXPECT_FALSE(keys_may_vouch(&c));
	EXPECT_FALSE(keys_may_sign_name(&c, "a"));
	ASSERT_EQ(scoped("vouch\n\n", &c), 0);
	EXPECT_TRUE(keys_may_vouch(&c));
	EXPECT_FALSE(keys_may_publish_tree(&c));
}

static void an_empty_scope_allows_nothing(void)
{
	struct trusted_cert c;

	ASSERT_EQ(scoped("", &c), 0);
	EXPECT_FALSE(keys_may_sign_name(&c, "a"));
	EXPECT_FALSE(keys_may_vouch(&c));
	EXPECT_FALSE(keys_may_publish_tree(&c));
}

static void a_member_without_scope_labels_in_slot_0(void)
{
	struct trusted_cert c = {};

	EXPECT_EQ(keys_policy_slot(&c), 0);
	EXPECT_EQ(keys_policy_slot(NULL), -ENOENT);
}

static void a_scope_names_the_slot_of_its_policy_state(void)
{
	struct trusted_cert c;

	ASSERT_EQ(scoped("upatch *\npolicy 7\n", &c), 0);
	EXPECT_EQ(keys_policy_slot(&c), 7);
	EXPECT_TRUE(keys_may_sign_name(&c, "app-sandbox"));
	ASSERT_EQ(scoped("policy 0\n", &c), 0);
	EXPECT_EQ(keys_policy_slot(&c), 0);
	EXPECT_FALSE(keys_may_sign_name(&c, "app-sandbox"));
	ASSERT_EQ(scoped("policy 31\n", &c), 0);
	EXPECT_EQ(keys_policy_slot(&c), POLICY_SLOTS - 1);
}

/* Such a key signs upatches, and none with policy labels. */
static void a_scope_without_a_policy_line_has_no_slot(void)
{
	struct trusted_cert c;

	ASSERT_EQ(scoped("upatch *\nvouch\ntree\n", &c), 0);
	EXPECT_EQ(keys_policy_slot(&c), -ENOENT);
	EXPECT_TRUE(keys_may_sign_name(&c, "app-sandbox"));
}

static void a_policy_line_outside_the_slots_is_refused(void)
{
	struct trusted_cert c;

	EXPECT_EQ(scoped("policy 32\n", &c), 1);
	EXPECT_EQ(scoped("upatch *\npolicy -1\n", &c), 2);
	EXPECT_EQ(scoped("policy\n", &c), 1);
	EXPECT_EQ(scoped("policy ", &c), 1);
	EXPECT_EQ(scoped("policy  1\n", &c), 1);
	EXPECT_EQ(scoped("policy 0x1\n", &c), 1);
	EXPECT_EQ(scoped("policy 1 ", &c), 1);
	EXPECT_EQ(scoped("policy 1\npolicy 1\n", &c), 2);
	EXPECT_EQ(scoped("policy 1\npolicy 2\n", &c), 2);
	EXPECT_FALSE(scope.has_policy);
}

/* The number of the first line that is not a rule. */
static void malformed_lines_are_refused_by_number(void)
{
	struct trusted_cert c;

	EXPECT_EQ(scoped("tree\nupatch\n", &c), 2);
	EXPECT_EQ(scoped("upatch  a\n", &c), 1);
	EXPECT_EQ(scoped("upatch a*b\n", &c), 1);
	EXPECT_EQ(scoped("upatch .hidden\n", &c), 1);
	EXPECT_EQ(scoped("upatch a/b\n", &c), 1);
	EXPECT_EQ(scoped("upatch !\n", &c), 1);
	EXPECT_EQ(scoped("# c\n vouch\n", &c), 2);
	EXPECT_EQ(scoped("Tree\n", &c), 1);
	EXPECT_EQ(scoped("tree\r\n", &c), 1);
	EXPECT_EQ(scoped("unload a\n", &c), 1);
	EXPECT_EQ(scope.n, 0);
	EXPECT_FALSE(scope.tree);
}

static void a_nul_in_a_rule_is_refused(void)
{
	static const char text[] = "upatch a\0b\n";
	size_t bad_line;

	EXPECT_EQ(keys_scope_parse(text, sizeof(text) - 1, &scope, &bad_line),
		  -EINVAL);
	EXPECT_UEQ(bad_line, 1);
}

static void rules_past_the_limit_are_refused(void)
{
	char text[KEYS_SCOPE_RULES_MAX * 16];
	size_t len = 0, bad_line;
	int i;

	for (i = 0; i <= KEYS_SCOPE_RULES_MAX; i++)
		len += (size_t)strsprintf(text + len, sizeof(text) - len,
					  "upatch n%d\n", i);
	EXPECT_EQ(keys_scope_parse(text, len, &scope, &bad_line), -EINVAL);
	EXPECT_UEQ(bad_line, KEYS_SCOPE_RULES_MAX + 1);
	len -= sizeof("upatch n32\n") - 1;
	EXPECT_EQ(keys_scope_parse(text, len, &scope, &bad_line), 0);
	EXPECT_UEQ(scope.n, KEYS_SCOPE_RULES_MAX);
}

static char scope_out[KEYS_SCOPE_TEXT_MAX];

/* The text and the JSON object keys and status show for a member. */
static const char *scope_shown(const struct key_scope *s, bool json)
{
	struct json_emit e = { .buf = scope_out, .cap = sizeof(scope_out) };

	if (!json) {
		EXPECT_EQ(keys_scope_text(s, scope_out, sizeof(scope_out)), 0);
		return scope_out;
	}
	json_obj_open(&e);
	keys_scope_json(&e, s);
	json_obj_close(&e);
	EXPECT_EQ(e.err, 0);
	return scope_out;
}

static void a_member_without_scope_shows_the_whole_authority(void)
{
	EXPECT_STREQ(scope_shown(NULL, false),
		     "none (any upatch, vouch, tree)");
	EXPECT_STREQ(scope_shown(NULL, true), "{\"scope\":null}");
}

static void a_scope_shows_its_names_and_grants(void)
{
	struct trusted_cert c;

	ASSERT_EQ(scoped("upatch tls-*\nupatch !tls-debug\nupatch web\n"
			 "tree\nvouch\n", &c), 0);
	EXPECT_STREQ(scope_shown(c.scope, false),
		     "upatch tls-* web; not tls-debug; vouch yes; tree yes; policy none");
	EXPECT_STREQ(scope_shown(c.scope, true),
		     "{\"scope\":{\"upatch\":[\"tls-*\",\"web\"],"
		     "\"upatch_denied\":[\"tls-debug\"],\"vouch\":true,"
		     "\"tree\":true,\"policy\":null}}");
	ASSERT_EQ(scoped("upatch *\npolicy 3\n", &c), 0);
	EXPECT_STREQ(scope_shown(c.scope, false),
		     "upatch *; vouch no; tree no; policy 3");
	EXPECT_STREQ(scope_shown(c.scope, true),
		     "{\"scope\":{\"upatch\":[\"*\"],\"upatch_denied\":[],"
		     "\"vouch\":false,\"tree\":false,\"policy\":3}}");
}

static void a_scope_without_an_allow_rule_shows_no_names(void)
{
	struct trusted_cert c;

	ASSERT_EQ(scoped("tree\n", &c), 0);
	EXPECT_STREQ(scope_shown(c.scope, false),
		     "upatch none; vouch no; tree yes; policy none");
	EXPECT_STREQ(scope_shown(c.scope, true),
		     "{\"scope\":{\"upatch\":[],\"upatch_denied\":[],"
		     "\"vouch\":false,\"tree\":true,\"policy\":null}}");
	ASSERT_EQ(scoped("upatch !spin-seal\n", &c), 0);
	EXPECT_STREQ(scope_shown(c.scope, false),
		     "upatch none; not spin-seal; vouch no; tree no; policy none");
}

/* Every rule at the longest pattern still fits the room the header gives. */
static void the_longest_scope_fits(void)
{
	struct key_scope s = { .n = KEYS_SCOPE_RULES_MAX, .vouch = true,
			       .tree = true };
	size_t i;

	for (i = 0; i < s.n; i++) {
		memset(s.rules[i].pattern, 'a', NAME_MAX);
		s.rules[i].deny = i % 2;
	}
	EXPECT_EQ(keys_scope_text(&s, scope_out, sizeof(scope_out)), 0);
	EXPECT_EQ(keys_scope_text(&s, scope_out, 64), -E2BIG);
}

static const struct unit_case cases[] = {
	UNIT_CASE(member_is_found_by_fingerprint),
	UNIT_CASE(member_past_the_count_is_none),
	UNIT_CASE(only_an_mldsa87_certificate_is_taken),
	UNIT_CASE(a_host_set_takes_mldsa87_alone),
	UNIT_CASE(an_image_set_takes_mldsa87_alone),
	UNIT_CASE(a_revoked_certificate_keeps_any_key),
	UNIT_CASE(an_authority_that_is_no_file_is_not_read),
	UNIT_CASE(member_without_scope_may_do_anything),
	UNIT_CASE(a_member_without_scope_shows_the_whole_authority),
	UNIT_CASE(a_scope_shows_its_names_and_grants),
	UNIT_CASE(a_scope_without_an_allow_rule_shows_no_names),
	UNIT_CASE(the_longest_scope_fits),
	UNIT_CASE(no_member_may_do_nothing),
	UNIT_CASE(scope_allows_only_the_names_it_lists),
	UNIT_CASE(a_deny_rule_wins_over_any_allow),
	UNIT_CASE(vouch_and_tree_are_granted_by_name),
	UNIT_CASE(an_empty_scope_allows_nothing),
	UNIT_CASE(a_member_without_scope_labels_in_slot_0),
	UNIT_CASE(a_scope_names_the_slot_of_its_policy_state),
	UNIT_CASE(a_scope_without_a_policy_line_has_no_slot),
	UNIT_CASE(a_policy_line_outside_the_slots_is_refused),
	UNIT_CASE(malformed_lines_are_refused_by_number),
	UNIT_CASE(a_nul_in_a_rule_is_refused),
	UNIT_CASE(rules_past_the_limit_are_refused),
	{}
};

UNIT_SUITE(keys, cases);

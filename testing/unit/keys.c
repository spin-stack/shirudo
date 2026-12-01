// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <shirudo/string.h>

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

static const struct unit_case cases[] = {
	UNIT_CASE(member_is_found_by_fingerprint),
	UNIT_CASE(member_past_the_count_is_none),
	UNIT_CASE(member_without_scope_may_do_anything),
	UNIT_CASE(no_member_may_do_nothing),
	UNIT_CASE(scope_allows_only_the_names_it_lists),
	UNIT_CASE(a_deny_rule_wins_over_any_allow),
	UNIT_CASE(vouch_and_tree_are_granted_by_name),
	UNIT_CASE(an_empty_scope_allows_nothing),
	UNIT_CASE(malformed_lines_are_refused_by_number),
	UNIT_CASE(a_nul_in_a_rule_is_refused),
	UNIT_CASE(rules_past_the_limit_are_refused),
	{}
};

UNIT_SUITE(keys, cases);

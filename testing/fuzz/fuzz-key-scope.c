// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * keys_scope_parse() over the .scope file beside a certificate of a
 * config image's keys/trusted, and what a member with that scope may do.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "keys.h"
#include "malloc.h"
#include "upatch.h"

static struct key_scope scope, again;

/* Every rule names a upatch, or a prefix of one ending in '*'. */
static void check_rules(const struct key_scope *s)
{
	char prefix[NAME_MAX + 1];
	size_t i, len;

	if (s->n > KEYS_SCOPE_RULES_MAX)
		abort();
	for (i = 0; i < s->n; i++) {
		len = strlen(s->rules[i].pattern);
		if (!len)
			abort();
		if (s->rules[i].pattern[len - 1] != '*') {
			if (!upatch_name_valid(s->rules[i].pattern))
				abort();
			continue;
		}
		memcpy(prefix, s->rules[i].pattern, len - 1);
		prefix[len - 1] = '\0';
		if (len > 1 && !upatch_name_valid(prefix))
			abort();
	}
}

/*
 * A name a deny rule spells out is never allowed, and one an allow rule
 * spells out is allowed unless a deny rule matches it.
 */
static void check_names(const struct key_scope *s)
{
	struct trusted_cert c = { .scope = s };
	size_t i, j;

	for (i = 0; i < s->n; i++) {
		const char *name = s->rules[i].pattern;
		bool allowed;

		if (strchr(name, '*'))
			continue;
		allowed = keys_may_sign_name(&c, name);
		if (s->rules[i].deny && allowed)
			abort();
		for (j = 0; allowed && j < s->n; j++) {
			if (s->rules[j].deny &&
			    !strcmp(s->rules[j].pattern, name))
				abort();
		}
	}
	if (!s->n && keys_may_sign_name(&c, "a"))
		abort();
}

/* A slot is one of the slots, and a scope without one gives none. */
static void check_slot(const struct key_scope *s)
{
	struct trusted_cert c = { .scope = s };
	int slot = keys_policy_slot(&c);

	if (s->has_policy ? slot != s->policy_slot || slot >= POLICY_SLOTS :
			    slot != -ENOENT)
		abort();
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	static const char comment[] = "\n# trailing comment\n";
	size_t bad_line, bad_again, len;
	char *text;
	int ret;

	if (size > KEYS_SCOPE_MAX)
		return 0;
	ret = keys_scope_parse((const char *)data, size, &scope, &bad_line);
	if (ret) {
		if (ret != -EINVAL || !bad_line || scope.n || scope.has_policy)
			abort();
		return 0;
	}
	check_rules(&scope);
	check_names(&scope);
	check_slot(&scope);

	/* A comment after the last line changes nothing. */
	len = size + sizeof(comment) - 1;
	text = xmalloc(len);
	if (!text)
		return 0;
	memcpy(text, data, size);
	memcpy(text + size, comment, sizeof(comment) - 1);
	if (keys_scope_parse(text, len, &again, &bad_again) ||
	    memcmp(&scope, &again, sizeof(scope)))
		abort();
	xfree(text, len);
	return 0;
}

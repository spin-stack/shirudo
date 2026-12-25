// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>

#include "chain.h"
#include "crypto.h"
#include "measured.h"
#include "unit.h"

#define BPF	UPATCH_TYPE_SIGNED_BPF
#define JAVA	UPATCH_TYPE_JAVA
#define PAYLOAD "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

/* An init event lists each upatch once, by a name a upatch can have. */
static void set_takes_each_upatch_once(void)
{
	struct measured_upatch set[2];
	size_t n = 0;

	EXPECT_EQ(measured_set_add(set, &n, 2, "a", PAYLOAD, BPF, false), 0);
	EXPECT_EQ(measured_set_add(set, &n, 2, "a", PAYLOAD, BPF, false),
		  -EEXIST);
	EXPECT_EQ(measured_set_add(set, &n, 2, "a", PAYLOAD, JAVA, false),
		  -EEXIST);
	EXPECT_EQ(measured_set_add(set, &n, 2, "a\n" PAYLOAD " b", PAYLOAD,
				   BPF, false), -EINVAL);
	EXPECT_EQ(measured_set_add(set, &n, 2, "b", "00", BPF, false), -EINVAL);
	EXPECT_EQ(measured_set_add(set, &n, 2, "b", PAYLOAD, 3, false),
		  -EINVAL);
	EXPECT_EQ(measured_set_add(set, &n, 2, "b", PAYLOAD, JAVA, false), 0);
	EXPECT_EQ(measured_set_add(set, &n, 2, "c", PAYLOAD, BPF, false),
		  -E2BIG);
	ASSERT_EQ(n, 2);
	EXPECT_STREQ(set[0].name, "a");
	EXPECT_UEQ(set[0].type, BPF);
	EXPECT_STREQ(set[1].payload_hex, PAYLOAD);
	EXPECT_UEQ(set[1].type, JAVA);
}

static void member_type_is_bpf_or_java(void)
{
	__u32 type = 0;

	EXPECT_EQ(measured_member_type("", &type), 0);
	EXPECT_UEQ(type, BPF);
	EXPECT_EQ(measured_member_type("java", &type), 0);
	EXPECT_UEQ(type, JAVA);
	EXPECT_EQ(measured_member_type("bpf", &type), -EINVAL);
	EXPECT_EQ(measured_member_type("Java", &type), -EINVAL);
}

/*
 * A upatch boot restore deferred is listed as such, so evidence tells it
 * from one that is loaded and from one that is not there; only a BPF
 * upatch can carry the mark it is deferred for.
 */
static void init_event_tells_a_deferred_upatch(void)
{
	__u8 cert[32] = {}, root[32] = {}, digest[32], want[32];
	static const char listing[] =
		PAYLOAD " a\ndeferred " PAYLOAD " b\njava " PAYLOAD " c\n";
	struct measured_upatch set[3];
	__u8 deferred[32], loaded[32];
	size_t n = 0;

	ASSERT_EQ(measured_set_add(set, &n, 3, "c", PAYLOAD, JAVA, true),
		  -EINVAL);
	ASSERT_EQ(measured_set_add(set, &n, 3, "c", PAYLOAD, JAVA, false), 0);
	ASSERT_EQ(measured_set_add(set, &n, 3, "b", PAYLOAD, BPF, true), 0);
	EXPECT_EQ(measured_set_add(set, &n, 3, "b", PAYLOAD, BPF, false),
		  -EEXIST);
	ASSERT_EQ(measured_set_add(set, &n, 3, "a", PAYLOAD, BPF, false), 0);
	ASSERT_EQ(chain_init_event(cert, set, n, root, digest, deferred), 0);
	ASSERT_EQ(sha256_buffer(listing, sizeof(listing) - 1, want), 0);
	EXPECT_MEMEQ(digest, want, sizeof(want));
	EXPECT_STREQ(set[1].name, "b");
	set[1].deferred = false;
	ASSERT_EQ(chain_init_event(cert, set, n, root, digest, loaded), 0);
	EXPECT_TRUE(memcmp(deferred, loaded, sizeof(loaded)));
	ASSERT_EQ(chain_init_event(cert, set, 1, root, digest, loaded), 0);
	EXPECT_TRUE(memcmp(deferred, loaded, sizeof(loaded)));
}

/*
 * A Java member lists with its prefix, so a set that differs only in a
 * member's type gives another init event.
 */
static void init_event_tells_java_from_bpf(void)
{
	__u8 cert[32] = {}, root[32] = {}, digest[32], want[32];
	__u8 bpf_event[32], java_event[32];
	static const char listing[] = "java " PAYLOAD " a\n";
	struct measured_upatch set[1] = {
		{ .name = "a", .payload_hex = PAYLOAD, .type = BPF },
	};

	ASSERT_EQ(chain_init_event(cert, set, 1, root, digest, bpf_event), 0);
	set[0].type = JAVA;
	ASSERT_EQ(chain_init_event(cert, set, 1, root, digest, java_event), 0);
	EXPECT_TRUE(memcmp(bpf_event, java_event, sizeof(bpf_event)));
	ASSERT_EQ(sha256_buffer(listing, sizeof(listing) - 1, want), 0);
	EXPECT_MEMEQ(digest, want, sizeof(want));
}

static const struct unit_case cases[] = {
	UNIT_CASE(set_takes_each_upatch_once),
	UNIT_CASE(member_type_is_bpf_or_java),
	UNIT_CASE(init_event_tells_a_deferred_upatch),
	UNIT_CASE(init_event_tells_java_from_bpf),
	{}
};

UNIT_SUITE(measured, cases);

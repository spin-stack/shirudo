// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "../helper/hpke-open.h"

#include <errno.h>
#include <string.h>

#include "hex.h"
#include "malloc.h"
#include "records.h"
#include "unit.h"

static const __u8 seed[32] = { 1, 2, 3 };

static void events_hash_their_documented_input(void)
{
	char hex[65];
	__u8 out[32];

	ASSERT_EQ(records_open_digest(1, out), 0);
	hex_encode(out, sizeof(out), hex);
	EXPECT_STREQ(hex, "ec03f7245213d86c3a101cd865914fc3c3e8850c1d9db831db5b22dcff2bddab");
	ASSERT_EQ(records_open_digest(0x0102030405060708, out), 0);
	hex_encode(out, sizeof(out), hex);
	EXPECT_STREQ(hex, "9c1c09458114c733f2939cb3521a0ac7f999780f155f93cd61ece2bb14cbe5c7");
	ASSERT_EQ(records_seal_digest((const __u8 *)"abc", 3, out), 0);
	hex_encode(out, sizeof(out), hex);
	EXPECT_STREQ(hex, "8ad75a81ff2c670513d8e810626e4ec01e0fc8a68b34225fe574828ddce7c8e1");
}

/* What tells shirudo's index from one that root defined in its place. */
static void the_index_has_its_documented_name(void)
{
	char hex[2 * TPM_NAME_LEN + 1];
	__u8 name[TPM_NAME_LEN];

	ASSERT_EQ(tpm_records_name(true, name), 0);
	hex_encode(name, sizeof(name), hex);
	EXPECT_STREQ(hex, "000b1b6b7a57a2cb2891a9f931826b4ab54ec5cc046b83fe72e3a867cfeccc1b6ce8");
}

static void an_envelope_authenticates_its_header(void)
{
	static const __u8 head[] = {
		'S', 'R', 'R', '1', 0, 0, 0, 0, 0, 0, 0x01, 0x02,
	};
	static const char plain[] = "records";
	const size_t len = sizeof(plain) + RECORDS_OVERHEAD;
	struct hpke_receiver r;
	__u8 out[sizeof(plain)];
	__u8 *envelope = NULL;
	__u8 value[32];

	ASSERT_TRUE(hpke_receiver_new(&r, seed));
	memset(value, 0xa5, sizeof(value));
	ASSERT_EQ(records_envelope(r.key, 0x102, value, plain, sizeof(plain),
				   &envelope), 0);
	EXPECT_MEMEQ(envelope, head, sizeof(head));
	EXPECT_MEMEQ(envelope + 12, value, sizeof(value));
	EXPECT_TRUE(hpke_receiver_open(&r, envelope, RECORDS_HEADER_LEN,
				       envelope + RECORDS_HEADER_LEN,
				       len - RECORDS_HEADER_LEN, out));
	EXPECT_MEMEQ(out, plain, sizeof(plain));
	envelope[11] ^= 1;
	EXPECT_FALSE(hpke_receiver_open(&r, envelope, RECORDS_HEADER_LEN,
					envelope + RECORDS_HEADER_LEN,
					len - RECORDS_HEADER_LEN, out));
	xfree(envelope, len);
	hpke_receiver_free(&r);
}

static void an_envelope_outside_the_chain_names_no_interval(void)
{
	static const __u8 head[RECORDS_HEADER_LEN] = "SRR1";
	struct hpke_receiver r;
	__u8 *envelope = NULL;

	ASSERT_TRUE(hpke_receiver_new(&r, seed));
	ASSERT_EQ(records_envelope(r.key, 0, NULL, "", 0, &envelope), 0);
	EXPECT_MEMEQ(envelope, head, sizeof(head));
	xfree(envelope, RECORDS_OVERHEAD);
	hpke_receiver_free(&r);
}

static void no_key_makes_no_envelope(void)
{
	__u8 key[HPKE_KEY_LEN] = {}, *envelope = key;

	EXPECT_EQ(records_envelope(key, 1, NULL, "x", 1, &envelope), -EINVAL);
	EXPECT_TRUE(!envelope);
}

static const struct unit_case cases[] = {
	UNIT_CASE(events_hash_their_documented_input),
	UNIT_CASE(the_index_has_its_documented_name),
	UNIT_CASE(an_envelope_authenticates_its_header),
	UNIT_CASE(an_envelope_outside_the_chain_names_no_interval),
	UNIT_CASE(no_key_makes_no_envelope),
	{}
};

UNIT_SUITE(records, cases);

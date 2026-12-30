// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "attest.h"
#include "chain.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "malloc.h"
#include "unit.h"

#define EVIDENCE "fuzz/corpus/attest/snapshot"
/* The same evidence with a TPM's endorsement key on RSA-2048. */
#define EVIDENCE_RSA "fuzz/corpus/attest/snapshot-rsa"
/* The nonce both were collected for. */
#define EVIDENCE_NONCE "16d6049c2b417417b78cef381abb1051dd243a5e5e8fd5dc2125698f066b228a"

#define ON_P384		"  OK    endorsement key: on P-384\n"
#define NOTED_RSA	"  NOTE  endorsement key: on RSA-2048, not on P-384 (--require-p384-ek)\n"
#define FAILED_RSA	"  FAIL  endorsement key: on RSA-2048, not on P-384\n"

static void pcrs_are_a_list_up_to_23(void)
{
	__u32 mask;

	ASSERT_EQ(attest_parse_pcrs("0", &mask), 0);
	EXPECT_EQ(mask, 1U);
	ASSERT_EQ(attest_parse_pcrs("0,9,23", &mask), 0);
	EXPECT_EQ(mask, 1U | 1U << 9 | 1U << 23);
	ASSERT_EQ(attest_parse_pcrs("9,9", &mask), 0);
	EXPECT_EQ(mask, 1U << 9);
	EXPECT_EQ(attest_parse_pcrs("", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("24", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("1,,2", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs(",1", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("1,", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("1,2,", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("1 ", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("+1", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("0x1", &mask), -EINVAL);
}

static void pcr_value_is_a_pcr_and_an_equals(void)
{
	const char *value;
	__u64 pcr;

	ASSERT_EQ(attest_parse_pcr_value("15=ab", &pcr, &value), 0);
	EXPECT_EQ(pcr, 15);
	EXPECT_STREQ(value, "ab");
	ASSERT_EQ(attest_parse_pcr_value("0=", &pcr, &value), 0);
	EXPECT_STREQ(value, "");
	EXPECT_EQ(attest_parse_pcr_value("24=ab", &pcr, &value), -EINVAL);
	EXPECT_EQ(attest_parse_pcr_value("=ab", &pcr, &value), -EINVAL);
	EXPECT_EQ(attest_parse_pcr_value("15", &pcr, &value), -EINVAL);
	EXPECT_EQ(attest_parse_pcr_value("1 5=ab", &pcr, &value), -EINVAL);
}

#define D64 "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

static void name_digest_is_a_name_and_64_digits(void)
{
	char name[UPATCH_NAME_MAX + 1], longest[UPATCH_NAME_MAX + 3 + 64];
	__u8 digest[32];

	ASSERT_EQ(attest_parse_name_digest("fix=" D64, name, digest), 0);
	EXPECT_STREQ(name, "fix");
	EXPECT_EQ(digest[1], 0x11);
	ASSERT_EQ(attest_parse_name_digest("a:b=" D64, name, digest), 0);
	EXPECT_STREQ(name, "a:b");
	EXPECT_EQ(attest_parse_name_digest("=" D64, name, digest), -EINVAL);
	EXPECT_EQ(attest_parse_name_digest("fix" D64, name, digest), -EINVAL);
	EXPECT_EQ(attest_parse_name_digest("fix=" D64 "0", name, digest),
		  -EINVAL);
	EXPECT_EQ(attest_parse_name_digest("fix==" D64, name, digest),
		  -EINVAL);
	memset(longest, 'n', UPATCH_NAME_MAX);
	ASSERT_TRUE(strscpy(longest + UPATCH_NAME_MAX, "=" D64,
			    sizeof(longest) - UPATCH_NAME_MAX) > 0);
	EXPECT_EQ(attest_parse_name_digest(longest, name, digest), 0);
	EXPECT_EQ(strlen(name), UPATCH_NAME_MAX);
	memset(longest, 'n', UPATCH_NAME_MAX + 1);
	ASSERT_TRUE(strscpy(longest + UPATCH_NAME_MAX + 1, "=" D64,
			    sizeof(longest) - UPATCH_NAME_MAX - 1) > 0);
	EXPECT_EQ(attest_parse_name_digest(longest, name, digest), -EINVAL);
}

/* make -C testing runs from testing/, and by hand from the top of the tree. */
static char *read_seed(const char *path, const char *from_top, size_t *len)
{
	static char buf[1 << 16];
	FILE *f = fopen(path, "r");

	if (!f)
		f = fopen(from_top, "r");
	ASSERT_TRUE(f);
	*len = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	return buf;
}

static char *read_evidence(size_t *len)
{
	return read_seed(EVIDENCE, "testing/" EVIDENCE, len);
}

static char *read_evidence_rsa(size_t *len)
{
	return read_seed(EVIDENCE_RSA, "testing/" EVIDENCE_RSA, len);
}

static void report_ends_its_last_line_at_any_size(void)
{
	static const __u8 nonce[16] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	};
	struct attest_expect expect = {
		.nonce = nonce,
		.nonce_len = sizeof(nonce),
	};
	static char report[ATTEST_REPORT_MAX], whole[ATTEST_REPORT_MAX];
	size_t len, full, cap, n;
	const char *doc;

	doc = read_evidence(&len);
	ASSERT_EQ(attest_verify(doc, len, &expect, whole, sizeof(whole)),
		  -EKEYREJECTED);
	full = strlen(whole);
	ASSERT_TRUE(full && whole[full - 1] == '\n');
	/*
	 * Each call verifies the quote again, which under MemorySanitizer
	 * takes a tenth of a second. The lines that fit change only where
	 * one ends, so take the sizes either side of each line's end, and
	 * every 13th size between them.
	 */
	for (cap = 1; cap <= full; cap++) {
		if (cap % 13 != 1 && whole[cap - 1] != '\n' &&
		    (cap < 2 || whole[cap - 2] != '\n') &&
		    (cap < 3 || whole[cap - 3] != '\n'))
			continue;
		EXPECT_EQ(attest_verify(doc, len, &expect, report, cap),
			  -EKEYREJECTED);
		n = strlen(report);
		EXPECT_TRUE(n < cap);
		EXPECT_TRUE(!n || report[n - 1] == '\n');
	}
}

/* What a verifier expects of the evidence seeds, and nothing else. */
static void expect_seed(struct attest_expect *expect)
{
	static __u8 nonce[32];

	memset(expect, 0, sizeof(*expect));
	ASSERT_EQ(hex_decode(EVIDENCE_NONCE, nonce, sizeof(nonce)), 0);
	expect->nonce = nonce;
	expect->nonce_len = sizeof(nonce);
}

static void verify_passes_an_endorsement_key_on_p384(void)
{
	static char report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	const char *doc;
	size_t len;

	expect_seed(&expect);
	doc = read_evidence(&len);
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, ON_P384));

	expect.require_p384_ek = true;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, ON_P384));
	EXPECT_FALSE(str_contains(report, "not on P-384"));
}

/*
 * A verifier learns whether what boot restore deferred was loaded since
 * from the events the register measured, so that evidence of a load that
 * never came does not read as one of a load that did.
 */
static void verify_says_whether_a_deferred_upatch_was_loaded_since(void)
{
#define NOTE_OF "  NOTE  state: boot restore deferred shirudo-test-revoked-key, "
	/* The upatch the seed's one event after boot loads. */
	static struct measured_upatch m[2] = {
		{
			.name = "shirudo-test-revoked-key",
			.payload_hex = "4fdb179e6358b88ab55c81ca31643eff13435fc74b12a1178c3612aefcf9374a",
			.type = UPATCH_TYPE_SIGNED_BPF,
			.deferred = true,
		},
	};
	static char report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	const char *doc;
	size_t len;

	m[1] = m[0];
	m[1].payload_hex[0] = '5';
	expect_seed(&expect);
	expect.members = m;
	expect.n_members = 2;
	doc = read_evidence(&len);
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, NOTE_OF "which was loaded since\n"));
	EXPECT_TRUE(str_contains(report, NOTE_OF "which is not loaded\n"));

	m[0].deferred = false;
	m[1].deferred = false;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_FALSE(str_contains(report, "deferred"));
#undef NOTE_OF
}

/* The key on RSA-2048 has a 34-byte name. */
static void verify_notes_an_endorsement_key_on_rsa_or_fails_on_request(void)
{
	static const char pinned[] =
		"  OK    endorsement key: the pinned key\n";
	char name_hex[2 * TPM_EK_NAME_LEN + 1] = "";
	struct json_field ek[] = {
		{ "name", JSON_T_STRING, name_hex, sizeof(name_hex), 0, NULL,
		  0 },
	};
	struct json_field top[] = {
		{ "ek", JSON_T_OBJECT, NULL, 0, 0, ek, ARRAY_SIZE(ek) },
	};
	static char report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	const char *doc;
	size_t len;

	expect_seed(&expect);
	doc = read_evidence_rsa(&len);
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, NOTED_RSA));
	EXPECT_FALSE(str_contains(report, FAILED_RSA));

	expect.require_p384_ek = true;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, FAILED_RSA));
	EXPECT_FALSE(str_contains(report, NOTED_RSA));

	expect.require_p384_ek = false;
	ASSERT_EQ(json_parse(doc, len, top, ARRAY_SIZE(top)), 0);
	ASSERT_EQ(attest_parse_ek_name(name_hex, expect.ek_name,
				       &expect.ek_name_len), 0);
	EXPECT_UEQ(expect.ek_name_len, TPM_NAME_LEN);
	expect.have_ek_name = true;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, pinned));

	/* The same bytes as the start of a longer name are another key's. */
	expect.ek_name_len = TPM_EK_NAME_LEN;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, "  FAIL  endorsement key: the pinned key\n"));
}

/* Evidence without an endorsement key shows none on P-384. */
static void verify_wants_an_endorsement_key_once_p384_is_required(void)
{
	static char doc[8192], report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	char *ek, *end;
	const char *full;
	size_t len;

	expect_seed(&expect);
	full = read_evidence(&len);
	ASSERT_TRUE(len < sizeof(doc));
	memcpy(doc, full, len);
	ek = span_find(doc, len, "\"ek\":{");
	ASSERT_TRUE(ek);
	end = span_find(ek, len - (size_t)(ek - doc), "},");
	ASSERT_TRUE(end);
	end += 2;
	memmove(ek, end, len - (size_t)(end - doc));
	len -= (size_t)(end - ek);

	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, "  NOTE  no endorsement key in the evidence\n"));
	expect.require_p384_ek = true;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, "  FAIL  no endorsement key in the evidence\n"));
}

/* A record without a digest has none: it takes no digest from the last. */
static void record_without_digest_is_refused(void)
{
	static const __u8 nonce[16] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	};
	struct attest_expect expect = {
		.nonce = nonce,
		.nonce_len = sizeof(nonce),
	};
	static const char key[] = "\"digest\":\"";
	static char doc[8192], report[ATTEST_REPORT_MAX];
	char *load, *digest = NULL, *at;
	const char *full;
	size_t len, cut;

	full = read_evidence(&len);
	ASSERT_TRUE(len < sizeof(doc));
	memcpy(doc, full, len);
	load = span_find(doc, len, "\"type\":\"upatch_load\"");
	ASSERT_TRUE(load);
	for (at = doc;
	     (at = span_find(at, len - (size_t)(at - doc), key)) && at < load;
	     at++)
		digest = at;
	ASSERT_TRUE(digest);
	cut = sizeof(key) - 1 + 64 + 2;
	memmove(digest, digest + cut, len - (size_t)(digest - doc) - cut);
	len -= cut;
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EINVAL);
}

/* What attest challenge writes, attest --challenge on the target reads. */
static void a_challenge_reads_back_as_the_target_takes_it(void)
{
	struct attest_challenge_policy pol = { .trust_presented = true };
	static char report[ATTEST_REPORT_MAX];
	__u8 credential[TPM_CREDENTIAL_LEN];
	struct attest_challenge challenge;
	size_t len, out_len, cap;
	struct unit_tmpdir tmp;
	const char *doc;
	char *out;
	int fd;

	doc = read_evidence(&len);
	ASSERT_EQ(attest_challenge_make(doc, len, &pol, credential, &out,
					&out_len, &cap, report,
					sizeof(report)), 0);
	unit_tmpdir_enter(&tmp, "attest");
	fd = open("challenge.json", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
		  0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, out, out_len), 0);
	ASSERT_EQ(close(fd), 0);
	xfree(out, cap);
	EXPECT_EQ(attest_challenge_read("challenge.json", &challenge), 0);
	EXPECT_FALSE(challenge.ek_rsa);
	EXPECT_UEQ(challenge.ek_name_len, TPM_EK_NAME_LEN);
	EXPECT_UEQ(challenge.blob_len, TPM_ID_OBJECT_SHA384_LEN);
	EXPECT_UEQ(challenge.secret_len, 4 + 2 * TPM_P384_BYTES);
	EXPECT_EQ(unlink("challenge.json"), 0);
	unit_tmpdir_leave(&tmp);
}

#define AK_NAME	"000b1111111111111111111111111111111111111111111111111111111111111111"

/*
 * attest_challenge_read() on a challenge for the endorsement key of a
 * type with a name of name_len bytes, none for 0, and a blob of
 * blob_len bytes.
 */
static int challenge_read(const char *type, size_t name_len, size_t blob_len,
			  struct attest_challenge *c)
{
	char name[2 * TPM_EK_NAME_LEN + 1], blob[2 * TPM_ID_OBJECT_SHA384_LEN + 3];
	__u8 bytes[TPM_ID_OBJECT_SHA384_LEN + 1] = {};
	char doc[1024], path[64];
	int fd, len, ret;

	hex_encode(bytes, name_len, name);
	hex_encode(bytes, blob_len, blob);
	len = strsprintf(doc, sizeof(doc),
			 "{\"schema\":1,\"kind\":\"shirudo-credential\","
			 "\"ek\":{\"type\":\"%s\"%s%s%s},\"ak_name\":\"" AK_NAME "\","
			 "\"credential_blob\":\"%s\",\"secret\":\"0001ff\"}",
			 type, name_len ? ",\"name\":\"" : "", name,
			 name_len ? "\"" : "", blob);
	fd = memfd_create("challenge", MFD_CLOEXEC);
	if (len < 0 || fd < 0 || write_complete(fd, doc, (size_t)len) ||
	    strsprintf(path, sizeof(path), "/proc/self/fd/%d", fd) < 0)
		ret = -EIO;
	else
		ret = attest_challenge_read(path, c);
	if (fd >= 0)
		close(fd);
	return ret;
}

/*
 * The type names the key, and each key has a name and a blob of one
 * length: the blob's HMAC is the size of the name's digest.
 */
static void a_challenge_names_its_endorsement_key(void)
{
	struct attest_challenge c;

	ASSERT_EQ(challenge_read("ecc-p384", TPM_EK_NAME_LEN,
				 TPM_ID_OBJECT_SHA384_LEN, &c), 0);
	EXPECT_FALSE(c.ek_rsa);
	EXPECT_UEQ(c.ek_name_len, TPM_EK_NAME_LEN);
	EXPECT_UEQ(c.blob_len, TPM_ID_OBJECT_SHA384_LEN);
	EXPECT_UEQ(c.secret_len, 3);
	ASSERT_EQ(challenge_read("rsa", TPM_NAME_LEN, TPM_ID_OBJECT_LEN, &c),
		  0);
	EXPECT_TRUE(c.ek_rsa);
	EXPECT_UEQ(c.ek_name_len, TPM_NAME_LEN);
	EXPECT_UEQ(c.blob_len, TPM_ID_OBJECT_LEN);

	EXPECT_EQ(challenge_read("ecc-p384", TPM_EK_NAME_LEN,
				 TPM_ID_OBJECT_LEN, &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc-p384", TPM_NAME_LEN,
				 TPM_ID_OBJECT_SHA384_LEN, &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc-p384", TPM_NAME_LEN, TPM_ID_OBJECT_LEN,
				 &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc-p384", TPM_EK_NAME_LEN,
				 TPM_ID_OBJECT_SHA384_LEN + 1, &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc-p384", 0, TPM_ID_OBJECT_SHA384_LEN,
				 &c), -EINVAL);
	EXPECT_EQ(challenge_read("rsa", TPM_NAME_LEN,
				 TPM_ID_OBJECT_SHA384_LEN, &c), -EINVAL);
	EXPECT_EQ(challenge_read("rsa", TPM_EK_NAME_LEN, TPM_ID_OBJECT_LEN,
				 &c), -EINVAL);
	EXPECT_EQ(challenge_read("rsa", TPM_NAME_LEN - 1, TPM_ID_OBJECT_LEN,
				 &c), -EINVAL);
	EXPECT_EQ(challenge_read("rsa", 0, TPM_ID_OBJECT_LEN, &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc-p256", TPM_NAME_LEN, TPM_ID_OBJECT_LEN,
				 &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc", TPM_EK_NAME_LEN,
				 TPM_ID_OBJECT_SHA384_LEN, &c), -EINVAL);
}

/* attest challenge on the evidence at doc, and whether it made one. */
static int challenge(const char *doc, size_t len, bool require_p384_ek,
		     char *report, size_t report_cap)
{
	const struct attest_challenge_policy pol = {
		.trust_presented = true,
		.require_p384_ek = require_p384_ek,
	};
	__u8 credential[TPM_CREDENTIAL_LEN];
	size_t out_len, cap = 0;
	char *out = NULL;
	int ret;

	ret = attest_challenge_make(doc, len, &pol, credential, &out,
				    &out_len, &cap, report, report_cap);
	EXPECT_EQ(!out, ret != 0);
	xfree(out, cap);
	memzero_explicit(credential, sizeof(credential));
	return ret;
}

static void challenge_notes_an_endorsement_key_on_rsa_or_refuses_on_request(void)
{
	static char report[ATTEST_REPORT_MAX];
	const char *doc;
	size_t len;

	doc = read_evidence(&len);
	ASSERT_EQ(challenge(doc, len, false, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, ON_P384));
	ASSERT_EQ(challenge(doc, len, true, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, ON_P384));

	doc = read_evidence_rsa(&len);
	ASSERT_EQ(challenge(doc, len, false, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, NOTED_RSA));
	EXPECT_EQ(challenge(doc, len, true, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, FAILED_RSA));
	EXPECT_FALSE(str_contains(report, NOTED_RSA));
}

static void an_endorsement_key_name_is_34_or_50_bytes(void)
{
	char hex[2 * TPM_EK_NAME_LEN + 3];
	__u8 name[TPM_EK_NAME_LEN];
	size_t len;

	memset(hex, 'a', sizeof(hex));
	hex[2 * TPM_NAME_LEN] = '\0';
	ASSERT_EQ(attest_parse_ek_name(hex, name, &len), 0);
	EXPECT_UEQ(len, TPM_NAME_LEN);
	hex[2 * TPM_NAME_LEN] = 'a';
	hex[2 * TPM_EK_NAME_LEN] = '\0';
	ASSERT_EQ(attest_parse_ek_name(hex, name, &len), 0);
	EXPECT_UEQ(len, TPM_EK_NAME_LEN);

	hex[2 * TPM_EK_NAME_LEN] = 'a';
	hex[2 * TPM_EK_NAME_LEN + 2] = '\0';
	EXPECT_EQ(attest_parse_ek_name(hex, name, &len), -EINVAL);
	hex[2 * TPM_EK_NAME_LEN - 2] = '\0';
	EXPECT_EQ(attest_parse_ek_name(hex, name, &len), -EINVAL);
	hex[2 * TPM_NAME_LEN + 2] = '\0';
	EXPECT_EQ(attest_parse_ek_name(hex, name, &len), -EINVAL);
	hex[2 * TPM_NAME_LEN - 1] = '\0';
	EXPECT_EQ(attest_parse_ek_name(hex, name, &len), -EINVAL);
	hex[0] = 'g';
	hex[2 * TPM_NAME_LEN - 1] = 'a';
	hex[2 * TPM_NAME_LEN] = '\0';
	EXPECT_EQ(attest_parse_ek_name(hex, name, &len), -EINVAL);
	EXPECT_EQ(attest_parse_ek_name("", name, &len), -EINVAL);
}

/* The blob of a credential for the RSA key and for the P-384 one, in hex. */
#define RSA_BLOB_HEX_LEN	(2 * TPM_ID_OBJECT_LEN)
#define BLOB_HEX_LEN	(2 * TPM_ID_OBJECT_SHA384_LEN)

/* A challenge with the given kind, key type and blob length in hex digits. */
static size_t challenge_doc(char *doc, size_t cap, const char *kind,
			    const char *type, size_t blob_digits)
{
	static const char fmt[] =
		"{\"kind\":\"%s\",\"ek\":{\"type\":\"%s\",\"name\":\"%s\"},"
		"\"ak_name\":\"000b%064d\",\"credential_blob\":\"%s\","
		"\"secret\":\"0102\"}";
	char blob[BLOB_HEX_LEN + 3], name[2 * TPM_EK_NAME_LEN + 1];
	size_t name_digits;
	int len;

	/* Each key has a name of one length, as it has a blob of one. */
	name_digits = 2 * (strcmp(type, "rsa") ? TPM_EK_NAME_LEN : TPM_NAME_LEN);
	memset(name, 'a', name_digits);
	name[name_digits] = '\0';
	memset(blob, 'a', blob_digits);
	blob[blob_digits] = '\0';
	len = strsprintf(doc, cap, fmt, kind, type, name, 0, blob);
	return len > 0 ? (size_t)len : 0;
}

static void challenge_parses_from_a_buffer(void)
{
	static char big[ATTEST_CHALLENGE_MAX + 2];
	struct attest_challenge c;
	char doc[512];
	size_t len;

	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "rsa",
			    RSA_BLOB_HEX_LEN);
	ASSERT_TRUE(len > 0);
	ASSERT_EQ(attest_challenge_parse(doc, len, &c), 0);
	EXPECT_TRUE(c.ek_rsa);
	EXPECT_EQ(c.blob_len, (size_t)TPM_ID_OBJECT_LEN);
	EXPECT_EQ(c.secret_len, 2U);
	EXPECT_EQ(c.secret[1], 2);
	EXPECT_EQ(c.ak_name[1], 0x0b);

	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "ecc-p384",
			    BLOB_HEX_LEN);
	ASSERT_EQ(attest_challenge_parse(doc, len, &c), 0);
	EXPECT_TRUE(!c.ek_rsa);

	len = challenge_doc(doc, sizeof(doc), "shirudo-evidence", "ecc-p384",
			    BLOB_HEX_LEN);
	EXPECT_EQ(attest_challenge_parse(doc, len, &c), -EINVAL);
	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "dsa",
			    BLOB_HEX_LEN);
	EXPECT_EQ(attest_challenge_parse(doc, len, &c), -EINVAL);
	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "ecc-p384",
			    BLOB_HEX_LEN - 2);
	EXPECT_EQ(attest_challenge_parse(doc, len, &c), -EINVAL);
	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "ecc-p384",
			    BLOB_HEX_LEN + 2);
	EXPECT_EQ(attest_challenge_parse(doc, len, &c), -EINVAL);
	/* A blob of the other key's size. */
	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "ecc-p384",
			    RSA_BLOB_HEX_LEN);
	EXPECT_EQ(attest_challenge_parse(doc, len, &c), -EINVAL);
	EXPECT_EQ(attest_challenge_parse("{}", 2, &c), -EINVAL);
	EXPECT_EQ(attest_challenge_parse("", 0, &c), -EINVAL);

	memset(big, ' ', sizeof(big) - 1);
	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "ecc-p384",
			    BLOB_HEX_LEN);
	memcpy(big, doc, len);
	EXPECT_EQ(attest_challenge_parse(big, ATTEST_CHALLENGE_MAX, &c), 0);
	EXPECT_EQ(attest_challenge_parse(big, ATTEST_CHALLENGE_MAX + 1, &c),
		  -EINVAL);
}

static const struct unit_case cases[] = {
	UNIT_CASE(pcrs_are_a_list_up_to_23),
	UNIT_CASE(pcr_value_is_a_pcr_and_an_equals),
	UNIT_CASE(name_digest_is_a_name_and_64_digits),
	UNIT_CASE(report_ends_its_last_line_at_any_size),
	UNIT_CASE(verify_passes_an_endorsement_key_on_p384),
	UNIT_CASE(verify_says_whether_a_deferred_upatch_was_loaded_since),
	UNIT_CASE(verify_notes_an_endorsement_key_on_rsa_or_fails_on_request),
	UNIT_CASE(verify_wants_an_endorsement_key_once_p384_is_required),
	UNIT_CASE(record_without_digest_is_refused),
	UNIT_CASE(a_challenge_reads_back_as_the_target_takes_it),
	UNIT_CASE(a_challenge_names_its_endorsement_key),
	UNIT_CASE(challenge_notes_an_endorsement_key_on_rsa_or_refuses_on_request),
	UNIT_CASE(an_endorsement_key_name_is_34_or_50_bytes),
	UNIT_CASE(challenge_parses_from_a_buffer),
	{}
};

UNIT_SUITE(attest, cases);

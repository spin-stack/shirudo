// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

#include <shirudo/byteorder.h>
#include <shirudo/string.h>

#include "chain.h"
#include "crypto.h"
#include "eventlog.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "measured.h"
#include "measured_test.h"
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

/* The register the TPM reports, as chain_live() reads it. */
static struct chain_live live_tpm;

int __wrap_chain_live(struct chain_live *out)
{
	*out = live_tpm;
	return 0;
}

static void tpm_name(__u8 fill, __u8 out[TPM_NAME_LEN])
{
	memset(out, fill, TPM_NAME_LEN);
	put_be16(out, TPM_ALG_SHA256);
}

static char log_dir[4096], log_path[4200];

/*
 * An eventlog of one init record with an empty set, of the register the
 * TPM reports, written on the TPM whose endorsement key name is filled
 * with ek, or on one it does not name for 0.
 */
static void init_log(__u8 ek)
{
	char line[2048], hex[2 * TPM_NAME_LEN + 1];
	struct json_emit e = { .buf = line, .cap = sizeof(line) - 1 };
	__u8 zero[32] = {}, set_digest[32], event[32], name[TPM_NAME_LEN];
	const char *tmp = getenv("TMPDIR");
	int fd;

	ASSERT_TRUE(strsprintf(log_dir, sizeof(log_dir),
			       "%s/shirudo-unit-measured-XXXXXX",
			       tmp && tmp[0] ? tmp : "/tmp") > 0);
	ASSERT_TRUE(mkdtemp(log_dir));
	ASSERT_TRUE(strsprintf(log_path, sizeof(log_path), "%s/eventlog",
			       log_dir) > 0);
	ASSERT_EQ(setenv("SHIRUDO_EVENTLOG_PATH", log_path, 1), 0);
	ASSERT_EQ(setenv("SHIRUDO_EVENTLOG_PENDING_PATH", "/nonexistent", 1),
		  0);
	ASSERT_EQ(chain_init_event(zero, NULL, 0, zero, set_digest, event), 0);
	eventlog_record_open(&e, "init", event);
	if (ek) {
		tpm_name(ek, name);
		hex_encode(name, TPM_NAME_LEN, hex);
		json_kv_string(&e, "tpm_ek_name", hex);
	}
	json_kv_int(&e, "tpm_reset_count", 1);
	hex_encode(zero, 32, hex);
	json_kv_string(&e, "cert_sha256", hex);
	json_kv_string(&e, "tree_root", hex);
	json_arr_open(&e, "set");
	json_arr_close(&e);
	tpm_name(0x11, name);
	hex_encode(name, TPM_NAME_LEN, hex);
	json_kv_string(&e, "nv_name", hex);
	json_obj_close(&e);
	ASSERT_EQ(e.err, 0);
	line[e.len++] = '\n';
	fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, line, e.len), 0);
	ASSERT_EQ(close(fd), 0);

	memset(&live_tpm, 0, sizeof(live_tpm));
	tpm_name(0x11, live_tpm.name);
	live_tpm.reset_count = 1;
	ASSERT_EQ(chain_fold(live_tpm.value, event), 0);
}

static void drop_init_log(void)
{
	unlink(log_path);
	rmdir(log_dir);
}

static int boot_set(void)
{
	struct measured_set *set = NULL;
	int ret;

	ret = measured_set_boot(&set);
	measured_set_free(set);
	return ret;
}

/*
 * A copy of the disk on another TPM keeps its source's init record, of a
 * register with the same name at the same reset count as the copy's:
 * only the endorsement key tells it is not the copy's.
 */
static void boot_starts_at_an_init_record_of_this_tpm(void)
{
	init_log(0x22);
	tpm_name(0x22, live_tpm.ek_name);
	EXPECT_EQ(boot_set(), 0);
	tpm_name(0x33, live_tpm.ek_name);
	EXPECT_EQ(boot_set(), -ENOENT);
	drop_init_log();
}

/* An init record an older shirudo wrote names no TPM and may be of any. */
static void unnamed_init_record_is_of_any_tpm(void)
{
	init_log(0);
	tpm_name(0x33, live_tpm.ek_name);
	EXPECT_EQ(boot_set(), 0);
	drop_init_log();
}

static const struct unit_case cases[] = {
	UNIT_CASE(set_takes_each_upatch_once),
	UNIT_CASE(member_type_is_bpf_or_java),
	UNIT_CASE(init_event_tells_a_deferred_upatch),
	UNIT_CASE(init_event_tells_java_from_bpf),
	UNIT_CASE(boot_starts_at_an_init_record_of_this_tpm),
	UNIT_CASE(unnamed_init_record_is_of_any_tpm),
	{}
};

UNIT_SUITE(measured, cases);

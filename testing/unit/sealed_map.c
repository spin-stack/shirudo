// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "../helper/hpke-open.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "config.h"
#include "image_config.h"
#include "json.h"
#include "malloc.h"
#include "records.h"
#include "sealed_map.h"
#include "unit.h"
#include "upatch_maps.h"

static const __u8 seed[32] = { 9, 8, 7 };
static struct unit_tmpdir tmp;

/* A config image whose records key is the len bytes at key, or none. */
static void config_image(const __u8 *key, size_t len)
{
	static struct config bootstrap;
	int fd;

	unit_tmpdir_enter(&tmp, "sealed-map");
	ASSERT_EQ(mkdir("etc", 0755), 0);
	ASSERT_EQ(mkdir("etc/shirudo", 0755), 0);
	fd = open("etc/shirudo/shirudo.conf", O_WRONLY | O_CREAT, 0644);
	ASSERT_TRUE(fd >= 0);
	close(fd);
	if (key) {
		fd = open("etc/shirudo/records.pub", O_WRONLY | O_CREAT, 0644);
		ASSERT_TRUE(fd >= 0);
		ASSERT_EQ(write(fd, key, len), (ssize_t)len);
		close(fd);
	}
	ASSERT_EQ(config_load_path(&bootstrap, "/dev/null"), 0);
	fd = open(".", O_RDONLY | O_DIRECTORY);
	ASSERT_EQ(image_config_set(&bootstrap, fd), 0);
	close(fd);
}

static void config_image_gone(void)
{
	image_config_clear();
	unlink("etc/shirudo/records.pub");
	ASSERT_EQ(unlink("etc/shirudo/shirudo.conf"), 0);
	ASSERT_EQ(rmdir("etc/shirudo"), 0);
	ASSERT_EQ(rmdir("etc"), 0);
	unit_tmpdir_leave(&tmp);
}

static void the_key_is_that_of_the_config_image(void)
{
	__u8 key[HPKE_KEY_LEN], more[HPKE_KEY_LEN + 1] = {};
	struct hpke_receiver r;

	EXPECT_EQ(sealed_map_key(key), -ENOENT);
	config_image(NULL, 0);
	EXPECT_EQ(sealed_map_key(key), -ENOENT);
	config_image_gone();

	ASSERT_TRUE(hpke_receiver_new(&r, seed));
	config_image(r.key, sizeof(r.key));
	EXPECT_EQ(sealed_map_key(key), 0);
	EXPECT_MEMEQ(key, r.key, sizeof(key));
	config_image_gone();

	config_image(r.key, sizeof(r.key) - 1);
	EXPECT_EQ(sealed_map_key(key), -EINVAL);
	config_image_gone();
	memcpy(more, r.key, sizeof(r.key));
	config_image(more, sizeof(more));
	EXPECT_EQ(sealed_map_key(key), -EINVAL);
	config_image_gone();
	/* A point off the curve. */
	more[HPKE_KEY_LEN - 1] ^= 1;
	config_image(more, HPKE_KEY_LEN);
	EXPECT_EQ(sealed_map_key(key), -EINVAL);
	config_image_gone();
	hpke_receiver_free(&r);
}

static void a_map(struct map_view *v)
{
	*v = (struct map_view){
		.upatch = "watch", .name = "events", .type_name = "hash",
		.max_entries = 16, .skipped = true, .skipped_reason = "why",
		.confidential = true,
	};
}

static void records_are_sealed_under_their_names(void)
{
	static const char head[] =
		"{\"schema\":1,\"upatch\":\"watch\",\"map\":\"events\","
		"\"loaded_boottime_ns\":4100200300,"
		"\"records\":{\"name\":\"events\",";
	struct json_emit e = { .max = JSON_MAX_BYTES };
	char plain[512], want[8192];
	struct sealed_map s;
	struct hpke_receiver r;
	struct map_view v;
	size_t len;

	a_map(&v);
	v.loaded_ns = 4100200300ULL;
	ASSERT_TRUE(hpke_receiver_new(&r, seed));
	ASSERT_EQ(sealed_map_make(&v, true, r.key, 0, NULL, &s), 0);
	len = s.len - RECORDS_OVERHEAD;
	ASSERT_TRUE(len < sizeof(plain));
	ASSERT_TRUE(hpke_receiver_open(&r, s.envelope, RECORDS_HEADER_LEN,
				       s.envelope + RECORDS_HEADER_LEN,
				       s.len - RECORDS_HEADER_LEN,
				       (__u8 *)plain));
	EXPECT_MEMEQ(plain, head, sizeof(head) - 1);
	EXPECT_EQ(plain[len - 1], '}');

	sealed_map_emit(&e, "watch", "events", &s);
	ASSERT_EQ(e.err, 0);
	ASSERT_TRUE(snprintf(want, sizeof(want),
			     "{\"schema\":1,\"upatch\":\"watch\",\"map\":\"events\",\"envelope\":\"%s\"}",
			     s.text) < (int)sizeof(want));
	EXPECT_STREQ(e.buf, want);
	xfree(e.buf, e.cap);
	sealed_map_free(&s);
	EXPECT_TRUE(!s.envelope && !s.text);
	hpke_receiver_free(&r);
}

/* Without the archive of the upatch there is no decoder to ask. */
static void a_map_that_does_not_decode_is_not_sealed(void)
{
	struct hpke_receiver r;
	struct sealed_map s;
	struct map_view v;

	a_map(&v);
	ASSERT_TRUE(hpke_receiver_new(&r, seed));
	EXPECT_NE(sealed_map_make(&v, false, r.key, 0, NULL, &s), 0);
	EXPECT_TRUE(!s.envelope && !s.text);
	hpke_receiver_free(&r);
}

static const struct unit_case cases[] = {
	UNIT_CASE(the_key_is_that_of_the_config_image),
	UNIT_CASE(records_are_sealed_under_their_names),
	UNIT_CASE(a_map_that_does_not_decode_is_not_sealed),
	{}
};

UNIT_SUITE(sealed_map, cases);

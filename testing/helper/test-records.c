// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Both ends of the records chain, for the tests:
 *
 *   test-records key <seed> <file>
 *	write the public key of the receiver whose private key is seed,
 *	64 hex digits
 *   test-records open <seed> <envelope>
 *	print the records in an envelope, after its interval's number
 *   test-records export <state> <key> <out> <records>...
 *	export each argument as an interval, its envelope at
 *	<out>/<number>.env
 *   test-records drained|unsealed <state> <key> <out> <records>
 *	the same, stopped once the interval is open, and once its envelope
 *	is written
 *   test-records value
 *	print what the records index holds
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "hpke-open.h"

#include <shirudo/byteorder.h>
#include <shirudo/string.h>

#include "hex.h"
#include "io.h"
#include "malloc.h"
#include "paths.h"
#include "records.h"
#include "tpm.h"

static int usage(void)
{
	fputs("usage: test-records key|open|export|drained|unsealed|value ...\n",
	      stderr);
	return 2;
}

static bool receiver(struct hpke_receiver *r, const char *seed_hex)
{
	__u8 seed[32];

	return strlen(seed_hex) == 2 * sizeof(seed) &&
	       !hex_decode(seed_hex, seed, sizeof(seed)) &&
	       hpke_receiver_new(r, seed);
}

static int file_write(const char *path, const void *data, size_t len)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	int ret;

	if (fd < 0)
		return -errno;
	ret = write_complete(fd, data, len);
	if (close(fd) && !ret)
		ret = -errno;
	return ret;
}

static int cmd_key(const char *seed, const char *path)
{
	struct hpke_receiver r = {};
	int ret;

	if (!receiver(&r, seed))
		return 1;
	ret = file_write(path, r.key, sizeof(r.key));
	hpke_receiver_free(&r);
	return ret ? 1 : 0;
}

static int cmd_open(const char *seed, const char *path)
{
	struct hpke_receiver r = {};
	__u8 *envelope = NULL;
	char *plain = NULL;
	size_t len = 0, n = 0;
	int ret = 1;

	if (!receiver(&r, seed) ||
	    read_file(path, 1 << 24, &envelope, &len) || len < RECORDS_OVERHEAD)
		goto out;
	n = len - RECORDS_OVERHEAD;
	plain = xmalloc(n + 1);
	if (!plain ||
	    !hpke_receiver_open(&r, envelope, RECORDS_HEADER_LEN,
				envelope + RECORDS_HEADER_LEN,
				len - RECORDS_HEADER_LEN, (__u8 *)plain)) {
		fprintf(stderr, "%s does not open\n", path);
		goto out;
	}
	printf("%llu %s\n", get_be64(envelope + 4), plain);
	ret = 0;
out:
	xfree(plain, n + 1);
	xfree(envelope, len + 1);
	hpke_receiver_free(&r);
	return ret;
}

static int export_one(struct records_chain *c, const __u8 *key,
		      const char *mode, const char *out, const char *records)
{
	size_t len = strlen(records) + RECORDS_OVERHEAD;
	char path[PATH_MAX];
	__u8 *envelope;
	int ret;

	ret = records_interval_open(c);
	if (ret || !strcmp(mode, "drained"))
		return ret;
	ret = records_envelope(key, c->seq, c->before, records,
			       strlen(records), &envelope);
	if (ret)
		return ret;
	ret = strsprintf(path, sizeof(path), "%s/%08llu.env", out, c->seq) < 0 ?
	      -ENAMETOOLONG : file_write(path, envelope, len);
	if (!ret && strcmp(mode, "unsealed"))
		ret = records_interval_seal(c, envelope, len);
	xfree(envelope, len);
	return ret;
}

static int cmd_export(const char *mode, const char *state, const char *key_path,
		      const char *out, char **records)
{
	struct records_chain c;
	__u8 *key = NULL;
	size_t len = 0;
	int ret, dir;

	ret = read_file(key_path, HPKE_KEY_LEN, &key, &len);
	if (!ret && len != HPKE_KEY_LEN)
		ret = -EINVAL;
	dir = ret ? -1 : open(state, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (!ret && dir < 0)
		ret = -errno;
	if (!ret)
		ret = records_chain_take(&c, dir);
	if (!ret) {
		for (; !ret && *records; records++)
			ret = export_one(&c, key, mode, out, *records);
		records_chain_release(&c);
	}
	xfree(key, len + 1);
	if (ret)
		fprintf(stderr, "%s: %s\n", mode, strerror(-ret));
	return ret ? 1 : 0;
}

static int cmd_value(void)
{
	__u8 value[TPM_DIGEST_LEN] = {};
	char hex[2 * TPM_DIGEST_LEN + 1];
	struct tpm *t = NULL;
	int ret;

	if (tpm_open(&t))
		return 1;
	ret = tpm_nv_read(t, RECORDS_INDEX, value);
	tpm_close(t);
	if (ret == -ENOENT) {
		puts("undefined");
		return 0;
	}
	if (ret && ret != -ENODATA)
		return 1;
	hex_encode(value, sizeof(value), hex);
	puts(hex);
	return 0;
}

int main(int argc, char **argv)
{
	const char *cmd = argc > 1 ? argv[1] : "";

	if (!strcmp(cmd, "value") && argc == 2)
		return cmd_value();
	if (!strcmp(cmd, "key") && argc == 4)
		return cmd_key(argv[2], argv[3]);
	if (!strcmp(cmd, "open") && argc == 4)
		return cmd_open(argv[2], argv[3]);
	if ((!strcmp(cmd, "export") || !strcmp(cmd, "drained") ||
	     !strcmp(cmd, "unsealed")) && argc >= 6)
		return cmd_export(cmd, argv[2], argv[3], argv[4], argv + 5);
	return usage();
}

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Envelopes of confidential records and their chain in the TPM.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "chain.h"
#include "config.h"
#include "crypto.h"
#include "hpke.h"
#include "io.h"
#include "log.h"
#include "malloc.h"
#include "paths.h"
#include "records.h"
#include "seal.h"
#include "tpm.h"

#define RECORDS_MAGIC		"SRR1"
#define RECORDS_OPEN_TAG	"shirudo-records-open-v1"
#define RECORDS_SEAL_TAG	"shirudo-records-seal-v1"

/*
 * The state file: the interval opened last, the value of the index before
 * it, and the TPM and the period of it that value was read in. Integers
 * are big-endian.
 */
#define STATE_NAME	"state"
#define STATE_MAGIC	"shrec-1"

struct records_state {
	__u8	magic[sizeof(STATE_MAGIC)];
	__u8	seq[8];
	__u8	reset[4];
	__u8	restart[4];
	__u8	before[TPM_DIGEST_LEN];
	__u8	tpm_name[TPM_NAME_LEN];
};

BUILD_BUG_ON(sizeof(struct records_state) != 90);

int records_open_digest(__u64 seq, __u8 out[TPM_DIGEST_LEN])
{
	__u8 be[8];

	put_be64(be, seq);
	return sha256_2(RECORDS_OPEN_TAG, sizeof(RECORDS_OPEN_TAG), be,
			sizeof(be), out);
}

int records_seal_digest(const __u8 *envelope, size_t len,
			__u8 out[TPM_DIGEST_LEN])
{
	__u8 digest[TPM_DIGEST_LEN];
	int ret;

	ret = sha256_buffer(envelope, len, digest);
	return ret ? ret : sha256_2(RECORDS_SEAL_TAG, sizeof(RECORDS_SEAL_TAG),
				    digest, sizeof(digest), out);
}

int records_envelope(const __u8 key[HPKE_KEY_LEN], __u64 seq,
		     const __u8 *value, const void *plain, size_t len,
		     __u8 **out)
{
	__u8 *envelope;
	int ret;

	*out = NULL;
	if (len > INT_MAX - RECORDS_OVERHEAD)
		return -E2BIG;
	envelope = xmalloc(len + RECORDS_OVERHEAD);
	if (!envelope)
		return -ENOMEM;
	memcpy(envelope, RECORDS_MAGIC, 4);
	put_be64(envelope + 4, seq);
	if (value)
		memcpy(envelope + 12, value, TPM_DIGEST_LEN);
	ret = hpke_seal(key, envelope, RECORDS_HEADER_LEN, plain, len,
			envelope + RECORDS_HEADER_LEN);
	if (ret) {
		xfree(envelope, len + RECORDS_OVERHEAD);
		return ret;
	}
	*out = envelope;
	return 0;
}

/*
 * The state the last interval left in dir: 0, or -errno, with st all
 * zeros for a TPM that has opened none here. A state that does not parse
 * is taken for none: the chain then starts again at interval 1, which a
 * receiver that knows this TPM takes for a cut, and exports go on.
 */
static int state_read(int dir, struct records_state *st)
{
	size_t len = 0;
	__u8 *raw = NULL;
	int fd, ret;

	memset(st, 0, sizeof(*st));
	fd = seal_open_child(dir, STATE_NAME, O_RDONLY);
	if (fd == -ENOENT)
		return 0;
	if (fd < 0)
		return fd;
	ret = read_fd(fd, STATE_NAME, sizeof(*st), &raw, &len);
	close(fd);
	if (ret && ret != -EFBIG)
		return ret;
	if (!ret && len == sizeof(*st) &&
	    !memcmp(raw, STATE_MAGIC, sizeof(STATE_MAGIC)))
		memcpy(st, raw, sizeof(*st));
	else
		pr_warn("records: %s/%s/%s does not parse; the chain starts again at interval 1",
			VAR_LIB, RECORDS_STATE_DIR, STATE_NAME);
	xfree(raw, len + 1);
	return 0;
}

static int state_write(const struct records_chain *c)
{
	struct records_state st;

	memcpy(st.magic, STATE_MAGIC, sizeof(st.magic));
	put_be64(st.seq, c->seq);
	put_be32(st.reset, c->reset);
	put_be32(st.restart, c->restart);
	memcpy(st.before, c->before, sizeof(st.before));
	memcpy(st.tpm_name, c->tpm_name, sizeof(st.tpm_name));
	return seal_replace_locked_at(c->dir, STATE_NAME, &st, sizeof(st), 0600);
}

/*
 * An interval keeps its number for good once it may be in the index. The
 * one the state names is not there when the index still holds, in the
 * same period of the same TPM, what it held before it.
 */
static __u64 next_interval(const struct records_chain *c,
			   const struct records_state *st)
{
	__u64 seq = get_be64(st->seq);

	if (memcmp(st->tpm_name, c->tpm_name, sizeof(st->tpm_name)))
		return 1;
	if (get_be32(st->reset) == c->reset &&
	    get_be32(st->restart) == c->restart &&
	    !memcmp(st->before, c->value, sizeof(st->before)))
		return seq;
	return seq + 1;
}

static bool name_is(const struct tpm_nv_info *nv, __u32 attrs)
{
	__u8 name[TPM_NAME_LEN];

	return !tpm_nv_name(RECORDS_INDEX, attrs, NULL, TPM_NV_DIGEST_LEN,
			    name) &&
	       nv->name_len == sizeof(name) &&
	       !memcmp(nv->name, name, sizeof(name));
}

/*
 * The value of the index, zeros before its first extension of this boot.
 * An index of another definition than shirudo's is none of it, and was
 * made before the guard: it is replaced.
 */
static int index_take(struct records_chain *c)
{
	struct config cfg __cleanup(config_clear) = {};
	struct tpm_nv_info nv;
	int ret;

	ret = tpm_nv_info(c->tpm, RECORDS_INDEX, &nv);
	if (ret)
		return ret;
	if (nv.defined && name_is(&nv, TPM_RECORDS_ATTRS | TPM_NV_WRITTEN))
		return tpm_nv_read(c->tpm, RECORDS_INDEX, c->value);
	if (nv.defined && name_is(&nv, TPM_RECORDS_ATTRS))
		return 0;
	ret = config_load(&cfg);
	if (ret) {
		pr_err("records: configuration unreadable: %s", strerror(-ret));
		return ret;
	}
	if (nv.defined) {
		pr_warn("records: NV index 0x%08x is not shirudo's; replacing it",
			RECORDS_INDEX);
		ret = tpm_nv_undefine(c->tpm, RECORDS_INDEX, cfg.tpm_owner_auth,
				      cfg.tpm_owner_auth_len);
	}
	if (!ret)
		ret = tpm_records_define(c->tpm, cfg.tpm_owner_auth,
					 cfg.tpm_owner_auth_len);
	return ret;
}

int records_chain_take(struct records_chain *c, int dir)
{
	struct records_state st;
	int ret;

	memset(c, 0, sizeof(*c));
	c->dir = dir;
	ret = lock_exclusive(dir);
	if (ret) {
		pr_err("records: lock the chain: %s", strerror(-ret));
		goto out;
	}
	ret = state_read(dir, &st);
	if (ret) {
		pr_err("records: read the state of the chain: %s",
		       strerror(-ret));
		goto out;
	}
	ret = tpm_open(&c->tpm);
	if (ret)
		goto out;
	tpm_session_key_name(c->tpm, c->tpm_name);
	ret = tpm_boot_identity(c->tpm, &c->reset, &c->restart);
	if (!ret)
		ret = index_take(c);
	if (ret)
		goto out;
	c->next = next_interval(c, &st);
	if (!c->next) {
		pr_err("records: this TPM has no interval left");
		ret = -EOVERFLOW;
	}
out:
	if (ret)
		records_chain_release(c);
	return ret;
}

void records_chain_release(struct records_chain *c)
{
	tpm_close(c->tpm);
	c->tpm = NULL;
	if (c->dir >= 0)
		close(c->dir);
	c->dir = -1;
}

/*
 * After a failed extension nobody knows what the index holds, so the
 * chain ends there and the next command reads it again.
 */
static int chain_step(struct records_chain *c, const __u8 event[TPM_DIGEST_LEN])
{
	int ret;

	ret = tpm_records_extend(c->tpm, event);
	if (!ret)
		ret = chain_fold(c->value, event);
	if (ret)
		c->failed = true;
	return ret;
}

int records_interval_open(struct records_chain *c)
{
	__u8 event[TPM_DIGEST_LEN];
	int ret;

	if (c->failed || !c->next)
		return -EIO;
	c->seq = c->next;
	memcpy(c->before, c->value, sizeof(c->before));
	ret = records_open_digest(c->seq, event);
	if (ret)
		return ret;
	ret = state_write(c);
	if (ret) {
		pr_err("records: write the state of the chain: %s",
		       strerror(-ret));
		return ret;
	}
	ret = chain_step(c, event);
	if (!ret)
		c->next++;
	return ret;
}

int records_interval_seal(struct records_chain *c, const __u8 *envelope,
			  size_t len)
{
	__u8 event[TPM_DIGEST_LEN];
	int ret;

	ret = records_seal_digest(envelope, len, event);
	return ret ? ret : chain_step(c, event);
}

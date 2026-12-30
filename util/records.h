/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The records of a confidential upatch: the envelope an interval of them
 * is sealed in, and the chain of the intervals in the records index of
 * the TPM, RECORDS_INDEX.
 *
 * An interval is one export of one map. It is opened in the index before
 * the map is drained and sealed there once its envelope is written:
 *
 *   value = SHA-256(value || SHA-256("shirudo-records-open-v1\0" || seq))
 *   value = SHA-256(value || SHA-256("shirudo-records-seal-v1\0" ||
 *                                    SHA-256(envelope)))
 *
 * with seq as 8 bytes, big-endian. An envelope names its interval and the
 * value the index held before it, both authenticated by the encryption:
 *
 *   "SRR1" || seq || value || enc || ciphertext || tag
 *
 * so a receiver that holds the envelopes folds them to the value the TPM
 * certifies. Every TPM starts at interval 1.
 */

#ifndef SHIRUDO_RECORDS_H
#define SHIRUDO_RECORDS_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>

#include "hpke.h"
#include "tpm_wire.h"

struct tpm;

#define RECORDS_HEADER_LEN	(4 + 8 + TPM_DIGEST_LEN)
/* What an envelope takes over the records in it. */
#define RECORDS_OVERHEAD	(RECORDS_HEADER_LEN + HPKE_OVERHEAD)
/* The directory of the state root that holds the chain's place. */
#define RECORDS_STATE_DIR	"records"

struct records_chain {
	struct tpm	*tpm;
	int		dir;
	__u8		tpm_name[TPM_NAME_LEN];
	__u32		reset;
	__u32		restart;
	bool		failed;
	/* The interval the next records_interval_open() opens. */
	__u64		next;
	/* The interval open, the value before it and the value now. */
	__u64		seq;
	__u8		before[TPM_DIGEST_LEN];
	__u8		value[TPM_DIGEST_LEN];
};

/*
 * Take the chain, waiting for another export to let it go, and define its
 * index when this TPM has none. dir is RECORDS_STATE_DIR open under the
 * state root, which the chain closes, on a failure too: its lock and its
 * state are the same in every mount namespace. 0, or -errno with the
 * reason logged.
 */
int records_chain_take(struct records_chain *c, int dir) __must_check;
void records_chain_release(struct records_chain *c);

/*
 * Open the next interval, before its map is drained: c->seq and c->before
 * then go in the envelope. The interval is written to dir first, so that
 * one a stop interrupts keeps its number, and an interval that is opened
 * and not sealed shows in the index as one whose records were lost.
 */
int records_interval_open(struct records_chain *c) __must_check;
/* Seal the interval open with its envelope, once that is written. */
int records_interval_seal(struct records_chain *c, const __u8 *envelope,
			  size_t len) __must_check;

/*
 * The envelope of the len bytes at plain for the interval seq, opened at
 * value, or outside the chain with seq 0 and value NULL: allocated, of
 * len + RECORDS_OVERHEAD bytes. -EINVAL for a key that is none.
 */
int records_envelope(const __u8 key[HPKE_KEY_LEN], __u64 seq,
		     const __u8 *value, const void *plain, size_t len,
		     __u8 **out) __must_check;

int records_open_digest(__u64 seq, __u8 out[TPM_DIGEST_LEN]) __must_check;
int records_seal_digest(const __u8 *envelope, size_t len,
			__u8 out[TPM_DIGEST_LEN]) __must_check;

#endif /* SHIRUDO_RECORDS_H */

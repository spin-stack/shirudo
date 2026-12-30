/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The sender of HPKE in base mode, RFC 9180 with the KEM and the KDF of
 * draft-ietf-hpke-pq, for the one suite confidential records are sealed
 * under: MLKEM1024-P384 (0x0051), SHAKE256 (0x0011) and AES-256-GCM
 * (0x0002), with an empty info and one message to a context. Only the
 * receiver, off the target, holds the private key and opens one.
 */

#ifndef SHIRUDO_HPKE_H
#define SHIRUDO_HPKE_H

#include <stddef.h>

#include <shirudo/misc.h>

#include "crypto.h"

/* An uncompressed P-384 point, 0x04 || x || y. */
#define HPKE_POINT_LEN	(1 + 2 * CRYPTO_P384_LEN)
#define HPKE_MLKEM_LEN	1568
/* The ML-KEM-1024 encapsulation key, then the P-384 point. */
#define HPKE_KEY_LEN	(HPKE_MLKEM_LEN + HPKE_POINT_LEN)
/* The ML-KEM-1024 ciphertext, then the ephemeral P-384 point. */
#define HPKE_ENC_LEN	(HPKE_MLKEM_LEN + HPKE_POINT_LEN)
#define HPKE_TAG_LEN	16
/* What a sealed message takes over its plaintext. */
#define HPKE_OVERHEAD	(HPKE_ENC_LEN + HPKE_TAG_LEN)

/* 0 for a public key hpke_seal() takes, -EINVAL for any other bytes. */
int hpke_key_check(const __u8 key[HPKE_KEY_LEN]) __must_check;

/*
 * Seal the len bytes at plain to key, authenticating the aad_len bytes at
 * aad: out takes the len + HPKE_OVERHEAD bytes of enc || ciphertext ||
 * tag, and is all zeros where it fails. -EINVAL for a key that is none.
 */
int hpke_seal(const __u8 key[HPKE_KEY_LEN], const void *aad, size_t aad_len,
	      const void *plain, size_t len, __u8 *out) __must_check;

#endif /* SHIRUDO_HPKE_H */

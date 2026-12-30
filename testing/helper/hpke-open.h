/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The receiver of what util/hpke.c seals, for the tests: a private key
 * from a 32-byte seed and the opening of a message, sharing no code with
 * the sender. testing/unit/hpke.c holds it to a message Go's crypto/hpke
 * sealed.
 */

#ifndef SHIRUDO_TEST_HPKE_OPEN_H
#define SHIRUDO_TEST_HPKE_OPEN_H

#include <stdbool.h>
#include <stddef.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>

#include <linux/types.h>

#include "hpke.h"

struct hpke_receiver {
	EVP_PKEY	*pq;
	EVP_PKEY	*t;
	__u8		key[HPKE_KEY_LEN];
};

static inline void hpke_receiver_free(struct hpke_receiver *r)
{
	EVP_PKEY_free(r->pq);
	EVP_PKEY_free(r->t);
	*r = (struct hpke_receiver){};
}

static inline EVP_PKEY *hpke_private_key(const char *type, OSSL_PARAM *params)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
	EVP_PKEY *key = NULL;

	if (!ctx || EVP_PKEY_fromdata_init(ctx) != 1 ||
	    EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) != 1)
		key = NULL;
	EVP_PKEY_CTX_free(ctx);
	return key;
}

/* The P-384 key of a scalar, and its public point at point. */
static inline EVP_PKEY *hpke_p384_key(const __u8 scalar[48], __u8 *point)
{
	EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp384r1);
	EC_POINT *public = group ? EC_POINT_new(group) : NULL;
	BIGNUM *d = BN_bin2bn(scalar, 48, NULL);
	char group_name[] = "P-384";
	EVP_PKEY *key = NULL;
	OSSL_PARAM params[4];
	__u8 native[48];

	if (public && d && BN_bn2nativepad(d, native, sizeof(native)) == 48 &&
	    EC_POINT_mul(group, public, d, NULL, NULL, NULL) == 1 &&
	    EC_POINT_point2oct(group, public, POINT_CONVERSION_UNCOMPRESSED,
			       point, HPKE_POINT_LEN, NULL) == HPKE_POINT_LEN) {
		params[0] = OSSL_PARAM_construct_utf8_string("group", group_name,
							     0);
		params[1] = OSSL_PARAM_construct_octet_string("pub", point,
							      HPKE_POINT_LEN);
		params[2] = OSSL_PARAM_construct_BN("priv", native,
						    sizeof(native));
		params[3] = OSSL_PARAM_construct_end();
		key = hpke_private_key("EC", params);
	}
	BN_free(d);
	EC_POINT_free(public);
	EC_GROUP_free(group);
	return key;
}

/* The seed's SHAKE256 is the ML-KEM-1024 seed, then the P-384 scalar. */
static inline bool hpke_receiver_new(struct hpke_receiver *r,
				     const __u8 seed[32])
{
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	size_t len = HPKE_MLKEM_LEN;
	OSSL_PARAM params[2];
	__u8 wide[64 + 48];
	bool ok;

	*r = (struct hpke_receiver){};
	ok = md && EVP_DigestInit_ex(md, EVP_shake256(), NULL) == 1 &&
	     EVP_DigestUpdate(md, seed, 32) == 1 &&
	     EVP_DigestFinalXOF(md, wide, sizeof(wide)) == 1;
	EVP_MD_CTX_free(md);
	if (!ok)
		return false;
	params[0] = OSSL_PARAM_construct_octet_string("seed", wide, 64);
	params[1] = OSSL_PARAM_construct_end();
	r->pq = hpke_private_key("ML-KEM-1024", params);
	r->t = hpke_p384_key(wide + 64, r->key + HPKE_MLKEM_LEN);
	ok = r->pq && r->t &&
	     EVP_PKEY_get_raw_public_key(r->pq, r->key, &len) == 1 &&
	     len == HPKE_MLKEM_LEN;
	if (!ok)
		hpke_receiver_free(r);
	return ok;
}

static inline bool hpke_dh(EVP_PKEY *key, const __u8 *point, __u8 secret[48])
{
	EVP_PKEY *peer = EVP_PKEY_new();
	EVP_PKEY_CTX *ctx = NULL;
	size_t len = 48;
	bool ok = false;

	if (peer && EVP_PKEY_copy_parameters(peer, key) == 1 &&
	    EVP_PKEY_set1_encoded_public_key(peer, point, HPKE_POINT_LEN) == 1)
		ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
	if (ctx && EVP_PKEY_derive_init(ctx) == 1 &&
	    EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
	    EVP_PKEY_derive(ctx, secret, &len) == 1)
		ok = len == 48;
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(peer);
	return ok;
}

/* The key and the nonce of the message enc encapsulates. */
static inline bool hpke_receiver_keys(const struct hpke_receiver *r,
				      const __u8 *enc, __u8 keys[32 + 12 + 64])
{
	/* psk, secret, version, KEM, KDF, AEAD, label, length, context */
	__u8 input[4 + 32 + 11 + 6 + 8 + 2 + 5] = { 0, 0, 0, 32 };
	static const __u8 rest[] =
		"HPKE-v1HPKE\x00\x51\x00\x11\x00\x02\x00\x06secret\x00\x6c"
		"\x00\x00\x00\x00";
	__u8 mix[32 + 48 + 2 * HPKE_POINT_LEN + 14];
	const __u8 *point = enc + HPKE_MLKEM_LEN;
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	EVP_PKEY_CTX *ctx;
	size_t len = 32;
	bool ok;

	ctx = EVP_PKEY_CTX_new_from_pkey(NULL, r->pq, NULL);
	ok = ctx && EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
	     EVP_PKEY_decapsulate(ctx, mix, &len, enc, HPKE_MLKEM_LEN) == 1 &&
	     len == 32 && hpke_dh(r->t, point, mix + 32);
	EVP_PKEY_CTX_free(ctx);
	memcpy(mix + 80, point, HPKE_POINT_LEN);
	memcpy(mix + 80 + HPKE_POINT_LEN, r->key + HPKE_MLKEM_LEN,
	       HPKE_POINT_LEN);
	memcpy(mix + 80 + 2 * HPKE_POINT_LEN, "MLKEM1024-P384", 14);
	ok = ok && EVP_Digest(mix, sizeof(mix), input + 4, NULL,
			      EVP_sha3_256(), NULL) == 1;
	memcpy(input + 36, rest, sizeof(rest));
	ok = ok && md && EVP_DigestInit_ex(md, EVP_shake256(), NULL) == 1 &&
	     EVP_DigestUpdate(md, input, sizeof(input)) == 1 &&
	     EVP_DigestFinalXOF(md, keys, 32 + 12 + 64) == 1;
	EVP_MD_CTX_free(md);
	return ok;
}

/* The len - HPKE_OVERHEAD bytes sealed holds, at out; false where forged. */
static inline bool hpke_receiver_open(const struct hpke_receiver *r,
				      const void *aad, size_t aad_len,
				      const __u8 *sealed, size_t len,
				      __u8 *out)
{
	__u8 keys[32 + 12 + 64], tag[HPKE_TAG_LEN];
	EVP_CIPHER_CTX *ctx;
	int n = 0;
	bool ok;

	if (len < HPKE_OVERHEAD || !hpke_receiver_keys(r, sealed, keys))
		return false;
	memcpy(tag, sealed + len - HPKE_TAG_LEN, sizeof(tag));
	ctx = EVP_CIPHER_CTX_new();
	ok = ctx &&
	     EVP_DecryptInit_ex2(ctx, EVP_aes_256_gcm(), keys, keys + 32,
				 NULL) == 1 &&
	     EVP_DecryptUpdate(ctx, NULL, &n, aad, (int)aad_len) == 1 &&
	     EVP_DecryptUpdate(ctx, out, &n, sealed + HPKE_ENC_LEN,
			       (int)(len - HPKE_OVERHEAD)) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, HPKE_TAG_LEN,
				 tag) == 1 &&
	     EVP_DecryptFinal_ex(ctx, out + n, &n) == 1;
	EVP_CIPHER_CTX_free(ctx);
	return ok;
}

#endif /* SHIRUDO_TEST_HPKE_OPEN_H */

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The HPKE sender for confidential records, on libcrypto.
 */

#include <errno.h>
#include <limits.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "crypto.h"
#include "hpke.h"

#define HPKE_KEM_ID	0x0051
#define HPKE_KDF_ID	0x0011
#define HPKE_AEAD_ID	0x0002

#define HPKE_SECRET_LEN	32
#define HPKE_NONCE_LEN	12
#define HPKE_EXPORT_LEN	64

/* What the key schedule derives, in its order. */
struct hpke_context {
	__u8 key[32];
	__u8 nonce[HPKE_NONCE_LEN];
	__u8 exporter[HPKE_EXPORT_LEN];
};

static EVP_PKEY *mlkem_public_key(const __u8 *raw)
{
	return EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-1024", NULL, raw,
					      HPKE_MLKEM_LEN);
}

static int mlkem_encapsulate(const __u8 *key, __u8 *out,
			     __u8 secret[HPKE_SECRET_LEN])
{
	size_t len = HPKE_MLKEM_LEN, secret_len = HPKE_SECRET_LEN;
	EVP_PKEY *pkey = mlkem_public_key(key);
	EVP_PKEY_CTX *ctx = NULL;
	int ret = -EIO;

	if (!pkey) {
		ret = -EINVAL;
		goto out;
	}
	ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	if (ctx && EVP_PKEY_encapsulate_init(ctx, NULL) > 0 &&
	    EVP_PKEY_encapsulate(ctx, out, &len, secret, &secret_len) > 0 &&
	    len == HPKE_MLKEM_LEN && secret_len == HPKE_SECRET_LEN)
		ret = 0;
out:
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	return ret;
}

/* The hybrid KEM's shared secret, over both secrets and the points. */
static int kem_combine(const __u8 secret_pq[HPKE_SECRET_LEN],
		       const __u8 secret_t[CRYPTO_P384_LEN],
		       const __u8 *point, const __u8 *key_point,
		       __u8 out[HPKE_SECRET_LEN])
{
	static const char label[] = "MLKEM1024-P384";
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	int ret = -EIO;

	if (md && EVP_DigestInit_ex(md, EVP_sha3_256(), NULL) == 1 &&
	    EVP_DigestUpdate(md, secret_pq, HPKE_SECRET_LEN) == 1 &&
	    EVP_DigestUpdate(md, secret_t, CRYPTO_P384_LEN) == 1 &&
	    EVP_DigestUpdate(md, point, HPKE_POINT_LEN) == 1 &&
	    EVP_DigestUpdate(md, key_point, HPKE_POINT_LEN) == 1 &&
	    EVP_DigestUpdate(md, label, sizeof(label) - 1) == 1 &&
	    EVP_DigestFinal_ex(md, out, NULL) == 1)
		ret = 0;
	EVP_MD_CTX_free(md);
	return ret;
}

/*
 * The key schedule of a one-stage KDF: one call over an empty psk, the
 * shared secret, the suite, the label "secret", the base mode, an empty
 * psk_id and an empty info.
 */
static int key_schedule(const __u8 secret[HPKE_SECRET_LEN],
			struct hpke_context *ctx)
{
	static const __u8 head[] = { 0, 0, 0, HPKE_SECRET_LEN };
	static const char version[] = "HPKE-v1";
	static const __u8 suite[] = {
		'H', 'P', 'K', 'E',
		HPKE_KEM_ID >> 8, HPKE_KEM_ID & 0xff,
		HPKE_KDF_ID >> 8, HPKE_KDF_ID & 0xff,
		HPKE_AEAD_ID >> 8, HPKE_AEAD_ID & 0xff,
	};
	static const __u8 tail[] = {
		0, 6, 's', 'e', 'c', 'r', 'e', 't',
		sizeof(*ctx) >> 8, sizeof(*ctx) & 0xff,
		0, 0, 0, 0, 0,
	};
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	int ret = -EIO;

	BUILD_BUG_ON(sizeof(*ctx) != 32 + HPKE_NONCE_LEN + HPKE_EXPORT_LEN);
	if (md && EVP_DigestInit_ex(md, EVP_shake256(), NULL) == 1 &&
	    EVP_DigestUpdate(md, head, sizeof(head)) == 1 &&
	    EVP_DigestUpdate(md, secret, HPKE_SECRET_LEN) == 1 &&
	    EVP_DigestUpdate(md, version, sizeof(version) - 1) == 1 &&
	    EVP_DigestUpdate(md, suite, sizeof(suite)) == 1 &&
	    EVP_DigestUpdate(md, tail, sizeof(tail)) == 1 &&
	    EVP_DigestFinalXOF(md, (__u8 *)ctx, sizeof(*ctx)) == 1)
		ret = 0;
	EVP_MD_CTX_free(md);
	return ret;
}

static int aead_seal(const struct hpke_context *keys, const void *aad,
		     size_t aad_len, const void *plain, size_t len, __u8 *out)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int n = 0, ret = -EIO;

	if (ctx &&
	    EVP_EncryptInit_ex2(ctx, EVP_aes_256_gcm(), keys->key, keys->nonce,
				NULL) == 1 &&
	    EVP_EncryptUpdate(ctx, NULL, &n, aad, (int)aad_len) == 1 &&
	    EVP_EncryptUpdate(ctx, out, &n, plain, (int)len) == 1 &&
	    (size_t)n == len &&
	    EVP_EncryptFinal_ex(ctx, out + len, &n) == 1 && !n &&
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, HPKE_TAG_LEN,
				out + len) == 1)
		ret = 0;
	EVP_CIPHER_CTX_free(ctx);
	return ret;
}

/* The peer's half of an ECDH is what tells a point from other bytes. */
static int ecdh_seal(const __u8 *key_point, __u8 *point,
		     __u8 secret[CRYPTO_P384_LEN])
{
	if (key_point[0] != 0x04)
		return -EINVAL;
	point[0] = 0x04;
	return ecdh_p384_ephemeral(key_point + 1,
				   key_point + 1 + CRYPTO_P384_LEN,
				   point + 1, point + 1 + CRYPTO_P384_LEN,
				   secret);
}

int hpke_seal(const __u8 key[HPKE_KEY_LEN], const void *aad, size_t aad_len,
	      const void *plain, size_t len, __u8 *out)
{
	const __u8 *key_point = key + HPKE_MLKEM_LEN;
	__u8 *point = out + HPKE_MLKEM_LEN;
	struct {
		struct hpke_context keys;
		__u8 pq[HPKE_SECRET_LEN];
		__u8 t[CRYPTO_P384_LEN];
		__u8 shared[HPKE_SECRET_LEN];
	} s = {};
	int ret;

	if (aad_len > INT_MAX || len > INT_MAX - HPKE_OVERHEAD)
		return -EINVAL;
	ret = mlkem_encapsulate(key, out, s.pq);
	if (!ret)
		ret = ecdh_seal(key_point, point, s.t);
	if (!ret)
		ret = kem_combine(s.pq, s.t, point, key_point, s.shared);
	if (!ret)
		ret = key_schedule(s.shared, &s.keys);
	if (!ret)
		ret = aead_seal(&s.keys, aad, aad_len, plain, len,
				out + HPKE_ENC_LEN);
	memzero_explicit(&s, sizeof(s));
	if (ret)
		memset(out, 0, len + HPKE_OVERHEAD);
	ERR_clear_error();
	return ret;
}

int hpke_key_check(const __u8 key[HPKE_KEY_LEN])
{
	__u8 sealed[HPKE_OVERHEAD];

	return hpke_seal(key, "", 0, "", 0, sealed);
}

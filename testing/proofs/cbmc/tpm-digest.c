// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What util/tpm_wire.c hands SHA-256 and SHA-384, modelled as any result,
 * for every length a caller can pass: the policy digests, PolicyPCR's for
 * every mask and the register's for every count of PCR values, the object,
 * NV and qualified names, an endorsement key's name of either hash, cpHash
 * and the writer's authorization hash only whole inputs into whole
 * outputs, and a nonce of 1 to 64 bytes.
 */

#include "proof.h"
#include "../../../util/tpm_wire.c"

static int any_result(void)
{
	int ret;

	return ret;
}

int sha256_init(struct sha256_ctx *ctx)
{
	return any_result();
}

int sha256_update(struct sha256_ctx *ctx, const void *data, size_t len)
{
	__CPROVER_assert(__CPROVER_r_ok(data, len), "hashes only its input");
	return any_result();
}

int sha256_final(struct sha256_ctx *ctx, __u8 out[32])
{
	__CPROVER_assert(__CPROVER_w_ok(out, 32), "a digest's room");
	__CPROVER_havoc_slice(out, 32);
	return any_result();
}

void sha256_free(struct sha256_ctx *ctx)
{
}

int sha256_buffer(const void *data, size_t len, __u8 out[32])
{
	__CPROVER_assert(__CPROVER_r_ok(data, len), "hashes only its input");
	__CPROVER_assert(__CPROVER_w_ok(out, 32), "a digest's room");
	__CPROVER_havoc_slice(out, 32);
	return any_result();
}

int sha384_buffer(const void *data, size_t len, __u8 out[48])
{
	__CPROVER_assert(__CPROVER_r_ok(data, len), "hashes only its input");
	__CPROVER_assert(__CPROVER_w_ok(out, 48), "a SHA-384 digest's room");
	__CPROVER_havoc_slice(out, 48);
	return any_result();
}

int hmac_sha256(const __u8 *key, size_t key_len, const void *data,
		size_t len, __u8 out[32])
{
	__CPROVER_assert(__CPROVER_r_ok(key, key_len) &&
			 __CPROVER_r_ok(data, len), "MACs only its input");
	__CPROVER_assert(__CPROVER_w_ok(out, 32), "a MAC's room");
	__CPROVER_havoc_slice(out, 32);
	return any_result();
}

int aes128_cfb_encrypt(const __u8 key[16], const __u8 *in, size_t len,
		       __u8 *out)
{
	__CPROVER_assert(__CPROVER_r_ok(key, 16) && __CPROVER_r_ok(in, len) &&
			 __CPROVER_w_ok(out, len), "encrypts only its input");
	__CPROVER_havoc_slice(out, len);
	return any_result();
}

int hmac_sha384(const __u8 *key, size_t key_len, const void *data,
		size_t len, __u8 out[48])
{
	__CPROVER_assert(__CPROVER_r_ok(key, key_len) &&
			 __CPROVER_r_ok(data, len), "MACs only its input");
	__CPROVER_assert(__CPROVER_w_ok(out, 48), "a MAC's room");
	__CPROVER_havoc_slice(out, 48);
	return any_result();
}

int aes256_cfb_encrypt(const __u8 key[32], const __u8 *in, size_t len,
		       __u8 *out)
{
	__CPROVER_assert(__CPROVER_r_ok(key, 32) && __CPROVER_r_ok(in, len) &&
			 __CPROVER_w_ok(out, len), "encrypts only its input");
	__CPROVER_havoc_slice(out, len);
	return any_result();
}

static __u8 *digest(void)
{
	return any_bytes(32);
}

static void policies(void)
{
	__u8 *a = digest(), *b = digest(), *name = any_bytes(TPM_NAME_LEN);
	__u8 *pub = any_bytes(TPM_NV_WRITER_BYTES);
	__u8 *prev = digest(), *out = digest();
	__u32 cc, index, attrs, hierarchy, mask;
	__u16 data_size;
	size_t n_values;
	bool written;

	__CPROVER_assume(n_values <= 24);

	if (tpm_policy_nv_written(prev, written, out) ||
	    tpm_policy_or(a, b, out) || tpm_policy_signed(prev, pub, out) ||
	    tpm_policy_command_code(prev, cc, out) ||
	    tpm_register_policy_final(a, b, pub, out) ||
	    tpm_policy_pcr(prev, mask, a, out) ||
	    tpm_register_policy(mask, any_bytes(32 * n_values), n_values, pub,
				digest(), digest(), out) ||
	    tpm_nv_name(index, attrs, prev, data_size, name) ||
	    tpm_qualified_name(hierarchy, name, any_bytes(TPM_NAME_LEN)) ||
	    tpm_nv_extend_cphash(name, prev, out))
		return;
}

/* A name of SHA-256 leaves the 16 bytes past it alone. */
static void ek_name(size_t len)
{
	__u8 *public = any_bytes(len), *name = any_bytes(TPM_EK_NAME_LEN);
	__u8 past = name[TPM_NAME_LEN];
	size_t name_len;
	__u16 alg;

	if (tpm_ek_name(public, len, name, &name_len))
		return;
	alg = get_be16(name);
	__CPROVER_assert(len >= 4 && alg == get_be16(public + 2) &&
			 ((alg == TPM_ALG_SHA256 && name_len == TPM_NAME_LEN) ||
			  (alg == TPM_ALG_SHA384 &&
			   name_len == TPM_EK_NAME_LEN)),
			 "an endorsement key's name of SHA-256 or SHA-384");
	__CPROVER_assert(name_len == TPM_EK_NAME_LEN ||
			 name[TPM_NAME_LEN] == past,
			 "and no byte past a name of SHA-256");
}

static void names(void)
{
	__u8 *name = any_bytes(TPM_NAME_LEN);
	size_t len, nonce_len;

	if (!tpm_object_name(any_bytes(len), len, name))
		__CPROVER_assert(len >= 4, "a public area of type and name hash");
	ek_name(len);
	if (!tpm_writer_auth_hash(any_bytes(64), nonce_len, digest(),
				  digest()))
		__CPROVER_assert(nonce_len && nonce_len <= 64,
				 "a nonce of 1 to 64 bytes");
}

void harness(void)
{
	policies();
	names();
}

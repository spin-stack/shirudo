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

static bool check_nonce, nonce_called;
static const __u8 *nonce_input, *nonce_cp;
static size_t nonce_size, nonce_probe;
static int nonce_result;
static const char steps[] = {
	'I', 'U', 'U', 'U', 'F', 'I', 'U', 'U', 'U', 'F',
	'B', 'I', 'U', 'U', 'U', 'U', 'F',
	'I', 'U', 'U', 'U', 'U', 'F', 'B',
	'I', 'U', 'U', 'U', 'F', 'B', 'I', 'U', 'U', 'U', 'F',
};

static bool scripted;
static size_t step, fail_step;
static int script_error;

static int script_step(char call)
{
	__CPROVER_assert(step < sizeof(steps) && steps[step] == call,
			 "digest phase calls follow the expected order");
	return step++ == fail_step ? script_error : 0;
}

static int any_result(void)
{
	int ret;

	return ret;
}

int sha256_init(struct sha256_ctx *ctx)
{
	if (scripted)
		return script_step('I');
	return any_result();
}

int sha256_update(struct sha256_ctx *ctx, const void *data, size_t len)
{
	const __u8 *bytes = data;
	__u32 command = 0;

	__CPROVER_assert(__CPROVER_r_ok(data, len), "hashes only its input");
	if (scripted) {
		if (step == 2 || step == 7)
			command = TPM_CC_POLICY_NV_WRITTEN;
		else if (step == 13)
			command = TPM_CC_POLICY_PCR;
		else if (step == 19)
			command = TPM_CC_POLICY_OR;
		else if (step == 26)
			command = TPM_CC_POLICY_SIGNED;
		else if (step == 32)
			command = TPM_CC_POLICY_COMMAND_CODE;
		if (command)
			__CPROVER_assert(len == 4 && get_be32(bytes) == command,
					 "policy phase uses its command code");
		if (step == 3 || step == 8)
			__CPROVER_assert(len == 1 && bytes[0] == (step == 3),
					 "written branch precedes unwritten branch");
		return script_step('U');
	}
	return any_result();
}

int sha256_final(struct sha256_ctx *ctx, __u8 out[32])
{
	__CPROVER_assert(__CPROVER_w_ok(out, 32), "a digest's room");
	__CPROVER_havoc_slice(out, 32);
	if (scripted)
		return script_step('F');
	return any_result();
}

void sha256_free(struct sha256_ctx *ctx)
{
}

int sha256_buffer(const void *data, size_t len, __u8 out[32])
{
	const __u8 *bytes = data;
	int ret;

	__CPROVER_assert(__CPROVER_r_ok(data, len), "hashes only its input");
	__CPROVER_assert(__CPROVER_w_ok(out, 32), "a digest's room");
	if (check_nonce) {
		nonce_called = true;
		__CPROVER_assert(len == nonce_size + 4 + 32 +
				 sizeof(TPM_NV_POLICY_REF) - 1,
				 "nonce preimage length");
		if (nonce_probe < nonce_size)
			__CPROVER_assert(bytes[nonce_probe] == nonce_input[nonce_probe],
					 "nonce preimage starts with nonce");
		else if (nonce_probe < nonce_size + 4)
			__CPROVER_assert(!bytes[nonce_probe], "zero expiration");
		else if (nonce_probe < nonce_size + 36)
			__CPROVER_assert(bytes[nonce_probe] ==
					 nonce_cp[nonce_probe - nonce_size - 4],
					 "nonce preimage includes cphash");
		else
			__CPROVER_assert(bytes[nonce_probe] ==
					 TPM_NV_POLICY_REF[nonce_probe - nonce_size - 36],
					 "nonce preimage ends with policy reference");
	}
	__CPROVER_havoc_slice(out, 32);
	if (scripted)
		return script_step('B');
	ret = any_result();
	if (check_nonce)
		nonce_result = ret;
	return ret;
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
	bool written, has_policy;

	__CPROVER_assume(n_values <= 24);

	if (tpm_policy_nv_written(prev, written, out) ||
	    tpm_policy_or(a, b, out) || tpm_policy_signed(prev, pub, out) ||
	    tpm_policy_command_code(prev, cc, out) ||
	    tpm_register_policy_final(a, b, pub, out) ||
	    tpm_policy_pcr(prev, mask, a, out) ||
	    tpm_register_policy(mask, any_bytes(32 * n_values), n_values, pub,
				digest(), digest(), out) ||
	    tpm_nv_name(index, attrs, has_policy ? prev : NULL, data_size,
			name) ||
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

static void digest_inputs(void)
{
	__u8 selection[TPM_PCR_SELECTION_LEN], *nonce = any_bytes(64);
	__u8 *cp = digest(), *out = digest();
	size_t len, probe;
	__u32 mask;
	int ret;

	tpm_pcr_selection(mask, selection);
	__CPROVER_assert(selection[0] == 0 && selection[1] == 0 &&
			 selection[2] == 0 && selection[3] == 1 &&
			 selection[4] == 0 && selection[5] == 11 &&
			 selection[6] == 3 && selection[7] == (mask & 255) &&
			 selection[8] == ((mask >> 8) & 255) &&
			 selection[9] == ((mask >> 16) & 255),
			 "PCR selection encodes the bank and mask");
	__CPROVER_assume(len <= 65);
	__CPROVER_assume(probe < len + 4 + 32 + sizeof(TPM_NV_POLICY_REF) - 1);
	check_nonce = true;
	nonce_input = nonce;
	nonce_cp = cp;
	nonce_size = len;
	nonce_probe = probe;
	ret = tpm_writer_auth_hash(nonce, len, cp, out);
	__CPROVER_assert((len && len <= 64) ?
			 nonce_called && ret == nonce_result :
			 !nonce_called && ret == -EINVAL,
			 "nonce bounds and hash result");
	check_nonce = false;
}

static void policy_order(void)
{
	__u8 *a = digest(), *b = digest(), *out = digest();
	__u8 *pub = any_bytes(TPM_NV_WRITER_BYTES);
	size_t failure;
	int which, ret, error;

	__CPROVER_assume(which >= 0 && which <= 2);
	step = which == 0 ? 0 : which == 1 ? 17 : 23;
	fail_step = failure;
	__CPROVER_assume(error != 0);
	script_error = error;
	__CPROVER_assume(fail_step >= step && fail_step <= sizeof(steps));
	scripted = true;
	if (which == 0)
		ret = tpm_register_policy(0, a, 1, pub, b, digest(), out);
	else if (which == 1)
		ret = tpm_register_policy_final(a, b, pub, out);
	else
		ret = tpm_policy_signed(a, pub, out);
	scripted = false;
	if (which == 2 && fail_step >= 30) {
		__CPROVER_assert(step == 30 && !ret, "signed phases succeed");
	} else if (fail_step == sizeof(steps)) {
		__CPROVER_assert(step == sizeof(steps) && !ret,
				 "all policy phases succeed");
	} else {
		__CPROVER_assert(step == fail_step + 1 &&
				 ret == (steps[fail_step] == 'B' ? script_error : -EIO),
				 "policy stops at the first error");
	}
}

void harness(void)
{
	digest_inputs();
	policy_order();
	policies();
	names();
}

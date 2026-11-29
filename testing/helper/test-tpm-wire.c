// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Harness for util/tpm_wire: policy digests, names and attestation
 * structure parsing. Subcommand on argv[1]; hex inputs as argv.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <shirudo/misc.h>

#include "hex.h"
#include "tpm_wire.h"

static void puthex(const __u8 *b, size_t n)
{
	char h[2 * 2048 + 1];

	if (n > 2048)
		return;
	hex_encode(b, n, h);
	printf("%s\n", h);
}

static int gethex(const char *hex, __u8 *out, size_t cap, size_t *len)
{
	size_t n = strlen(hex);

	if (n & 1 || n / 2 > cap)
		return -1;
	*len = n / 2;
	return hex_decode(hex, out, n / 2);
}

static __u16 hash_alg(const char *name)
{
	if (!strcmp(name, "sha256"))
		return TPM_ALG_SHA256;
	return strcmp(name, "sha384") ? 0 : TPM_ALG_SHA384;
}

int main(int argc, char **argv)
{
	__u8 public[TPM_NV_WRITER_BYTES];
	__u8 a[32], b[32], out[32], buf[2048];
	size_t len;

	if (argc < 2)
		return 2;
	if (strcmp(argv[1], "writer-public") == 0 && argc == 3) {
		__u8 area[TPM_NV_WRITER_PUBLIC_AREA_LEN];

		if (hex_decode(argv[2], buf, TPM_NV_WRITER_BYTES))
			return 2;
		tpm_writer_public(buf, area);
		puthex(area, sizeof(area));
		return 0;
	}
	if (strcmp(argv[1], "policy-signed") == 0 && argc == 4) {
		if (hex_decode(argv[2], a, 32) ||
		    hex_decode(argv[3], public, sizeof(public)))
			return 2;
		if (tpm_policy_signed(a, public, out))
			return 1;
		puthex(out, 32);
		return 0;
	}
	if (strcmp(argv[1], "extend-cphash") == 0 && argc == 4) {
		if (hex_decode(argv[2], buf, TPM_NAME_LEN) ||
		    hex_decode(argv[3], a, 32))
			return 2;
		if (tpm_nv_extend_cphash(buf, a, out))
			return 1;
		puthex(out, 32);
		return 0;
	}
	if (strcmp(argv[1], "writer-auth") == 0 && argc == 4) {
		if (gethex(argv[2], buf, 64, &len) ||
		    hex_decode(argv[3], a, 32) ||
		    tpm_writer_auth_hash(buf, len, a, out))
			return 2;
		puthex(out, 32);
		return 0;
	}
	if (strcmp(argv[1], "command-code") == 0 && argc == 4) {
		__u32 command_code = (__u32)strtoul(argv[3], NULL, 0);

		if (hex_decode(argv[2], a, 32))
			return 2;
		if (tpm_policy_command_code(a, command_code, out))
			return 1;
		puthex(out, 32);
		return 0;
	}
	if (strcmp(argv[1], "register-final") == 0 && argc == 5) {
		if (hex_decode(argv[2], a, 32) ||
		    hex_decode(argv[3], b, 32) ||
		    hex_decode(argv[4], public, sizeof(public)))
			return 2;
		if (tpm_register_policy_final(a, b, public, out))
			return 1;
		puthex(out, 32);
		return 0;
	}
	if (strcmp(argv[1], "nv-written") == 0 && argc == 4) {
		if (hex_decode(argv[2], a, 32))
			return 2;
		if (tpm_policy_nv_written(a, atoi(argv[3]) != 0, out))
			return 1;
		puthex(out, 32);
		return 0;
	}
	if (strcmp(argv[1], "pcr") == 0 && argc == 5) {
		if (hex_decode(argv[2], a, 32) ||
		    hex_decode(argv[4], b, 32))
			return 2;
		if (tpm_policy_pcr(a, (__u32)strtoul(argv[3], NULL, 0),
				   b, out))
			return 1;
		puthex(out, 32);
		return 0;
	}
	if (strcmp(argv[1], "or") == 0 && argc == 4) {
		if (hex_decode(argv[2], a, 32) ||
		    hex_decode(argv[3], b, 32))
			return 2;
		if (tpm_policy_or(a, b, out))
			return 1;
		puthex(out, 32);
		return 0;
	}
	if (strcmp(argv[1], "register-policy") == 0 && argc == 6) {
		__u8 w[32], i[32], p[32], values[64];

		if (hex_decode(argv[3], values, 32) ||
		    hex_decode(argv[4], values + 32, 32) ||
		    hex_decode(argv[5], public, sizeof(public)))
			return 2;
		if (tpm_register_policy((__u32)strtoul(argv[2], NULL, 0),
					values, 2, public, w, i, p))
			return 1;
		puthex(w, 32);
		puthex(i, 32);
		puthex(p, 32);
		return 0;
	}
	if (strcmp(argv[1], "nv-name") == 0 && argc == 5) {
		__u8 name[TPM_NAME_LEN];

		if (hex_decode(argv[4], a, 32))
			return 2;
		if (tpm_nv_name((__u32)strtoul(argv[2], NULL, 0),
				(__u32)strtoul(argv[3], NULL, 0), a, 32,
				name))
			return 1;
		puthex(name, sizeof(name));
		return 0;
	}
	if (strcmp(argv[1], "object-name") == 0 && argc == 3) {
		__u8 name[TPM_NAME_LEN];

		if (gethex(argv[2], buf, sizeof(buf), &len) ||
		    tpm_object_name(buf, len, name))
			return 1;
		puthex(name, sizeof(name));
		return 0;
	}
	if (strcmp(argv[1], "ek-name") == 0 && argc == 3) {
		__u8 name[TPM_EK_NAME_LEN];
		size_t name_len;

		if (gethex(argv[2], buf, sizeof(buf), &len) ||
		    tpm_ek_name(buf, len, name, &name_len))
			return 1;
		puthex(name, name_len);
		return 0;
	}
	if (strcmp(argv[1], "ecc-public") == 0 && argc == 3) {
		struct tpm_ecc_public pub;
		int ret;

		if (gethex(argv[2], buf, sizeof(buf), &len))
			return 2;
		ret = tpm_ecc_public_parse(buf, len, &pub);
		printf("rc=%d\n", ret);
		if (ret)
			return 0;
		printf("attrs=0x%08x scheme=0x%04x hash=0x%04x curve=0x%04x\n",
		       pub.attrs, pub.scheme, pub.hash, pub.curve);
		puthex(pub.x, sizeof(pub.x));
		puthex(pub.y, sizeof(pub.y));
		return 0;
	}
	if (strcmp(argv[1], "public") == 0 && argc == 3) {
		struct tpm_public pub;
		__u8 again[512];
		size_t again_len = 0;
		int ret;

		if (gethex(argv[2], buf, sizeof(buf), &len))
			return 2;
		ret = tpm_public_parse(buf, len, &pub);
		printf("rc=%d\n", ret);
		if (ret)
			return 0;
		printf("type=0x%04x name_alg=0x%04x attrs=0x%08x policy_len=%zu "
		       "sym=0x%04x/%u/0x%04x scheme=0x%04x/0x%04x curve=0x%04x "
		       "rsa_bits=%u exponent=%u n_len=%zu\n", pub.type,
		       pub.name_alg, pub.attrs, pub.policy_len,
		       pub.sym_alg, pub.sym_bits, pub.sym_mode, pub.scheme,
		       pub.scheme_hash, pub.curve, pub.rsa_bits,
		       pub.rsa_exponent, pub.n_len);
		ret = tpm_public_marshal(&pub, again, sizeof(again),
					 &again_len);
		printf("marshal_rc=%d same=%d\n", ret,
		       ret == 0 && again_len == len && !memcmp(again, buf, len));
		return 0;
	}
	if (strcmp(argv[1], "kdfa") == 0 && argc == 7) {
		__u8 key[64], ctx[64], res[64];
		size_t key_len, ctx_len, res_len = (size_t)atoi(argv[6]);

		if (gethex(argv[3], key, sizeof(key), &key_len) ||
		    gethex(strcmp(argv[5], "-") ? argv[5] : "", ctx, sizeof(ctx),
			   &ctx_len) || res_len > sizeof(res))
			return 2;
		if (tpm_kdfa(hash_alg(argv[2]), key, key_len, argv[4], ctx,
			     ctx_len, NULL, 0, res, res_len))
			return 1;
		puthex(res, res_len);
		return 0;
	}
	if (strcmp(argv[1], "kdfe") == 0 && argc == 6) {
		__u8 z[TPM_P384_BYTES], u[TPM_P384_BYTES], v[TPM_P384_BYTES];
		__u8 res[TPM_SHA384_LEN];
		size_t n, u_len, v_len;

		if (gethex(argv[2], z, sizeof(z), &n) || n != sizeof(z) ||
		    gethex(argv[4], u, sizeof(u), &u_len) ||
		    gethex(argv[5], v, sizeof(v), &v_len))
			return 2;
		if (tpm_kdfe(z, argv[3], u, u_len, v, v_len, res))
			return 1;
		puthex(res, sizeof(res));
		return 0;
	}
	if (strcmp(argv[1], "ek-policy") == 0) {
		puthex(shirudo_tpm_ek_policy, 32);
		return 0;
	}
	if (strcmp(argv[1], "ek-policy-sha384") == 0) {
		puthex(shirudo_tpm_ek_policy_sha384,
		       sizeof(shirudo_tpm_ek_policy_sha384));
		return 0;
	}
	if (strcmp(argv[1], "credential") == 0 && argc == 7) {
		__u8 seed[48] = {}, name[TPM_NAME_LEN], cred[32];
		__u8 blob[TPM_ID_OBJECT_SHA384_LEN];
		__u16 hash = hash_alg(argv[2]);
		size_t n, blob_len;

		if (gethex(argv[4], seed, sizeof(seed), &n) ||
		    gethex(argv[5], name, sizeof(name), &n) ||
		    n != TPM_NAME_LEN ||
		    gethex(argv[6], cred, sizeof(cred), &n) || n != 32)
			return 2;
		if (tpm_credential_protect(hash, (__u16)atoi(argv[3]), seed,
					   name, cred, blob, &blob_len))
			return 1;
		puthex(blob, blob_len);
		return 0;
	}
	if (strcmp(argv[1], "signature") == 0 && argc == 3) {
		__u8 r[TPM_P384_BYTES], s[TPM_P384_BYTES];
		int ret;

		if (gethex(argv[2], buf, sizeof(buf), &len))
			return 2;
		ret = tpm_ecdsa_signature_parse(buf, len, r, s);
		printf("rc=%d\n", ret);
		if (ret)
			return 0;
		puthex(r, sizeof(r));
		puthex(s, sizeof(s));
		return 0;
	}
	if (strcmp(argv[1], "attest") == 0 && argc == 3) {
		struct tpm_attest at;
		int ret;

		if (gethex(argv[2], buf, sizeof(buf), &len))
			return 2;
		ret = tpm_attest_parse(buf, len, &at);
		printf("rc=%d\n", ret);
		if (ret)
			return 0;
		printf("type=0x%04x reset=%u restart=%u safe=%d\n", at.type,
		       at.reset_count, at.restart_count, at.safe);
		printf("signer=");
		puthex(at.signer, at.signer_len);
		printf("extra=");
		puthex(at.extra, at.extra_len);
		if (at.type == TPM_ST_ATTEST_QUOTE) {
			printf("mask=0x%06x\n", at.pcr_mask);
			printf("pcr_digest=");
			puthex(at.pcr_digest, sizeof(at.pcr_digest));
		} else {
			printf("index_name=");
			puthex(at.index_name, at.index_name_len);
			printf("offset=%u\nnv=", at.offset);
			puthex(at.nv_data, at.nv_len);
		}
		return 0;
	}
	return 2;
}

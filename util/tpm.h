/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * libtss2 wrappers for the measurement register and attestation.
 */

#ifndef SHIRUDO_TPM_H
#define SHIRUDO_TPM_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>

#include "tpm_wire.h"

#define TPM_NV_DIGEST_LEN	TPM_DIGEST_LEN
#define TPM_PUBLIC_MAX		512
#define TPM_ATTEST_MAX		1024
#define TPM_SIGNATURE_MAX	160

struct tpm;

int tpm_tcti(char *buf, size_t size);
/*
 * The opens of a process share one connection: an open while another is
 * held makes the checks of a first one and returns that connection, and
 * the last tpm_close() ends it. What tpm_nv_set_writer() set stays with
 * the connection.
 */
int tpm_open(struct tpm **out);
int tpm_open_quiet(struct tpm **out);
void tpm_close(struct tpm *t);
/* The name of the key that salts the sessions of this connection. */
void tpm_session_key_name(struct tpm *t, __u8 out[TPM_NAME_LEN]);

int tpm_writer_create(struct tpm *t,
		      const __u8 seed[TPM_DIGEST_LEN],
		      __u8 public[TPM_NV_WRITER_BYTES]);
int tpm_nv_set_writer(struct tpm *t,
		      const __u8 seed[TPM_DIGEST_LEN],
		      const __u8 public[TPM_NV_WRITER_BYTES]);

/*
 * Read the SHA-256 bank of every PCR in mask. A reply holds at most
 * eight PCRs, so a wider mask takes several TPM2_PCR_Read commands,
 * and their values need not be one state of the TPM. Only the selected
 * entries of out are written, on an error some of them. -EINVAL for an
 * empty mask or one past PCR 23, -EIO on a TPM failure, -ENOENT when
 * the TPM's SHA-256 bank does not hold a selected PCR, -EPROTO for a
 * malformed reply.
 */
int tpm_pcr_read_mask(struct tpm *t, __u32 mask,
		      __u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN]) __must_check;
int tpm_pcr_read(struct tpm *t, __u32 pcr,
		 __u8 out[TPM_DIGEST_LEN]);
int tpm_pcr_extend(struct tpm *t, __u32 pcr,
		   const __u8 digest[TPM_DIGEST_LEN]);

/*
 * The TPM's reset count, a new value at every TPM reset: the identity
 * of the period a clear-on-reset index lives through.
 */
int tpm_reset_count(struct tpm *t, __u32 *out);
int tpm_boot_identity(struct tpm *t, __u32 *reset,
		      __u32 *restart);

struct tpm_nv_info {
	bool		defined;
	bool		written;
	__u32		attrs;
	__u16		data_size;
	__u8		policy[TPM_DIGEST_LEN];
	__u8		name[TPM_NAME_LEN];
	size_t		name_len;
};

/*
 * The measurement register is an NV index with the attributes and the
 * write policy from tpm_wire.h. Defining and undefining it is owner
 * authorised; owner_auth/owner_auth_len carry that hierarchy's
 * password when set, NULL/0 for the empty default. Reads need no
 * authorisation. Extends present one of the two policy branches:
 * the first write of a boot the init branch, which TPM2_PolicyPCR
 * only satisfies while the anchoring PCR still holds the value the
 * policy was computed from, every later one the written branch.
 * Both branches require the TPM writer's command-bound signature;
 * extending requires nv_set_writer first.
 */
int tpm_nv_info(struct tpm *t, __u32 index,
		struct tpm_nv_info *info);
int tpm_nv_define(struct tpm *t, __u32 index,
		  const __u8 policy[TPM_DIGEST_LEN],
		  const void *owner_auth, size_t owner_auth_len);
int tpm_nv_undefine(struct tpm *t, __u32 index,
		    const void *owner_auth, size_t owner_auth_len);
/* Extend an initialized systemd NvPCR; authorize is its PCR-key branch. */
int tpm_nvpcr_extend(struct tpm *t, __u32 index,
		     const __u8 authorize[TPM_DIGEST_LEN],
		     const __u8 event[TPM_DIGEST_LEN]);
/* -ENOENT: not defined; -ENODATA: defined but not written this boot. */
int tpm_nv_read(struct tpm *t, __u32 index,
		__u8 out[TPM_DIGEST_LEN]);
/*
 * Extend the register under its write policy. The NV writer signs name,
 * the register's name the caller checked, into the command's cpHash:
 * the TPM refuses the extension unless index carries that name.
 */
int tpm_nv_extend_first(struct tpm *t, __u32 index,
			const __u8 name[TPM_NAME_LEN],
			__u32 pcr_mask,
			const __u8 branch_written[32],
			const __u8 branch_init[32],
			const __u8 event[32]);
int tpm_nv_extend(struct tpm *t, __u32 index,
		  const __u8 name[TPM_NAME_LEN],
		  const __u8 branch_written[32],
		  const __u8 branch_init[32],
		  const __u8 event[32]);

/*
 * The records index of tpm_wire.h, RECORDS_INDEX: defined with the
 * owner's authorization, as the register is, and extended with the
 * index's own, which is empty.
 */
int tpm_records_define(struct tpm *t, const void *owner_auth,
		       size_t owner_auth_len) __must_check;
int tpm_records_extend(struct tpm *t, const __u8 event[32]) __must_check;

/*
 * The attestation key: a restricted P-384 ECDSA primary over SHA-384
 * under the endorsement hierarchy with a fixed template, so the same TPM
 * always yields the same key and an operator can pin it by name.
 */
struct tpm_key {
	__u32		handle;
	__u8		public[TPM_PUBLIC_MAX];
	size_t		public_len;
	__u8		name[TPM_EK_NAME_LEN];
	size_t		name_len;
};

struct tpm_attestation {
	__u8		attest[TPM_ATTEST_MAX];
	size_t		attest_len;
	__u8		signature[TPM_SIGNATURE_MAX];
	size_t		signature_len;
};

int tpm_ak_create(struct tpm *t, struct tpm_key *ak);
/* The name of the key tpm_ak_create() makes, which is flushed again. */
int tpm_ak_name(struct tpm *t, __u8 name[TPM_NAME_LEN]);

/*
 * The P-384 endorsement key from the TCG EK Credential Profile's
 * high-range template, named with SHA-384, or with rsa the RSA-2048 one
 * from the low-range template: the key the TPM's endorsement certificate
 * describes and the one a cloud provider reports.
 */
int tpm_ek_create(struct tpm *t, bool rsa, struct tpm_key *ek);

/*
 * TPM2_ActivateCredential: recover the credential an operator
 * protected for the key ak under the endorsement key ek.
 * -EKEYREJECTED when the TPM refuses it, as it does for a blob made
 * for another key or another TPM.
 */
int tpm_activate_credential(struct tpm *t,
			    const struct tpm_key *ak,
			    const struct tpm_key *ek,
			    const __u8 *blob, size_t blob_len,
			    const __u8 *secret, size_t secret_len,
			    __u8 *out, size_t cap, size_t *out_len);
void tpm_key_flush(struct tpm *t, struct tpm_key *key);
int tpm_quote(struct tpm *t, const struct tpm_key *ak,
	      const __u8 *nonce, size_t nonce_len, __u32 pcr_mask,
	      struct tpm_attestation *out);
int tpm_nv_certify(struct tpm *t,
		   const struct tpm_key *ak, __u32 index,
		   const __u8 *nonce, size_t nonce_len,
		   struct tpm_attestation *out);

/*
 * The endorsement key certificate from its TCG NV index, the P-384 one
 * at 0x01C00016 first, else the RSA one; *rsa tells which key it
 * describes. -ENOENT if none.
 */
int tpm_ek_certificate(struct tpm *t, __u8 *out, size_t cap, size_t *len,
		       bool *rsa);

#endif /* SHIRUDO_TPM_H */

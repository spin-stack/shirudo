// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "tpm_internal.h"

#include <shirudo/byteorder.h>
#include <shirudo/string.h>

#include "attest.h"
#include "chain.h"
#include "crypto.h"
#include "eventlog.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "malloc.h"
#include "paths.h"
#include "tpm-session.h"

#define TEST_INDEX 0x01818E02u
#define NVPCR_INDEX 0x01818E04u
#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
		goto out; \
	} \
} while (0)

static struct identity identity;
static int identity_error;

int __wrap_identity_read(struct identity *out)
{
	*out = identity;
	return identity_error;
}

enum fault_mode {
	CAPTURE,
	REPLAY,
	FORGE,
	CORRUPT,
	CORRUPT_HMAC,
	REDEFINE,
};

enum replacement_write {
	WRITE_NONE,
	WRITE_PASSWORD,
	WRITE_NVPCR,
};

/* An index to put in place of another, and how it is written first. */
struct replacement {
	TPM2B_NV_PUBLIC pub;
	enum replacement_write write;
};

/* A test NvPCR's branches: anyone writes it first, as systemd does. */
static __u8 nvpcr_authorize[TPM_DIGEST_LEN], nvpcr_written[TPM_DIGEST_LEN];

static struct {
	TSS2_TCTI_TRANSMIT_FCN transmit;
	TSS2_TCTI_RECEIVE_FCN receive;
	TSS2_TCTI_CONTEXT *context;
	struct tpm *tpm;
	__u8 response[4096];
	size_t response_len;
	enum fault_mode mode;
	__u32 command;
	struct replacement replacement;
	bool redefine;
	__u32 transmitted;
	__u32 sent;
	bool selected;
	bool hit;
} proxy;

/*
 * NV_Extend replies have no parameters. Unsalted policy sessions may
 * omit the response HMAC; older libtpms versions still emit one.
 */
static TSS2_RC forge_success(const __u8 *command, size_t size)
{
	__u8 input[97], header[8], empty = 0;
	__u16 hmac_len;

	if (size < 62 || get_be16(command + 26) != TPM_DIGEST_LEN ||
	    proxy.response_len < 51 ||
	    get_be16(proxy.response + 14) != TPM_DIGEST_LEN)
		return TSS2_TCTI_RC_BAD_VALUE;
	hmac_len = get_be16(proxy.response + 49);
	if ((hmac_len && hmac_len != TPM_DIGEST_LEN) ||
	    proxy.response_len != 51u + hmac_len)
		return TSS2_TCTI_RC_BAD_VALUE;
	if (!hmac_len)
		return TSS2_RC_SUCCESS;
	memcpy(header, proxy.response + 6, 4);
	memcpy(header + 4, command + 6, 4);
	if (sha256_buffer(header, sizeof(header), input))
		return TSS2_TCTI_RC_GENERAL_FAILURE;
	memcpy(input + 32, proxy.response + 16, 32);
	memcpy(input + 64, command + 28, 32);
	input[96] = proxy.response[48];
	if (hmac_sha256(&empty, 0, input, sizeof(input), proxy.response + 51))
		return TSS2_TCTI_RC_GENERAL_FAILURE;
	return TSS2_RC_SUCCESS;
}

static int forge_reply_cases(void)
{
	__u8 command[97] = {};
	int ret = 1;

	put_be16(command + 26, TPM_DIGEST_LEN);
	put_be16(proxy.response + 14, TPM_DIGEST_LEN);
	proxy.response_len = 51;
	CHECK(forge_success(command, sizeof(command)) == TSS2_RC_SUCCESS);
	proxy.response_len = 83;
	CHECK(forge_success(command, sizeof(command)) == TSS2_TCTI_RC_BAD_VALUE);
	put_be16(proxy.response + 49, TPM_DIGEST_LEN);
	CHECK(forge_success(command, sizeof(command)) == TSS2_RC_SUCCESS);
	proxy.response_len--;
	CHECK(forge_success(command, sizeof(command)) == TSS2_TCTI_RC_BAD_VALUE);
	put_be16(proxy.response + 49, TPM_DIGEST_LEN - 1);
	CHECK(forge_success(command, sizeof(command)) == TSS2_TCTI_RC_BAD_VALUE);
	ret = 0;
out:
	memzero_explicit(&proxy, sizeof(proxy));
	return ret;
}

static int redefine_behind(struct tpm *t,
			   const struct replacement *replacement);
static TSS2_RC transmit(TSS2_TCTI_CONTEXT *context, size_t size,
			const __u8 *command);
static TSS2_RC receive(TSS2_TCTI_CONTEXT *context, size_t *size,
		       __u8 *response, __s32 timeout);

/*
 * Replace the index before the selected command reaches the TPM, with
 * the TCTI's own functions in place for the commands that replace it.
 */
static TSS2_RC redefine_first(TSS2_TCTI_CONTEXT *context)
{
	int err;

	proxy.redefine = false;
	TSS2_TCTI_TRANSMIT(context) = proxy.transmit;
	TSS2_TCTI_RECEIVE(context) = proxy.receive;
	err = redefine_behind(proxy.tpm, &proxy.replacement);
	TSS2_TCTI_TRANSMIT(context) = transmit;
	TSS2_TCTI_RECEIVE(context) = receive;
	return err ? TSS2_TCTI_RC_GENERAL_FAILURE : TSS2_RC_SUCCESS;
}

static TSS2_RC transmit(TSS2_TCTI_CONTEXT *context, size_t size,
			const __u8 *command)
{
	TSS2_RC ret;
	__u32 code;

	if (size < 10)
		return TSS2_TCTI_RC_BAD_VALUE;
	code = ((__u32)command[6] << 24) | ((__u32)command[7] << 16) |
	       ((__u32)command[8] << 8) | command[9];
	proxy.sent++;
	proxy.selected = code == proxy.command;
	proxy.transmitted += proxy.selected;
	if (proxy.selected && proxy.mode == FORGE)
		return forge_success(command, size);
	if (proxy.selected && proxy.mode == REPLAY)
		return TSS2_RC_SUCCESS;
	if (proxy.selected && proxy.mode == REDEFINE && proxy.redefine) {
		ret = redefine_first(context);
		if (ret)
			return ret;
	}
	return proxy.transmit(context, size, command);
}

static TSS2_RC receive(TSS2_TCTI_CONTEXT *context, size_t *size,
		       __u8 *response, __s32 timeout)
{
	TSS2_RC ret;

	if (proxy.selected && (proxy.mode == REPLAY || proxy.mode == FORGE)) {
		if (!proxy.response_len)
			return TSS2_TCTI_RC_BAD_VALUE;
		if (response) {
			if (*size < proxy.response_len)
				return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
			memcpy(response, proxy.response, proxy.response_len);
			proxy.hit = true;
		}
		*size = proxy.response_len;
		return TSS2_RC_SUCCESS;
	}
	ret = proxy.receive(context, size, response, timeout);
	if (ret || !response || !proxy.selected)
		return ret;
	if (*size < 10 || *size > sizeof(proxy.response))
		return TSS2_TCTI_RC_BAD_VALUE;
	proxy.hit = true;
	if (proxy.mode == CAPTURE || proxy.mode == REDEFINE) {
		if (!proxy.response_len) {
			memcpy(proxy.response, response, *size);
			proxy.response_len = *size;
		}
	} else if (*size < 17) {
		return TSS2_TCTI_RC_BAD_VALUE;
	} else if (proxy.mode == CORRUPT_HMAC) {
		if (get_be16(response) == TPM2_ST_SESSIONS)
			response[*size - 1] ^= 1;
	} else {
		response[16] ^= 1;
	}
	return TSS2_RC_SUCCESS;
}

static void intercept(struct tpm *t, __u32 command, enum fault_mode mode)
{
	proxy.context = t->tcti;
	proxy.tpm = t;
	proxy.transmit = TSS2_TCTI_TRANSMIT(t->tcti);
	proxy.receive = TSS2_TCTI_RECEIVE(t->tcti);
	proxy.command = command;
	proxy.mode = mode;
	proxy.sent = 0;
	proxy.selected = false;
	proxy.hit = false;
	proxy.transmitted = 0;
	if (mode == CAPTURE || mode == REDEFINE)
		proxy.response_len = 0;
	TSS2_TCTI_TRANSMIT(t->tcti) = transmit;
	TSS2_TCTI_RECEIVE(t->tcti) = receive;
}

static void restore(void)
{
	if (!proxy.context)
		return;
	TSS2_TCTI_TRANSMIT(proxy.context) = proxy.transmit;
	TSS2_TCTI_RECEIVE(proxy.context) = proxy.receive;
	proxy.context = NULL;
}

/* The response code of the first reply captured. */
static TSS2_RC captured_rc(void)
{
	return proxy.response_len >= 10 ? get_be32(proxy.response + 6) : 0;
}

/* A format-one response code, whichever handle or session it names. */
static bool rc_fmt1(TSS2_RC rc, TSS2_RC code)
{
	return (rc & TPM2_RC_FMT1) && (rc & 0xbf) == code;
}

static void replacement_public(struct replacement *r, __u32 index,
			       TPMA_NV attrs, const __u8 policy[32],
			       enum replacement_write write)
{
	memset(r, 0, sizeof(*r));
	r->pub.nvPublic.nvIndex = index;
	r->pub.nvPublic.nameAlg = TPM2_ALG_SHA256;
	r->pub.nvPublic.attributes = attrs;
	r->pub.nvPublic.dataSize = TPM_NV_DIGEST_LEN;
	if (policy) {
		r->pub.nvPublic.authPolicy.size = TPM_DIGEST_LEN;
		memcpy(r->pub.nvPublic.authPolicy.buffer, policy,
		       TPM_DIGEST_LEN);
	}
	r->write = write;
}

/* An index anyone reads and writes, written once. */
static void replacement_open(struct replacement *r, __u32 index)
{
	replacement_public(r, index, TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD |
			   TPMA_NV_NO_DA |
			   (TPM2_NT_EXTEND << TPMA_NV_TPM2_NT_SHIFT),
			   NULL, WRITE_PASSWORD);
}

static void replacement_nvpcr(struct replacement *r, TPMA_NV extra)
{
	__u8 policy[TPM_DIGEST_LEN];

	if (tpm_policy_or(nvpcr_authorize, nvpcr_written, policy))
		memset(policy, 0, sizeof(policy));
	replacement_public(r, NVPCR_INDEX, TPMA_NV_POLICYWRITE |
			   TPMA_NV_AUTHREAD | TPMA_NV_NO_DA | extra |
			   (TPM2_NT_EXTEND << TPMA_NV_TPM2_NT_SHIFT),
			   policy, WRITE_NVPCR);
}

static const __u8 replacement_event[TPM_DIGEST_LEN] = {
	[0 ... TPM_DIGEST_LEN - 1] = 0x5a,
};

static TSS2_RC nvpcr_first_write(ESYS_CONTEXT *esys, ESYS_TR nv,
				 TPM2B_MAX_NV_BUFFER *data)
{
	TPMT_SYM_DEF sym = { .algorithm = TPM2_ALG_NULL };
	TPML_DIGEST branches = { .count = 2 };
	ESYS_TR session = ESYS_TR_NONE;
	TSS2_RC ret;

	branches.digests[0].size = TPM_DIGEST_LEN;
	memcpy(branches.digests[0].buffer, nvpcr_authorize, TPM_DIGEST_LEN);
	branches.digests[1].size = TPM_DIGEST_LEN;
	memcpy(branches.digests[1].buffer, nvpcr_written, TPM_DIGEST_LEN);
	ret = Esys_StartAuthSession(esys, ESYS_TR_NONE, ESYS_TR_NONE,
				    ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
				    NULL, TPM2_SE_POLICY, &sym, TPM2_ALG_SHA256,
				    &session);
	if (!ret)
		ret = Esys_TRSess_SetAttributes(esys, session,
						TPMA_SESSION_CONTINUESESSION,
						0xff);
	if (!ret)
		ret = Esys_PolicyNvWritten(esys, session, ESYS_TR_NONE,
					   ESYS_TR_NONE, ESYS_TR_NONE, TPM2_NO);
	if (!ret)
		ret = Esys_PolicyOR(esys, session, ESYS_TR_NONE, ESYS_TR_NONE,
				    ESYS_TR_NONE, &branches);
	if (!ret)
		ret = Esys_NV_Extend(esys, nv, nv, session, ESYS_TR_NONE,
				     ESYS_TR_NONE, data);
	if (session != ESYS_TR_NONE)
		Esys_FlushContext(esys, session);
	return ret;
}

/*
 * Put replacement in place of its index, defined or not, and write it as
 * it says, through an ESYS context of its own on t's TCTI, so that t
 * keeps the old name.
 */
static int redefine_behind(struct tpm *t,
			   const struct replacement *replacement)
{
	TPM2B_MAX_NV_BUFFER data = { .size = TPM_NV_DIGEST_LEN };
	ESYS_TR nv = ESYS_TR_NONE, other = ESYS_TR_NONE;
	__u32 index = replacement->pub.nvPublic.nvIndex;
	ESYS_CONTEXT *esys = NULL;
	TPM2B_AUTH auth = {};
	TSS2_RC ret;

	memcpy(data.buffer, replacement_event, TPM_NV_DIGEST_LEN);
	if (Esys_Initialize(&esys, t->tcti, NULL))
		return -EIO;
	ret = Esys_TR_FromTPMPublic(esys, index, ESYS_TR_NONE, ESYS_TR_NONE,
				    ESYS_TR_NONE, &nv);
	if (!ret)
		ret = Esys_NV_UndefineSpace(esys, ESYS_TR_RH_OWNER, nv,
					    ESYS_TR_PASSWORD, ESYS_TR_NONE,
					    ESYS_TR_NONE);
	else if (rc_fmt1(ret, TPM2_RC_HANDLE))
		ret = TSS2_RC_SUCCESS;
	if (!ret)
		ret = Esys_NV_DefineSpace(esys, ESYS_TR_RH_OWNER,
					  ESYS_TR_PASSWORD, ESYS_TR_NONE,
					  ESYS_TR_NONE, &auth, &replacement->pub,
					  &other);
	if (!ret && replacement->write == WRITE_PASSWORD)
		ret = Esys_NV_Extend(esys, other, other, ESYS_TR_PASSWORD,
				     ESYS_TR_NONE, ESYS_TR_NONE, &data);
	else if (!ret && replacement->write == WRITE_NVPCR)
		ret = nvpcr_first_write(esys, other, &data);
	Esys_Finalize(&esys);
	return ret ? -EIO : 0;
}

/* The value of an extend index after its first write of replacement_event. */
static int replacement_value(__u8 out[TPM_DIGEST_LEN])
{
	__u8 input[2 * TPM_DIGEST_LEN] = {};

	memcpy(input + TPM_DIGEST_LEN, replacement_event, TPM_DIGEST_LEN);
	return sha256_buffer(input, sizeof(input), out);
}

static int activate(struct tpm *t, const struct tpm_key *ak)
{
	TPM2B_DIGEST credential = { .size = 32, .buffer = { 7 } };
	TPM2B_ENCRYPTED_SECRET *secret = NULL;
	TPM2B_ID_OBJECT *blob = NULL;
	struct tpm_key ek = {};
	TPM2B_NAME name = {};
	__u8 recovered[32];
	size_t length = 0;
	int ret = 1;

	CHECK(!tpm_ek_create(t, false, &ek));
	name.size = ak->name_len;
	memcpy(name.name, ak->name, name.size);
	CHECK(Esys_MakeCredential(t->esys, ek.handle, t->session, ESYS_TR_NONE,
				  ESYS_TR_NONE, &credential, &name, &blob,
				  &secret) == TSS2_RC_SUCCESS);
	CHECK(!tpm_activate_credential(t, ak, &ek, blob->credential, blob->size,
				       secret->secret, secret->size, recovered,
				       sizeof(recovered), &length));
	CHECK(length == credential.size &&
	      !memneq_explicit(recovered, credential.buffer, length));
	blob->credential[blob->size - 1] ^= 1;
	CHECK(tpm_activate_credential(t, ak, &ek, blob->credential, blob->size,
				      secret->secret, secret->size, recovered,
				      sizeof(recovered), &length) == -EKEYREJECTED);
	ret = 0;
out:
	memzero_explicit(recovered, sizeof(recovered));
	memzero_explicit(&credential, sizeof(credential));
	if (secret)
		memzero_explicit(secret, sizeof(*secret));
	Esys_Free(secret);
	Esys_Free(blob);
	tpm_key_flush(t, &ek);
	return ret;
}

/*
 * An open while t is held sends no TPM command and returns t, unless it
 * fails a first open's checks; t lasts until its last close.
 */
static int shared_open_cases(struct tpm *t)
{
	struct tpm *joined = NULL, *refused = NULL;
	int saved = enforcing;
	__u8 pcr[32];
	int ret = 1;

	intercept(t, 0, CAPTURE);
	CHECK(!tpm_open(&joined) && joined == t);
	CHECK(!proxy.sent);
	restore();
	enforcing = 1;
	identity.session_key_name[2] ^= 1;
	CHECK(tpm_open(&refused) == -EACCES && !refused);
	identity.session_key_name[2] ^= 1;
	tpm_close(joined);
	joined = NULL;
	CHECK(!tpm_pcr_read(t, 9, pcr));
	puts("an open joins the held connection, after the checks of a first one");
	ret = 0;
out:
	restore();
	enforcing = saved;
	tpm_close(joined);
	return ret;
}

/*
 * tpm_nv_extend() through the written branch, but in a policy session
 * without a salt, which shirudo never starts: the forged reply's negative
 * control.
 */
static int nv_extend_unsalted(struct tpm *t, const __u8 seed[32],
			      const __u8 public[TPM_NV_WRITER_BYTES],
			      const __u8 branch_written[32],
			      const __u8 branch_init[32], const __u8 event[32])
{
	struct tpm_writer_authorization authorization = {};
	TPMT_SYM_DEF sym = { .algorithm = TPM2_ALG_NULL };
	TPM2B_MAX_NV_BUFFER data = { .size = 32 };
	TPML_DIGEST branches = { .count = 2 };
	__u8 signature[TPM_NV_WRITER_SIG_BYTES];
	ESYS_TR session = ESYS_TR_NONE;
	ESYS_TR writer = ESYS_TR_NONE;
	struct tpm_nv_info info;
	ESYS_TR nv = ESYS_TR_NONE;
	__u8 policy[32];
	int ret = 1;

	branches.digests[0].size = 32;
	memcpy(branches.digests[0].buffer, branch_written, 32);
	branches.digests[1].size = 32;
	memcpy(branches.digests[1].buffer, branch_init, 32);
	memcpy(data.buffer, event, 32);
	CHECK(Esys_StartAuthSession(t->esys, ESYS_TR_NONE, ESYS_TR_NONE,
				    ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
				    NULL, TPM2_SE_POLICY, &sym, TPM2_ALG_SHA256,
				    &session) == TSS2_RC_SUCCESS);
	CHECK(Esys_TRSess_SetAttributes(t->esys, session,
					TPMA_SESSION_CONTINUESESSION,
					0xff) == TSS2_RC_SUCCESS);
	CHECK(Esys_PolicyNvWritten(t->esys, session, ESYS_TR_NONE, ESYS_TR_NONE,
				   ESYS_TR_NONE, TPM2_YES) == TSS2_RC_SUCCESS);
	CHECK(Esys_PolicyOR(t->esys, session, ESYS_TR_NONE, ESYS_TR_NONE,
			    ESYS_TR_NONE, &branches) == TSS2_RC_SUCCESS);
	CHECK(!tpm_nv_info(t, TEST_INDEX, &info) && info.name_len == TPM_NAME_LEN);
	CHECK(!tpm_writer_prepare(t, session, info.name, event, &authorization));
	CHECK(!tpm_writer_load(t, seed, public, &writer));
	CHECK(!tpm_writer_sign(t, writer, authorization.digest, signature));
	CHECK(tpm_writer_authorize(t, writer, session, &authorization,
				   signature) == TSS2_RC_SUCCESS);
	CHECK(!tpm_register_policy_final(branch_written, branch_init, public,
					 policy));
	CHECK(!tpm_policy_session_finish(t, session, policy));
	/*
	 * The handle may be the one t keeps for the index, which ESYS hands
	 * back here: closing it would free t's. Esys_Finalize() frees it.
	 */
	CHECK(Esys_TR_FromTPMPublic(t->esys, TEST_INDEX, ESYS_TR_NONE,
				    ESYS_TR_NONE, ESYS_TR_NONE,
				    &nv) == TSS2_RC_SUCCESS);
	CHECK(Esys_NV_Extend(t->esys, nv, nv, session, ESYS_TR_NONE,
			     ESYS_TR_NONE, &data) == TSS2_RC_SUCCESS);
	ret = 0;
out:
	if (writer != ESYS_TR_NONE)
		Esys_FlushContext(t->esys, writer);
	if (session != ESYS_TR_NONE)
		Esys_FlushContext(t->esys, session);
	return ret;
}

/*
 * attest_evidence_config() on the eventlog as it stands: its return, or
 * -EBADMSG when the evidence's eventlog does not begin with array.
 */
static int evidence_begins(const char *array)
{
	__u8 nonce[8] = { 3 };
	size_t len, cap;
	char *doc;
	int ret;

	ret = attest_evidence_config(nonce, sizeof(nonce), 1u << CHAIN_PCR,
				     NULL, NULL, &doc, &len, &cap);
	if (ret)
		return ret;
	ret = str_contains(doc, array) ? 0 : -EBADMSG;
	xfree(doc, cap);
	return ret;
}

/*
 * A log read only up to a line the reader refuses would leave evidence
 * with the records before that line alone, which says nothing about
 * what the register holds; attest has to fail instead. A boot without
 * an init record still gets evidence, with an empty eventlog.
 */
static int evidence_cases(const __u8 event[32])
{
	char init[1024];
	struct json_emit e = { .buf = init, .cap = sizeof(init) };
	int ret = 1;

	eventlog_record_open(&e, "init", event);
	json_obj_close(&e);
	CHECK(!e.err);
	CHECK(evidence_begins("\"eventlog\":[]") == 0);
	CHECK(!eventlog_append_to(eventlog_path(), init));
	CHECK(evidence_begins("\"eventlog\":[{\"schema\":1,") == 0);
	CHECK(!eventlog_append_to(eventlog_path(), "not a record"));
	CHECK(evidence_begins("\"eventlog\":[") == -EINVAL);
	puts("evidence carries this boot's records, and an unreadable log fails it");
	ret = 0;
out:
	return ret;
}

/*
 * The attestation key is on P-384 and signs with SHA-384, and the TPM
 * gives the same key each time. A quote by it is what the verifier
 * takes: a signature over SHA-384 and the SHA-384 of the PCR it selects.
 */
static int attestation_key_case(struct tpm *t)
{
	__u8 value[32], digest[CRYPTO_SHA384_LEN], nonce[32] = { 5 };
	struct tpm_key ak = {}, again = {};
	struct tpm_attestation quote;
	struct tpm_ecc_public pub;
	struct tpm_attest parsed;
	bool signer = false;
	int ret = 1;

	CHECK(!tpm_ak_create(t, &ak));
	CHECK(!tpm_ecc_public_parse(ak.public, ak.public_len, &pub));
	CHECK(pub.curve == TPM_ECC_NIST_P384 && pub.hash == TPM_ALG_SHA384);
	CHECK(!tpm_quote(t, &ak, nonce, sizeof(nonce), 1u << CHAIN_PCR,
			 &quote));
	CHECK(quote.signature_len == TPM_ECDSA_SIGNATURE_LEN);
	CHECK(get_be16(quote.signature + 2) == TPM_ALG_SHA384);
	CHECK(!tpm_attest_verify(quote.attest, quote.attest_len,
				 quote.signature, quote.signature_len,
				 pub.x, pub.y));
	CHECK(!tpm_attest_parse(quote.attest, quote.attest_len, &parsed));
	CHECK(!tpm_attest_signer(&parsed, ak.name, &signer) && signer);
	CHECK(!tpm_pcr_read(t, CHAIN_PCR, value));
	CHECK(!sha384_buffer(value, sizeof(value), digest));
	CHECK(!memcmp(parsed.pcr_digest, digest, sizeof(digest)));
	CHECK(!tpm_ak_create(t, &again));
	CHECK(again.public_len == ak.public_len &&
	      !memcmp(again.public, ak.public, ak.public_len));
	ret = 0;
out:
	tpm_key_flush(t, &ak);
	tpm_key_flush(t, &again);
	return ret;
}

/*
 * Puts the TPM in dictionary-attack lockout, and checks that it refuses
 * a key without noDA: the lockout is real.
 */
static int lockout(struct tpm *t)
{
	TPM2B_PUBLIC in_pub = { .publicArea = {
		.type = TPM2_ALG_KEYEDHASH,
		.nameAlg = TPM2_ALG_SHA256,
		.objectAttributes = TPMA_OBJECT_FIXEDTPM |
				    TPMA_OBJECT_FIXEDPARENT |
				    TPMA_OBJECT_SENSITIVEDATAORIGIN |
				    TPMA_OBJECT_USERWITHAUTH |
				    TPMA_OBJECT_SIGN_ENCRYPT,
		.parameters.keyedHashDetail.scheme = {
			.scheme = TPM2_ALG_HMAC,
			.details.hmac.hashAlg = TPM2_ALG_SHA256,
		},
	} };
	TPM2B_SENSITIVE_CREATE sensitive = {};
	TPML_PCR_SELECTION pcrs = {};
	TPM2B_MAX_BUFFER data = {};
	TPM2B_DIGEST *mac = NULL;
	TPM2B_DATA outside = {};
	ESYS_TR key = ESYS_TR_NONE;
	int ret = 1;

	CHECK(Esys_DictionaryAttackParameters(t->esys, ESYS_TR_RH_LOCKOUT,
					      ESYS_TR_PASSWORD, ESYS_TR_NONE,
					      ESYS_TR_NONE, 0, 1000, 1000) ==
	      TSS2_RC_SUCCESS);
	CHECK(Esys_CreatePrimary(t->esys, ESYS_TR_RH_NULL, ESYS_TR_PASSWORD,
				 ESYS_TR_NONE, ESYS_TR_NONE, &sensitive,
				 &in_pub, &outside, &pcrs, &key, NULL, NULL,
				 NULL, NULL) == TSS2_RC_SUCCESS);
	CHECK(Esys_HMAC(t->esys, key, ESYS_TR_PASSWORD, ESYS_TR_NONE,
			ESYS_TR_NONE, &data, TPM2_ALG_NULL, &mac) ==
	      TPM2_RC_LOCKOUT);
	ret = 0;
out:
	Esys_Free(mac);
	if (key != ESYS_TR_NONE)
		Esys_FlushContext(t->esys, key);
	return ret;
}

/*
 * attest verify passes the key and signature checks of the evidence
 * attest collects from this TPM, and fails them once a signature is
 * another's.
 */
static int evidence_verifies(void)
{
	static const char * const passed[] = {
		"  OK    attestation key: restricted, fixed to this TPM\n",
		"  OK    quote: ECDSA signature by the attestation key\n",
		"  OK    quote: PCR digest matches the listed values\n",
		"  OK    register: ECDSA signature by the attestation key\n",
	};
	static char report[ATTEST_REPORT_MAX];
	__u8 nonce[16] = { 6 };
	struct attest_expect expect = {
		.nonce		= nonce,
		.nonce_len	= sizeof(nonce),
	};
	char *doc = NULL, *sig;
	size_t len, cap, i;
	int ret = 1;

	CHECK(!attest_evidence_config(nonce, sizeof(nonce), 1u << CHAIN_PCR,
				      NULL, NULL, &doc, &len, &cap));
	attest_verify(doc, len, &expect, report, sizeof(report));
	for (i = 0; i < ARRAY_SIZE(passed); i++) {
		if (!str_contains(report, passed[i])) {
			fputs(report, stderr);
			CHECK(!"a key or signature check failed");
		}
	}
	sig = span_find(doc, len, "\"signature\":\"");
	CHECK(sig);
	sig += strlen("\"signature\":\"") + 20;
	*sig = *sig == '0' ? '1' : '0';
	attest_verify(doc, len, &expect, report, sizeof(report));
	CHECK(!str_contains(report, passed[1]) ||
	      !str_contains(report, passed[3]));
	ret = 0;
out:
	xfree(doc, cap);
	return ret;
}

/* What attest prints for this TPM, at dir/name, over a nonce of 6s. */
static int evidence_write(const char *dir, const char *name)
{
	char path[PATH_MAX];
	size_t len, cap;
	__u8 nonce[16];
	char *doc;
	int fd, ret;

	memset(nonce, 6, sizeof(nonce));
	if (strsprintf(path, sizeof(path), "%s/%s", dir, name) < 0)
		return -ENAMETOOLONG;
	ret = attest_evidence_config(nonce, sizeof(nonce), 1u << CHAIN_PCR,
				     NULL, NULL, &doc, &len, &cap);
	if (ret)
		return ret;
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	ret = fd < 0 ? -errno : write_complete(fd, doc, len);
	if (fd >= 0)
		close(fd);
	xfree(doc, cap);
	return ret;
}

/* Evidence from before the records index's first extension and after it. */
static int records_evidence(const char *dir, const __u8 event[32])
{
	struct tpm *t = NULL;
	int ret = 1;

	CHECK(!tpm_open(&t));
	CHECK(!tpm_records_define(t, NULL, 0));
	tpm_close(t);
	t = NULL;
	CHECK(!evidence_write(dir, "defined.json"));
	CHECK(!tpm_open(&t));
	CHECK(!tpm_records_extend(t, event));
	tpm_close(t);
	t = NULL;
	CHECK(!evidence_write(dir, "written.json"));
	ret = 0;
out:
	if (t)
		tpm_close(t);
	return ret;
}

/* A file that holds doc, for a reader that takes a path. */
static int file_of(const char *doc, size_t len, char path[64])
{
	int fd = memfd_create("challenge", MFD_CLOEXEC);

	if (fd < 0)
		return -1;
	if (write_complete(fd, doc, len) ||
	    strsprintf(path, 64, "/proc/self/fd/%d", fd) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/*
 * The evidence attest collects carries the endorsement key on P-384,
 * which attest challenge takes with --require-p384-ek too. attest
 * answers the challenge with its credential. The same challenge under
 * the name of another endorsement key still holds a blob the TPM would
 * take, so that it is refused shows the name was compared.
 */
static int credential_comes_back(void)
{
	struct attest_challenge_policy pol = {
		.trust_presented = true,
		.require_p384_ek = true,
	};
	char *doc = NULL, *made = NULL, *answer = NULL;
	char hex[2 * TPM_CREDENTIAL_LEN + 1], path[64];
	size_t len, cap = 0, made_len, made_cap = 0;
	static char report[ATTEST_REPORT_MAX];
	__u8 credential[TPM_CREDENTIAL_LEN];
	struct attest_challenge challenge;
	size_t answer_len, answer_cap = 0;
	__u8 nonce[16] = { 8 };
	int fd = -1, ret = 1;

	CHECK(!attest_evidence_config(nonce, sizeof(nonce), 1u << CHAIN_PCR,
				      NULL, NULL, &doc, &len, &cap));
	CHECK(!attest_challenge_make(doc, len, &pol, credential, &made,
				     &made_len, &made_cap, report,
				     sizeof(report)));
	CHECK(str_contains(report, "  OK    endorsement key: on P-384\n"));
	fd = file_of(made, made_len, path);
	CHECK(fd >= 0);
	CHECK(!attest_challenge_read(path, &challenge));
	CHECK(!challenge.ek_rsa && challenge.ek_name_len == TPM_EK_NAME_LEN);
	CHECK(!attest_evidence_config(nonce, sizeof(nonce), 1u << CHAIN_PCR,
				      &challenge, NULL, &answer, &answer_len,
				      &answer_cap));
	hex_encode(credential, sizeof(credential), hex);
	CHECK(str_contains(answer, hex));
	xfree(answer, answer_cap);
	answer = NULL;
	answer_cap = 0;
	challenge.ek_name[challenge.ek_name_len - 1] ^= 1;
	CHECK(attest_evidence_config(nonce, sizeof(nonce), 1u << CHAIN_PCR,
				     &challenge, NULL, &answer, &answer_len,
				     &answer_cap) == -EKEYREJECTED);
	ret = 0;
out:
	if (fd >= 0)
		close(fd);
	memzero_explicit(credential, sizeof(credential));
	memzero_explicit(hex, sizeof(hex));
	xfree(answer, answer_cap);
	xfree(made, made_cap);
	xfree(doc, cap);
	return ret;
}

int main(int argc, char **argv)
{
	__u8 branch_written[32], branch_init[32], policy[32], values[64];
	__u8 public[TPM_NV_WRITER_BYTES], seed[32] = { 1 };
	__u8 before[32], after[32], event[32] = { 2 };
	struct tpm *t = NULL, *other = NULL;
	struct tpm_attestation attestation;
	__u8 expected[32], old_name[TPM_NAME_LEN], zero[32] = {};
	__u8 unwritten[TPM_NAME_LEN], written[TPM_NAME_LEN];
	__u8 register_unwritten[TPM_NAME_LEN];
	struct replacement replacement;
	bool register_defined = false;
	bool nvpcr_defined = false;
	TSS2_RC rc;
	struct tpm_nv_info info;
	const char *log_setting;
	__u8 ak_name[TPM_NAME_LEN];
	struct tpm_key ak = {};
	__u32 reset, restart;
	bool defined = false;
	int ret = 1;

	CHECK(argc == 2 || (argc == 3 && !strcmp(argv[1], "keys")));
	CHECK(!forge_reply_cases());
	CHECK(!setenv("TSS2_LOG", "all+TRACE", 1));
	CHECK(!setenv("TSS2_LOGFILE", "stdout", 1));
	CHECK(!tpm_open(&t));
	log_setting = getenv("TSS2_LOG");
	CHECK(log_setting && !strcmp(log_setting, "all+none"));
	CHECK(!getenv("TSS2_LOGFILE"));
	tpm_session_key_name(t, identity.session_key_name);
	CHECK(identity.session_key_name[1] == TPM2_ALG_SHA256);
	CHECK(!shared_open_cases(t));
	tpm_close(t);
	t = NULL;
	enforcing = 1;
	CHECK(!setenv("TSS2_LOG", "all+TRACE", 1));
	CHECK(!setenv("TSS2_LOGFILE", "stdout", 1));
	CHECK(!tpm_open(&t));
	log_setting = getenv("TSS2_LOG");
	CHECK(log_setting && !strcmp(log_setting, "all+none"));
	CHECK(!getenv("TSS2_LOGFILE"));
	CHECK(!tpm_boot_identity(t, &reset, &restart));
	CHECK(!tpm_pcr_read(t, 9, values));
	CHECK(!tpm_pcr_read(t, 11, values + 32));
	CHECK(!tpm_ak_create(t, &ak));
	CHECK(!tpm_ak_name(t, ak_name));
	CHECK(ak.name_len == sizeof(ak_name) &&
	      !memcmp(ak.name, ak_name, sizeof(ak_name)));
	CHECK(!tpm_quote(t, &ak, event, sizeof(event), 1u << 9, &attestation));
	CHECK(!activate(t, &ak));
	tpm_key_flush(t, &ak);
	CHECK(!tpm_writer_create(t, seed, public));
	CHECK(!tpm_nv_set_writer(t, seed, public));
	CHECK(!tpm_register_policy(CHAIN_PCR_MASK, values, 2, public,
				   branch_written, branch_init, policy));
	CHECK(!tpm_nv_name(TEST_INDEX, TPM_REGISTER_ATTRS, policy,
			   TPM_NV_DIGEST_LEN, unwritten));
	CHECK(!tpm_nv_name(TEST_INDEX, TPM_REGISTER_ATTRS | TPM_NV_WRITTEN,
			   policy, TPM_NV_DIGEST_LEN, written));
	CHECK(!tpm_nv_name(NV_INDEX, TPM_REGISTER_ATTRS, policy,
			   TPM_NV_DIGEST_LEN, register_unwritten));
	CHECK(!tpm_nv_info(t, TEST_INDEX, &info) && !info.defined);
	CHECK(!tpm_nv_define(t, TEST_INDEX, policy, NULL, 0));
	defined = true;
	CHECK(!tpm_nv_extend_first(t, TEST_INDEX, unwritten, CHAIN_PCR_MASK,
				   branch_written, branch_init, event));
	CHECK(!tpm_nv_read(t, TEST_INDEX, before));
	CHECK(!tpm_ak_create(t, &ak));
	CHECK(!tpm_nv_certify(t, &ak, TEST_INDEX, event, sizeof(event), &attestation));
	tpm_key_flush(t, &ak);
	puts("authenticated TPM reads, writes, quote and certification succeeded");
	CHECK(tpm_nv_read(t, 0, after) == -EINVAL);
	CHECK(tpm_nv_info(t, 0x81000001u, &info) == -EINVAL);
	CHECK(!tpm_policy_nv_written(zero, false, nvpcr_authorize));
	CHECK(!tpm_policy_nv_written(zero, true, nvpcr_written));
	CHECK(!replacement_value(expected));

	if (!strcmp(argv[1], "nv-extend") || !strcmp(argv[1], "nv-replay") ||
	    !strcmp(argv[1], "unsalted-control")) {
		bool unsalted = !strcmp(argv[1], "unsalted-control");
		bool replay = !strcmp(argv[1], "nv-replay");

		intercept(t, TPM2_CC_NV_Extend, CAPTURE);
		if (unsalted)
			CHECK(!nv_extend_unsalted(t, seed, public, branch_written,
						  branch_init, event));
		else
			CHECK(!tpm_nv_extend(t, TEST_INDEX, written, branch_written,
					     branch_init, event));
		CHECK(proxy.hit);
		restore();
		CHECK(!tpm_nv_read(t, TEST_INDEX, before));
		intercept(t, TPM2_CC_NV_Extend, replay ? REPLAY : FORGE);
		if (unsalted)
			CHECK(!nv_extend_unsalted(t, seed, public, branch_written,
						  branch_init, event));
		else
			CHECK(tpm_nv_extend(t, TEST_INDEX, written, branch_written,
					    branch_init, event) < 0);
		CHECK(proxy.hit);
		restore();
		tpm_close(t);
		t = NULL;
		CHECK(!tpm_open(&t));
		CHECK(!tpm_nv_read(t, TEST_INDEX, after) && !memcmp(before, after, 32));
		puts(unsalted ? "negative control: unsalted session accepted suppressed NV_Extend" :
		     "suppressed NV_Extend with forged or replayed success rejected; register unchanged");
	} else if (!strcmp(argv[1], "nv-stale-read")) {
		replacement_open(&replacement, TEST_INDEX);
		CHECK(!redefine_behind(t, &replacement));
		intercept(t, TPM2_CC_NV_Read, CAPTURE);
		CHECK(tpm_nv_read(t, TEST_INDEX, after) == -EIO);
		rc = captured_rc();
		restore();
		CHECK(rc_fmt1(rc, TPM2_RC_BAD_AUTH));
		CHECK(!tpm_nv_read(t, TEST_INDEX, after) &&
		      !memcmp(after, expected, 32));
		puts("NV_Read through a kept handle of a redefined index: "
		     "TPM_RC_BAD_AUTH; the next read resolves the index again");
	} else if (!strcmp(argv[1], "nv-stale-info")) {
		CHECK(!tpm_nv_info(t, TEST_INDEX, &info) &&
		      info.name_len == TPM_NAME_LEN);
		memcpy(old_name, info.name, TPM_NAME_LEN);
		replacement_open(&replacement, TEST_INDEX);
		CHECK(!redefine_behind(t, &replacement));
		intercept(t, TPM2_CC_NV_ReadPublic, CAPTURE);
		CHECK(!tpm_nv_info(t, TEST_INDEX, &info));
		rc = captured_rc();
		restore();
		CHECK(rc_fmt1(rc, TPM2_RC_BAD_AUTH));
		CHECK(info.defined && info.written &&
		      (info.attrs & TPMA_NV_AUTHWRITE) &&
		      info.name_len == TPM_NAME_LEN &&
		      memcmp(info.name, old_name, TPM_NAME_LEN));
		intercept(t, TPM2_CC_NV_ReadPublic, REPLAY);
		put_be16(proxy.response, TPM2_ST_NO_SESSIONS);
		put_be32(proxy.response + 2, 10);
		put_be32(proxy.response + 6, TPM2_RC_FAILURE);
		proxy.response_len = 10;
		CHECK(tpm_nv_info(t, TEST_INDEX, &info) == -EIO);
		CHECK(proxy.transmitted == 1);
		restore();
		CHECK(!tpm_nv_info(t, TEST_INDEX, &info));
		/* Last: ESYS refuses every command after a forged reply. */
		intercept(t, TPM2_CC_NV_ReadPublic, CORRUPT_HMAC);
		CHECK(tpm_nv_info(t, TEST_INDEX, &info) == -EIO);
		CHECK(proxy.hit && proxy.transmitted == 1);
		restore();
		puts("NV_ReadPublic through a kept handle of a redefined index: "
		     "TPM_RC_BAD_AUTH; tpm_nv_info() resolves it again and "
		     "returns the new index, and not after any other failure");
	} else if (!strcmp(argv[1], "nv-stale-certify")) {
		replacement_open(&replacement, TEST_INDEX);
		CHECK(!redefine_behind(t, &replacement));
		CHECK(!tpm_ak_create(t, &ak));
		intercept(t, TPM2_CC_NV_Certify, CAPTURE);
		CHECK(tpm_nv_certify(t, &ak, TEST_INDEX, event, sizeof(event),
				     &attestation) == -EIO);
		rc = captured_rc();
		restore();
		CHECK(rc_fmt1(rc, TPM2_RC_BAD_AUTH) ||
		      rc_fmt1(rc, TPM2_RC_AUTH_FAIL));
		puts("NV_Certify through a kept handle of a redefined index: "
		     "the session HMAC fails");
	} else if (!strcmp(argv[1], "nv-stale-extend")) {
		replacement_public(&replacement, TEST_INDEX,
				   TPM_REGISTER_ATTRS | TPMA_NV_READ_STCLEAR,
				   policy, WRITE_NONE);
		intercept(t, TPM2_CC_NV_Extend, REDEFINE);
		proxy.replacement = replacement;
		proxy.redefine = true;
		CHECK(tpm_nv_extend(t, TEST_INDEX, written, branch_written,
				    branch_init, event) < 0);
		rc = captured_rc();
		restore();
		CHECK(rc_fmt1(rc, TPM2_RC_POLICY_FAIL));
		CHECK(!tpm_nv_info(t, TEST_INDEX, &info) && info.defined &&
		      (info.attrs & TPMA_NV_READ_STCLEAR) && !info.written);
		puts("register NV_Extend through a kept handle of an index "
		     "redefined before it: TPM_RC_POLICY_FAIL; nothing written");
	} else if (!strcmp(argv[1], "nv-stale-sign") ||
		   !strcmp(argv[1], "nv-unkept-sign")) {
		if (!strcmp(argv[1], "nv-unkept-sign")) {
			tpm_close(t);
			t = NULL;
			CHECK(!tpm_open(&t));
			CHECK(!tpm_nv_set_writer(t, seed, public));
		}
		replacement_public(&replacement, TEST_INDEX,
				   TPM_REGISTER_ATTRS | TPMA_NV_AUTHWRITE,
				   policy, WRITE_PASSWORD);
		CHECK(!redefine_behind(t, &replacement));
		intercept(t, TPM2_CC_NV_Extend, CAPTURE);
		CHECK(tpm_nv_extend(t, TEST_INDEX, written, branch_written,
				    branch_init, event) < 0);
		rc = captured_rc();
		restore();
		CHECK(rc_fmt1(rc, TPM2_RC_POLICY_FAIL));
		CHECK(!tpm_nv_read(t, TEST_INDEX, after) &&
		      !memcmp(after, expected, 32));
		puts("register NV_Extend signed for the checked name of an "
		     "index redefined under the same policy: "
		     "TPM_RC_POLICY_FAIL; the replacement keeps its value");
	} else if (!strcmp(argv[1], "nv-stale-nvpcr")) {
		replacement_nvpcr(&replacement, 0);
		CHECK(!redefine_behind(t, &replacement));
		nvpcr_defined = true;
		CHECK(!tpm_nvpcr_extend(t, NVPCR_INDEX, nvpcr_authorize, event));
		replacement_nvpcr(&replacement, TPMA_NV_READ_STCLEAR);
		intercept(t, TPM2_CC_NV_Extend, REDEFINE);
		proxy.replacement = replacement;
		proxy.redefine = true;
		CHECK(tpm_nvpcr_extend(t, NVPCR_INDEX, nvpcr_authorize,
				       event) < 0);
		rc = captured_rc();
		restore();
		CHECK(rc_fmt1(rc, TPM2_RC_BAD_AUTH));
		CHECK(!tpm_nv_read(t, NVPCR_INDEX, after) &&
		      !memcmp(after, expected, 32));
		puts("NvPCR NV_Extend through a kept handle of an index "
		     "redefined before it, under the same policy: "
		     "TPM_RC_BAD_AUTH; the replacement keeps its value");
	} else if (!strcmp(argv[1], "pcr-extend")) {
		intercept(t, TPM2_CC_PCR_Extend, CAPTURE);
		CHECK(!tpm_pcr_extend(t, 23, event) && proxy.hit);
		restore();
		CHECK(!tpm_pcr_read(t, 23, before));
		intercept(t, TPM2_CC_PCR_Extend, REPLAY);
		CHECK(tpm_pcr_extend(t, 23, event) < 0 && proxy.hit);
		restore();
		tpm_close(t);
		t = NULL;
		CHECK(!tpm_open(&t));
		CHECK(!tpm_pcr_read(t, 23, after) && !memcmp(before, after, 32));
		puts("suppressed PCR_Extend with replayed success rejected; PCR unchanged");
	} else if (!strcmp(argv[1], "nv-read") || !strcmp(argv[1], "pcr-read") ||
		   !strcmp(argv[1], "clock") || !strcmp(argv[1], "policy-digest")) {
		if (!strcmp(argv[1], "policy-digest")) {
			intercept(t, TPM2_CC_PolicyGetDigest, CORRUPT_HMAC);
			CHECK(tpm_nv_extend(t, TEST_INDEX, written, branch_written,
					    branch_init, event) < 0 && proxy.hit);
		} else if (!strcmp(argv[1], "nv-read")) {
			intercept(t, TPM2_CC_NV_Read, CORRUPT);
			CHECK(tpm_nv_read(t, TEST_INDEX, after) < 0 && proxy.hit);
		} else if (!strcmp(argv[1], "pcr-read")) {
			intercept(t, TPM2_CC_PCR_Read, CORRUPT);
			CHECK(tpm_pcr_read(t, 9, after) < 0 && proxy.hit);
		} else {
			intercept(t, TPM2_CC_ReadClock, CORRUPT);
			CHECK(tpm_boot_identity(t, &reset, &restart) < 0 && proxy.hit);
		}
		restore();
		tpm_close(t);
		t = NULL;
		CHECK(!tpm_open(&t));
		CHECK(!tpm_nv_read(t, TEST_INDEX, after) && !memcmp(before, after, 32));
		puts("forged readback rejected; live register unchanged");
	} else if (!strcmp(argv[1], "evidence")) {
		CHECK(!tpm_nv_define(t, NV_INDEX, policy, NULL, 0));
		register_defined = true;
		CHECK(!tpm_nv_extend_first(t, NV_INDEX, register_unwritten,
					   CHAIN_PCR_MASK, branch_written,
					   branch_init, event));
		tpm_close(t);
		t = NULL;
		CHECK(!evidence_cases(event));
	} else if (!strcmp(argv[1], "keys")) {
		CHECK(!attestation_key_case(t));
		CHECK(!tpm_nv_define(t, NV_INDEX, policy, NULL, 0));
		register_defined = true;
		CHECK(!tpm_nv_extend_first(t, NV_INDEX, register_unwritten,
					   CHAIN_PCR_MASK, branch_written,
					   branch_init, event));
		tpm_close(t);
		t = NULL;
		CHECK(!evidence_verifies());
		CHECK(argc == 2 || !records_evidence(argv[2], event));
		puts("the attestation key on P-384 signs with SHA-384, and attest verify takes its evidence");
	} else if (!strcmp(argv[1], "challenge")) {
		CHECK(!tpm_nv_define(t, NV_INDEX, policy, NULL, 0));
		register_defined = true;
		CHECK(!tpm_nv_extend_first(t, NV_INDEX, register_unwritten,
					   CHAIN_PCR_MASK, branch_written,
					   branch_init, event));
		tpm_close(t);
		t = NULL;
		CHECK(!credential_comes_back());
		puts("attest answers a challenge for its endorsement key, and none for another");
	} else if (!strcmp(argv[1], "lockout")) {
		CHECK(!tpm_nv_define(t, NV_INDEX, policy, NULL, 0));
		register_defined = true;
		CHECK(!tpm_nv_extend_first(t, NV_INDEX, register_unwritten,
					   CHAIN_PCR_MASK, branch_written,
					   branch_init, event));
		CHECK(!lockout(t));
		CHECK(!tpm_nv_extend(t, TEST_INDEX, written, branch_written,
				     branch_init, event));
		CHECK(!tpm_nv_read(t, TEST_INDEX, after) &&
		      memcmp(before, after, 32));
		tpm_close(t);
		t = NULL;
		CHECK(!evidence_verifies());
		CHECK(!credential_comes_back());
		puts("the NV writer and attest work while the TPM is in lockout");
	} else {
		CHECK(!strcmp(argv[1], "identity"));
		tpm_close(t);
		t = NULL;
		identity.session_key_name[2] ^= 1;
		CHECK(tpm_open(&other) == -EACCES && !other);
		identity.session_key_name[2] ^= 1;
		identity.session_key_name[1] = 0;
		CHECK(tpm_open(&other) == -EACCES && !other);
		identity.session_key_name[1] = TPM2_ALG_SHA256;
		identity_error = -ENOENT;
		CHECK(tpm_open(&other) == -ENOENT && !other);
		identity_error = 0;
		enforcing = -EIO;
		CHECK(tpm_open(&other) == -EIO && !other);
		enforcing = 1;
		puts("wrong, missing and unreadable session-key pins refused without fallback");
	}
	ret = 0;
out:
	restore();
	tpm_key_flush(t, &ak);
	tpm_close(t);
	tpm_close(other);
	enforcing = 1;
	identity_error = 0;
	identity.session_key_name[1] = TPM2_ALG_SHA256;
	if (defined) {
		t = NULL;
		if (tpm_open(&t) || tpm_nv_undefine(t, TEST_INDEX, NULL, 0) ||
		    (nvpcr_defined &&
		     tpm_nv_undefine(t, NVPCR_INDEX, NULL, 0)) ||
		    (register_defined &&
		     tpm_nv_undefine(t, NV_INDEX, NULL, 0)))
			ret = 1;
		tpm_close(t);
	}
	return ret;
}

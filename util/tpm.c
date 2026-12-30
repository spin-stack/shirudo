// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * libtss2 wrappers for the measurement register and attestation.
 */

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "tpm_internal.h"

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "config.h"
#include "image_config.h"
#include "identity.h"
#include "log.h"
#include "malloc.h"
#include "nv_writer.h"
#include "paths.h"

#define EK_CERT_NV_RSA		0x01C00002u
#define EK_CERT_NV_P384		0x01C00016u
#define NV_READ_CHUNK		512u
/* A TPML_DIGEST, and so a PCR_Read reply, holds eight digests. */
#define PCR_READ_MAX		ARRAY_SIZE(((TPML_DIGEST *)NULL)->digests)

/* Reads without an authorization handle require an audit session for HMACs. */
static int session_start(struct tpm *t, ESYS_TR salt, TPM2_SE type,
			 TPMI_ALG_HASH hash, ESYS_TR *session)
{
	TPMT_SYM_DEF sym = { .algorithm = TPM2_ALG_NULL };
	TPMA_SESSION attrs = TPMA_SESSION_CONTINUESESSION;
	TSS2_RC ret;

	if (type == TPM2_SE_HMAC)
		attrs |= TPMA_SESSION_AUDIT;
	ret = Esys_StartAuthSession(t->esys, salt, ESYS_TR_NONE,
				    ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
				    NULL, type, &sym, hash, session);
	if (ret == TSS2_RC_SUCCESS)
		ret = Esys_TRSess_SetAttributes(t->esys, *session, attrs, 0xff);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: start salted session: rc=0x%08x", (__u32)ret);
		if (*session != ESYS_TR_NONE) {
			Esys_FlushContext(t->esys, *session);
			*session = ESYS_TR_NONE;
		}
		return -EIO;
	}
	return 0;
}

static int session_key_create(struct tpm *t, struct tpm_key *key);

/*
 * The session key salts every session, and is loaded only while one
 * starts: the kernel's resource manager loads each object a connection
 * holds before every command and saves and flushes it after. Its
 * template recreates the same key, whose name must be expected if given.
 */
static int salt_key_create(struct tpm *t, const __u8 *expected,
			   struct tpm_key *salt)
{
	int ret;

	ret = session_key_create(t, salt);
	if (ret)
		return ret;
	if (salt->name_len == TPM_NAME_LEN &&
	    (!expected || !memcmp(salt->name, expected, TPM_NAME_LEN)))
		return 0;
	pr_err("tpm: not the TPM init bound (session key name differs)");
	tpm_key_flush(t, salt);
	return -EACCES;
}

static int frozen_session_key_name(__u8 out[TPM_NAME_LEN])
{
	struct identity id = {};
	int ret;

	ret = identity_read(&id);
	if (ret) {
		pr_err("tpm: frozen identity unreadable: %s", strerror(-ret));
		return ret;
	}
	if (id.session_key_name[0] || id.session_key_name[1] != TPM2_ALG_SHA256) {
		pr_err("tpm: no frozen session key; trusted reboot required");
		return -EACCES;
	}
	memcpy(out, id.session_key_name, TPM_NAME_LEN);
	return 0;
}

static int session_setup(struct tpm *t, const __u8 *frozen)
{
	struct tpm_key salt;
	int ret;

	ret = salt_key_create(t, frozen, &salt);
	if (ret)
		return ret;
	memcpy(t->session_key_name, salt.name, TPM_NAME_LEN);
	ret = session_start(t, salt.handle, TPM2_SE_HMAC, TPM2_ALG_SHA256,
			    &t->session);
	tpm_key_flush(t, &salt);
	return ret;
}

/*
 * Before an authenticated image is active, tests can select a software
 * TPM. Once active, require a device TCTI. The configured device path
 * still needs protection by the deployment.
 */
int tpm_tcti(char *buf, size_t size)
{
	struct config cfg __cleanup(config_clear) = {};
	const char *tcti;
	ssize_t n;

	tcti = image_config_active() ? NULL :
		getenv("SHIRUDO_TPM_TCTI");
	if ((!tcti || !*tcti) && config_load(&cfg) == 0 &&
	    cfg.tpm_tcti[0])
		tcti = cfg.tpm_tcti;
	if (!tcti || !*tcti)
		tcti = "device:/dev/tpmrm0";
	if (image_config_active() && !str_has_prefix(tcti, "device:"))
		return -EACCES;
	n = strscpy(buf, tcti, size);
	return n < 0 ? (int)n : 0;
}

/*
 * libtss2 writes with write(2) to a TPM behind a pipe or a socket, as a
 * software one is. When the other end is gone, that is a SIGPIPE, which
 * ends the process. Held over the call, it is an error the call returns.
 */
struct held_sigpipe {
	sigset_t	mask;
	bool		pending;
};

static void sigpipe_hold(struct held_sigpipe *h)
{
	sigset_t set;

	h->pending = !sigpending(&set) && sigismember(&set, SIGPIPE) == 1;
	sigemptyset(&set);
	sigaddset(&set, SIGPIPE);
	pthread_sigmask(SIG_BLOCK, &set, &h->mask);
}

/* Drop the signal the call raised, and leave one that waited before it. */
static void sigpipe_release(const struct held_sigpipe *h)
{
	const struct timespec now = {};
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGPIPE);
	if (!h->pending)
		sigtimedwait(&set, NULL, &now);
	pthread_sigmask(SIG_SETMASK, &h->mask, NULL);
}

static TSS2_RC tcti_initialize(const char *name, TSS2_TCTI_CONTEXT **tcti)
{
	struct held_sigpipe h;
	TSS2_RC ret;

	/* A cmd: TCTI writes nothing yet, and its command inherits the mask. */
	if (str_has_prefix(name, "cmd:"))
		return Tss2_TctiLdr_Initialize(name, tcti);
	sigpipe_hold(&h);
	ret = Tss2_TctiLdr_Initialize(name, tcti);
	sigpipe_release(&h);
	return ret;
}

static void tcti_finalize(TSS2_TCTI_CONTEXT **tcti)
{
	struct held_sigpipe h;

	sigpipe_hold(&h);
	Tss2_TctiLdr_Finalize(tcti);
	sigpipe_release(&h);
}

/* The loader's own transmit, the same for each TCTI it opens. */
static TSS2_TCTI_TRANSMIT_FCN loader_transmit;

static TSS2_RC tcti_transmit(TSS2_TCTI_CONTEXT *tcti, size_t size,
			     const __u8 *command)
{
	struct held_sigpipe h;
	TSS2_RC ret;

	sigpipe_hold(&h);
	ret = loader_transmit(tcti, size, command);
	sigpipe_release(&h);
	return ret;
}

/*
 * The connection every open of this process shares. One of its own would
 * cost another session key and session, and the resource manager's
 * context traffic around them.
 */
static struct {
	struct tpm	*tpm;
	size_t		users;
	char		tcti[TPM_TCTI_MAX];
} held;

static int join_tpm(const char *tcti, const __u8 *frozen, struct tpm **out)
{
	if (strcmp(tcti, held.tcti)) {
		pr_err("tpm: this process holds the TPM through %s, not %s",
		       held.tcti, tcti);
		return -EBUSY;
	}
	if (frozen && memcmp(held.tpm->session_key_name, frozen, TPM_NAME_LEN)) {
		pr_err("tpm: not the TPM init bound (session key name differs)");
		return -EACCES;
	}
	held.users++;
	*out = held.tpm;
	return 0;
}

/* libtss2 debug logs can expose session keys, even during bootstrap. */
static int open_tpm(struct tpm **out, bool quiet)
{
	__u8 frozen[TPM_NAME_LEN];
	char tcti[TPM_TCTI_MAX];
	int active, err;
	struct tpm *t;
	TSS2_RC ret;

	active = enforcement_active();
	if (active < 0) {
		pr_err("tpm: cannot determine enforcement state: %s", strerror(-active));
		return active;
	}
	if (setenv("TSS2_LOG", "all+none", 1) || unsetenv("TSS2_LOGFILE")) {
		err = -errno;
		pr_err("tpm: cannot disable library logging: %s", strerror(-err));
		return err;
	}

	err = tpm_tcti(tcti, sizeof(tcti));
	if (err) {
		if (!quiet && err == -EACCES)
			pr_err("tpm: authenticated runtime requires a device TCTI");
		else if (!quiet)
			pr_err("tpm: the TCTI is longer than %d bytes",
			       TPM_TCTI_MAX - 1);
		return err;
	}
	if (active) {
		err = frozen_session_key_name(frozen);
		if (err)
			return err;
	}
	if (held.tpm)
		return join_tpm(tcti, active ? frozen : NULL, out);

	t = xcalloc(1, sizeof(*t));
	if (!t)
		return -ENOMEM;
	t->session = ESYS_TR_NONE;
	ret = tcti_initialize(tcti, &t->tcti);
	if (ret != TSS2_RC_SUCCESS) {
		if (!quiet)
			pr_err("tpm: TctiLdr_Initialize(%s): rc=0x%08x", tcti,
			       (__u32)ret);
		xfree(t, sizeof(*t));
		return -EIO;
	}
	loader_transmit = TSS2_TCTI_TRANSMIT(t->tcti);
	TSS2_TCTI_TRANSMIT(t->tcti) = tcti_transmit;
	ret = Esys_Initialize(&t->esys, t->tcti, NULL);
	if (ret != TSS2_RC_SUCCESS) {
		if (!quiet)
			pr_err("tpm: Esys_Initialize: rc=0x%08x", (__u32)ret);
		tcti_finalize(&t->tcti);
		xfree(t, sizeof(*t));
		return -EIO;
	}
	err = session_setup(t, active ? frozen : NULL);
	if (err) {
		tpm_close(t);
		return err;
	}
	memcpy(held.tcti, tcti, sizeof(tcti));
	held.tpm = t;
	held.users = 1;
	*out = t;
	return 0;
}

int tpm_open(struct tpm **out)
{
	return open_tpm(out, false);
}

int tpm_open_quiet(struct tpm **out)
{
	return open_tpm(out, true);
}

void tpm_close(struct tpm *t)
{
	if (!t)
		return;
	if (t == held.tpm) {
		if (--held.users)
			return;
		held.tpm = NULL;
	}
	if (t->esys) {
		if (t->session != ESYS_TR_NONE)
			Esys_FlushContext(t->esys, t->session);
		Esys_Finalize(&t->esys);
	}
	if (t->tcti)
		tcti_finalize(&t->tcti);
	xfree(t, sizeof(*t));
}

void tpm_session_key_name(struct tpm *t, __u8 out[TPM_NAME_LEN])
{
	memcpy(out, t->session_key_name, TPM_NAME_LEN);
}

int tpm_nv_set_writer(struct tpm *t,
		      const __u8 seed[TPM_DIGEST_LEN],
		      const __u8 public[TPM_NV_WRITER_BYTES])
{
	if (!t || !seed || !public || !tpm_writer_public_set(public)) {
		pr_err("tpm: NV writer identity is required");
		return -EACCES;
	}
	memcpy(t->writer_seed, seed, sizeof(t->writer_seed));
	memcpy(t->writer_public, public, sizeof(t->writer_public));
	t->writer_set = true;
	return 0;
}

static bool rc_is(TSS2_RC ret, TSS2_RC code)
{
	if ((ret & 0xFFFF0000u) != 0)
		return false;	/* not a TPM-layer code */
	if (ret & TPM2_RC_FMT1)
		return (ret & 0x0BFu) == (code & 0x0BFu);
	return (ret & 0xFFFu) == code;
}

static bool rc_is_auth_failure(TSS2_RC ret)
{
	return rc_is(ret, TPM2_RC_BAD_AUTH) || rc_is(ret, TPM2_RC_AUTH_FAIL) ||
	       rc_is(ret, TPM2_RC_NV_AUTHORIZATION) ||
	       rc_is(ret, TPM2_RC_POLICY_FAIL);
}

static void pcr_selection(__u32 mask, TPML_PCR_SELECTION *sel)
{
	memset(sel, 0, sizeof(*sel));
	sel->count = 1;
	sel->pcrSelections[0].hash = TPM2_ALG_SHA256;
	sel->pcrSelections[0].sizeofSelect = TPM_PCR_SELECT_LEN;
	sel->pcrSelections[0].pcrSelect[0] = (__u8)mask;
	sel->pcrSelections[0].pcrSelect[1] = (__u8)(mask >> 8);
	sel->pcrSelections[0].pcrSelect[2] = (__u8)(mask >> 16);
}

static __u32 pcr_select_mask(const TPMS_PCR_SELECTION *sel)
{
	__u32 mask = 0, i;

	for (i = 0; i < sel->sizeofSelect && i < ARRAY_SIZE(sel->pcrSelect); i++)
		mask |= (__u32)sel->pcrSelect[i] << (8 * i);
	return mask;
}

static __u32 pcr_count(__u32 mask)
{
	__u32 count = 0;

	for (; mask; mask &= mask - 1)
		count++;
	return count;
}

static __u32 pcr_lowest(__u32 mask)
{
	__u32 i;

	for (i = 0; i < TPM_PCR_COUNT; i++) {
		if (mask & (1u << i))
			return i;
	}
	return TPM_PCR_COUNT;
}

/*
 * The lowest PCRs of mask, as many as a reply holds. A TPM that cuts a
 * longer request short clears the bits of the PCRs it leaves out, but
 * PCRRead() of ms-tpm-20-ref clears the whole selection it returns, the
 * PCRs it did return included, when the TPM implements more PCRs than
 * the 24 a selection of TPM_PCR_SELECT_LEN bytes names.
 */
static __u32 pcr_chunk(__u32 mask)
{
	__u32 rest = mask, n;

	for (n = 0; n < PCR_READ_MAX && rest; n++)
		rest &= rest - 1;
	return mask & ~rest;
}

/*
 * The TPM leaves out of its reply the PCRs that its SHA-256 bank does
 * not hold, clears their bits in the selection it returns and packs the
 * digests of the rest: digest n belongs to the n-th PCR of that
 * selection, not of the request. A reply with no SHA-256 selection
 * returns no PCR.
 */
static int pcr_reply_selection(__u32 mask, const TPML_PCR_SELECTION *got,
			       const TPML_DIGEST *values, __u32 *returned)
{
	__u32 selected = 0, i;

	if (got->count == 1 && got->pcrSelections[0].hash == TPM2_ALG_SHA256)
		selected = pcr_select_mask(&got->pcrSelections[0]);
	if (got->count > 1 || (selected & ~mask) ||
	    values->count != pcr_count(selected))
		goto malformed;
	for (i = 0; i < values->count; i++) {
		if (values->digests[i].size != TPM_DIGEST_LEN)
			goto malformed;
	}
	*returned = selected;
	return 0;
malformed:
	pr_err("tpm: PCR_Read(0x%06x) returned a malformed reply", mask);
	return -EPROTO;
}

static int pcr_read_command(struct tpm *t, __u32 mask,
			    __u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN],
			    __u32 *returned)
{
	TPML_PCR_SELECTION *got = NULL;
	TPML_DIGEST *values = NULL;
	TPML_PCR_SELECTION sel;
	UINT32 counter;
	__u32 rest, n;
	TSS2_RC ret;
	int err;

	pcr_selection(mask, &sel);
	ret = Esys_PCR_Read(t->esys, t->session, ESYS_TR_NONE, ESYS_TR_NONE,
			    &sel, &counter, &got, &values);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: PCR_Read(0x%06x): rc=0x%08x", mask, (__u32)ret);
		return -EIO;
	}
	err = pcr_reply_selection(mask, got, values, returned);
	if (err)
		goto out;
	for (rest = *returned, n = 0; rest; rest &= rest - 1, n++)
		memcpy(out[pcr_lowest(rest)], values->digests[n].buffer,
		       TPM_DIGEST_LEN);
out:
	Esys_Free(got);
	Esys_Free(values);
	return err;
}

int tpm_pcr_read_mask(struct tpm *t, __u32 mask,
		      __u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN])
{
	__u32 chunk, returned;
	int err;

	if (!mask || mask >> TPM_PCR_COUNT)
		return -EINVAL;
	while (mask) {
		chunk = pcr_chunk(mask);
		err = pcr_read_command(t, chunk, out, &returned);
		if (err)
			return err;
		/*
		 * A TPM fills a reply in ascending order, so one that returns
		 * none of the PCRs asked for lacks the lowest.
		 */
		if (!returned) {
			pr_err("tpm: PCR %u has no SHA-256 bank",
			       pcr_lowest(chunk));
			return -ENOENT;
		}
		mask &= ~returned;
	}
	return 0;
}

int tpm_pcr_read(struct tpm *t, __u32 pcr,
		 __u8 out[TPM_DIGEST_LEN])
{
	__u8 values[TPM_PCR_COUNT][TPM_DIGEST_LEN] = {};
	int ret;

	if (pcr >= TPM_PCR_COUNT)
		return -EINVAL;
	ret = tpm_pcr_read_mask(t, 1u << pcr, values);
	if (!ret)
		memcpy(out, values[pcr], TPM_DIGEST_LEN);
	return ret;
}

int tpm_pcr_extend(struct tpm *t, __u32 pcr,
		   const __u8 digest[32])
{
	TPML_DIGEST_VALUES dv = { .count = 1 };
	TSS2_RC ret;

	if (pcr >= 24)
		return -EINVAL;
	dv.digests[0].hashAlg = TPM2_ALG_SHA256;
	memcpy(dv.digests[0].digest.sha256, digest, 32);
	ret = Esys_PCR_Extend(t->esys, ESYS_TR_PCR0 + pcr, t->session,
			      ESYS_TR_NONE, ESYS_TR_NONE, &dv);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: PCR_Extend(%u): rc=0x%08x", pcr, (__u32)ret);
		return -EIO;
	}
	return 0;
}

int tpm_boot_identity(struct tpm *t, __u32 *reset,
		      __u32 *restart)
{
	TPMS_TIME_INFO *info = NULL;
	TSS2_RC ret;

	if (!t || !reset || !restart)
		return -EINVAL;
	ret = Esys_ReadClock(t->esys, t->session, ESYS_TR_NONE, ESYS_TR_NONE,
			     &info);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: ReadClock: rc=0x%08x", (__u32)ret);
		return -EIO;
	}
	*reset = info->clockInfo.resetCount;
	*restart = info->clockInfo.restartCount;
	Esys_Free(info);
	return 0;
}

int tpm_reset_count(struct tpm *t, __u32 *out)
{
	TPMS_TIME_INFO *info = NULL;
	TSS2_RC ret;

	ret = Esys_ReadClock(t->esys, t->session, ESYS_TR_NONE, ESYS_TR_NONE,
			     &info);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: ReadClock: rc=0x%08x", (__u32)ret);
		return -EIO;
	}
	*out = info->clockInfo.resetCount;
	Esys_Free(info);
	return 0;
}

static struct tpm_nv_held *nv_slot(struct tpm *t, __u32 index)
{
	return &t->nv[index % TPM_NV_HELD];
}

static void nv_keep(struct tpm *t, __u32 index, ESYS_TR handle)
{
	struct tpm_nv_held *slot = nv_slot(t, index);

	if (slot->index)
		Esys_TR_Close(t->esys, &slot->handle);
	slot->index = index;
	slot->handle = handle;
}

/* After a command on index failed, the next one resolves it again. */
static void nv_forget(struct tpm *t, __u32 index)
{
	struct tpm_nv_held *slot = nv_slot(t, index);

	if (slot->index != index)
		return;
	Esys_TR_Close(t->esys, &slot->handle);
	slot->index = 0;
}

static bool nv_index_valid(__u32 index)
{
	return index >> TPM2_HR_SHIFT == TPM2_HT_NV_INDEX;
}

static int nv_resolve(struct tpm *t, __u32 index)
{
	ESYS_TR nv;
	TSS2_RC ret;

	ret = Esys_TR_FromTPMPublic(t->esys, index, ESYS_TR_NONE, ESYS_TR_NONE,
				    ESYS_TR_NONE, &nv);
	if (rc_is(ret, TPM2_RC_HANDLE))
		return -ENOENT;		/* quiet: undefined is normal */
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: TR_FromTPMPublic(0x%08x): rc=0x%08x", index,
		       (__u32)ret);
		return -EIO;
	}
	nv_keep(t, index, nv);
	return 0;
}

/*
 * The handle a connection keeps for index, and the public area read in
 * the HMAC session. ESYS puts the name that read returned in the cpHash
 * of each later command on the handle, and updates it when this
 * connection writes the index. A command on an index whose name has
 * since changed fails its session HMAC, and a register extension the
 * cpHash the NV writer signed as well. This read fails the same way and
 * then looks the index up once more.
 */
static int nv_public(struct tpm *t, __u32 index, ESYS_TR *out,
		     TPM2B_NV_PUBLIC **pub, TPM2B_NAME **name)
{
	struct tpm_nv_held *slot = nv_slot(t, index);
	bool kept = slot->index == index;
	TSS2_RC ret;
	int err;

	if (!nv_index_valid(index))
		return -EINVAL;
	if (!kept) {
		err = nv_resolve(t, index);
		if (err)
			return err;
	}
	ret = Esys_NV_ReadPublic(t->esys, slot->handle, t->session,
				 ESYS_TR_NONE, ESYS_TR_NONE, pub, name);
	if (kept && rc_is_auth_failure(ret)) {
		nv_forget(t, index);
		err = nv_resolve(t, index);
		if (err)
			return err;
		ret = Esys_NV_ReadPublic(t->esys, slot->handle, t->session,
					 ESYS_TR_NONE, ESYS_TR_NONE, pub, name);
	}
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: NV_ReadPublic(0x%08x): rc=0x%08x", index,
		       (__u32)ret);
		nv_forget(t, index);
		return -EIO;
	}
	*out = slot->handle;
	return 0;
}

static int nv_handle(struct tpm *t, __u32 index, ESYS_TR *out)
{
	struct tpm_nv_held *slot = nv_slot(t, index);

	if (!nv_index_valid(index))
		return -EINVAL;
	if (slot->index != index)
		return nv_public(t, index, out, NULL, NULL);
	*out = slot->handle;
	return 0;
}

int tpm_nv_info(struct tpm *t, __u32 index,
		struct tpm_nv_info *info)
{
	TPM2B_NV_PUBLIC *pub = NULL;
	TPM2B_NAME *name = NULL;
	ESYS_TR nv;
	int err;

	memset(info, 0, sizeof(*info));
	err = nv_public(t, index, &nv, &pub, &name);
	if (err == -ENOENT)
		return 0;
	if (err)
		return err;
	info->defined = true;
	info->written = (pub->nvPublic.attributes & TPMA_NV_WRITTEN) != 0;
	info->attrs = pub->nvPublic.attributes;
	info->data_size = pub->nvPublic.dataSize;
	if (pub->nvPublic.authPolicy.size == 32)
		memcpy(info->policy, pub->nvPublic.authPolicy.buffer, 32);
	if (name->size <= sizeof(info->name)) {
		memcpy(info->name, name->name, name->size);
		info->name_len = name->size;
	}
	Esys_Free(pub);
	Esys_Free(name);
	return 0;
}

static int owner_auth_set(struct tpm *t, const void *auth, size_t len)
{
	TPM2B_AUTH owner = {};
	TSS2_RC ret;

	if (len > sizeof(owner.buffer))
		return -EINVAL;
	if (len) {
		memcpy(owner.buffer, auth, len);
		owner.size = (__u16)len;
	}
	ret = Esys_TR_SetAuth(t->esys, ESYS_TR_RH_OWNER, &owner);
	memzero_explicit(owner.buffer, sizeof(owner.buffer));
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: TR_SetAuth(owner): rc=0x%08x", (__u32)ret);
		return -EIO;
	}
	return 0;
}

static void owner_auth_clear(struct tpm *t)
{
	TPM2B_AUTH empty = {};

	Esys_TR_SetAuth(t->esys, ESYS_TR_RH_OWNER, &empty);
}

static int owner_auth_error(const char *op, __u32 index, TSS2_RC ret)
{
	if (rc_is_auth_failure(ret)) {
		pr_err("tpm: %s(0x%08x): owner-hierarchy authorization "
		       "failed (rc=0x%08x). This TPM has owner auth set; "
		       "supply it via tpm.owner_auth in %s (or "
		       "SHIRUDO_TPM_OWNER_AUTH), or clear the TPM owner "
		       "auth.", op, index, (__u32)ret, CONF_PATH);
		return -EACCES;
	}
	pr_err("tpm: %s(0x%08x): rc=0x%08x", op, index, (__u32)ret);
	return -EIO;
}

static int nv_define(struct tpm *t, __u32 index, __u32 attrs,
		     const __u8 *policy, const void *owner_auth,
		     size_t owner_auth_len)
{
	TPM2B_NV_PUBLIC pub = {};
	TPM2B_AUTH nv_auth = {};
	ESYS_TR nv = ESYS_TR_NONE;
	TSS2_RC ret;
	int err;

	err = owner_auth_set(t, owner_auth, owner_auth_len);
	if (err)
		return err;
	pub.nvPublic.nvIndex = index;
	pub.nvPublic.nameAlg = TPM2_ALG_SHA256;
	pub.nvPublic.attributes = attrs;
	if (policy) {
		pub.nvPublic.authPolicy.size = 32;
		memcpy(pub.nvPublic.authPolicy.buffer, policy, 32);
	}
	pub.nvPublic.dataSize = TPM_NV_DIGEST_LEN;
	ret = Esys_NV_DefineSpace(t->esys, ESYS_TR_RH_OWNER, t->session,
				  ESYS_TR_NONE, ESYS_TR_NONE, &nv_auth, &pub,
				  &nv);
	owner_auth_clear(t);
	if (ret != TSS2_RC_SUCCESS)
		return owner_auth_error("NV_DefineSpace", index, ret);
	/*
	 * Not kept: ESYS counts no reference to the handle it makes, and a
	 * lookup of the index and its close elsewhere would free it.
	 */
	Esys_TR_Close(t->esys, &nv);
	nv_forget(t, index);
	return 0;
}

int tpm_nv_define(struct tpm *t, __u32 index,
		  const __u8 policy[32],
		  const void *owner_auth, size_t owner_auth_len)
{
	return nv_define(t, index, TPM_REGISTER_ATTRS, policy, owner_auth,
			 owner_auth_len);
}

int tpm_records_define(struct tpm *t, const void *owner_auth,
		       size_t owner_auth_len)
{
	return nv_define(t, RECORDS_INDEX, TPM_RECORDS_ATTRS, NULL, owner_auth,
			 owner_auth_len);
}

int tpm_nv_undefine(struct tpm *t, __u32 index,
		    const void *owner_auth, size_t owner_auth_len)
{
	ESYS_TR nv;
	TSS2_RC ret;
	int err;

	err = nv_handle(t, index, &nv);
	if (err)
		return err;
	err = owner_auth_set(t, owner_auth, owner_auth_len);
	if (err)
		return err;
	ret = Esys_NV_UndefineSpace(t->esys, ESYS_TR_RH_OWNER, nv,
				    t->session, ESYS_TR_NONE,
				    ESYS_TR_NONE);
	owner_auth_clear(t);
	if (ret != TSS2_RC_SUCCESS) {
		nv_forget(t, index);
		return owner_auth_error("NV_UndefineSpace", index, ret);
	}
	/* ESYS closed the handle with the index. */
	nv_slot(t, index)->index = 0;
	return 0;
}

int tpm_nv_read(struct tpm *t, __u32 index, __u8 out[32])
{
	TPM2B_MAX_NV_BUFFER *data = NULL;
	ESYS_TR nv;
	TSS2_RC ret;
	int err;

	err = nv_handle(t, index, &nv);
	if (err)
		return err;
	ret = Esys_NV_Read(t->esys, nv, nv, t->session, ESYS_TR_NONE,
			   ESYS_TR_NONE, TPM_NV_DIGEST_LEN, 0, &data);
	if (ret != TSS2_RC_SUCCESS)
		nv_forget(t, index);
	if (rc_is(ret, TPM2_RC_NV_UNINITIALIZED))
		return -ENODATA;	/* quiet: nothing written this boot */
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: NV_Read(0x%08x): rc=0x%08x", index, (__u32)ret);
		return -EIO;
	}
	if (data->size != TPM_NV_DIGEST_LEN) {
		pr_err("tpm: NV_Read returned %u bytes, expected %u",
		       data->size, TPM_NV_DIGEST_LEN);
		Esys_Free(data);
		return -EIO;
	}
	memcpy(out, data->buffer, TPM_NV_DIGEST_LEN);
	Esys_Free(data);
	return 0;
}

static int policy_session_start(struct tpm *t, TPMI_ALG_HASH hash,
				ESYS_TR *session)
{
	struct tpm_key salt;
	int ret;

	ret = salt_key_create(t, t->session_key_name, &salt);
	if (ret)
		return ret;
	ret = session_start(t, salt.handle, TPM2_SE_POLICY, hash, session);
	tpm_key_flush(t, &salt);
	return ret;
}

int tpm_policy_session_start(struct tpm *t, ESYS_TR *session)
{
	return policy_session_start(t, TPM2_ALG_SHA256, session);
}

static void session_flush(struct tpm *t, ESYS_TR session)
{
	if (session != ESYS_TR_NONE)
		Esys_FlushContext(t->esys, session);
}

int tpm_writer_prepare(struct tpm *t, ESYS_TR session,
		       const __u8 name[TPM_NAME_LEN],
		       const __u8 event[TPM_DIGEST_LEN],
		       struct tpm_writer_authorization *authorization)
{
	TPM2B_NONCE *nonce = NULL;
	TSS2_RC ret;
	int err;

	authorization->cphash.size = TPM_DIGEST_LEN;
	err = tpm_nv_extend_cphash(name, event, authorization->cphash.buffer);
	if (err) {
		pr_err("tpm: compute NV_Extend command hash: %s", strerror(-err));
		return err;
	}
	ret = Esys_TRSess_GetNonceTPM(t->esys, session, &nonce);
	if (ret != TSS2_RC_SUCCESS || !nonce) {
		pr_err("tpm: NV writer PolicySigned: rc=0x%08x", (__u32)ret);
		Esys_Free(nonce);
		return -EACCES;
	}
	authorization->nonce = *nonce;
	Esys_Free(nonce);
	err = tpm_writer_auth_hash(authorization->nonce.buffer, authorization->nonce.size,
				   authorization->cphash.buffer, authorization->digest);
	if (err)
		pr_err("tpm: compute NV writer authorization: %s", strerror(-err));
	return err;
}

/*
 * The salt varies the owner primary each boot. The TPM's owner seed
 * reproduces that key after a reset, while the frozen point refuses
 * a replacement made under a different owner seed.
 */
static int tpm_writer_primary(struct tpm *t,
			      const __u8 seed[TPM_DIGEST_LEN],
			      const __u8 expected[TPM_NV_WRITER_BYTES],
			      __u8 public[TPM_NV_WRITER_BYTES],
			      ESYS_TR *key)
{
	__u8 public_area[TPM_NV_WRITER_PUBLIC_AREA_LEN];
	__u8 computed[TPM_NAME_LEN];
	TPML_PCR_SELECTION creation_pcr = {};
	TPM2B_SENSITIVE_CREATE sensitive = {};
	TPM2B_PUBLIC *out_pub = NULL;
	struct config cfg __cleanup(config_clear) = {};
	TPM2B_PUBLIC in_pub = {};
	TPM2B_NAME *name = NULL;
	TPM2B_DATA outside = {};
	TPMT_PUBLIC *p;
	TSS2_RC ret;
	int err;

	*key = ESYS_TR_NONE;
	p = &in_pub.publicArea;
	p->type = TPM2_ALG_ECC;
	p->nameAlg = TPM2_ALG_SHA256;
	p->objectAttributes = TPM_WRITER_ATTRS;
	p->parameters.eccDetail.symmetric.algorithm = TPM2_ALG_NULL;
	p->parameters.eccDetail.scheme.scheme = TPM2_ALG_ECDSA;
	p->parameters.eccDetail.scheme.details.ecdsa.hashAlg = TPM2_ALG_SHA256;
	p->parameters.eccDetail.curveID = TPM2_ECC_NIST_P384;
	p->parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;
	p->unique.ecc.x.size = TPM_DIGEST_LEN;
	memcpy(p->unique.ecc.x.buffer, seed, TPM_DIGEST_LEN);

	err = config_load(&cfg);
	if (!err)
		err = owner_auth_set(t, cfg.tpm_owner_auth, cfg.tpm_owner_auth_len);
	memzero_explicit(&cfg, sizeof(cfg));
	if (err)
		return err;
	ret = Esys_CreatePrimary(t->esys, ESYS_TR_RH_OWNER,
				 t->session, ESYS_TR_NONE, ESYS_TR_NONE,
				 &sensitive, &in_pub, &outside, &creation_pcr,
				 key, &out_pub, NULL, NULL, NULL);
	owner_auth_clear(t);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: CreatePrimary(NV writer): rc=0x%08x", (__u32)ret);
		err = rc_is_auth_failure(ret) ? -EACCES : -EIO;
		goto cleanup;
	}
	if (!out_pub) {
		err = -EPROTO;
		goto out;
	}
	p = &out_pub->publicArea;
	if (p->type != TPM2_ALG_ECC || p->nameAlg != TPM2_ALG_SHA256 ||
	    p->objectAttributes != TPM_WRITER_ATTRS ||
	    p->authPolicy.size ||
	    p->parameters.eccDetail.symmetric.algorithm != TPM2_ALG_NULL ||
	    p->parameters.eccDetail.scheme.scheme != TPM2_ALG_ECDSA ||
	    p->parameters.eccDetail.scheme.details.ecdsa.hashAlg != TPM2_ALG_SHA256 ||
	    p->parameters.eccDetail.curveID != TPM2_ECC_NIST_P384 ||
	    p->parameters.eccDetail.kdf.scheme != TPM2_ALG_NULL ||
	    p->unique.ecc.x.size != TPM_P384_BYTES ||
	    p->unique.ecc.y.size != TPM_P384_BYTES) {
		err = -EPROTO;
		goto out;
	}
	memcpy(public, p->unique.ecc.x.buffer, TPM_P384_BYTES);
	memcpy(public + TPM_P384_BYTES, p->unique.ecc.y.buffer, TPM_P384_BYTES);
	if (expected && memcmp(public, expected, TPM_NV_WRITER_BYTES)) {
		err = -EKEYREJECTED;
		goto out;
	}
	tpm_writer_public(public, public_area);
	err = tpm_object_name(public_area, sizeof(public_area), computed);
	if (err)
		goto out;
	ret = Esys_TR_GetName(t->esys, *key, &name);
	if (ret != TSS2_RC_SUCCESS || !name ||
	    name->size != sizeof(computed) ||
	    memcmp(name->name, computed, sizeof(computed)))
		err = -EPROTO;
out:
	if (err)
		pr_err("tpm: NV writer public key differs from the expected key");
cleanup:
	Esys_Free(name);
	Esys_Free(out_pub);
	if (err) {
		session_flush(t, *key);
		*key = ESYS_TR_NONE;
	}
	return err;
}

int tpm_writer_load(struct tpm *t,
		    const __u8 seed[TPM_DIGEST_LEN],
		    const __u8 expected_public[TPM_NV_WRITER_BYTES],
		    ESYS_TR *key)
{
	__u8 public[TPM_NV_WRITER_BYTES];

	return tpm_writer_primary(t, seed, expected_public, public, key);
}

int tpm_writer_create(struct tpm *t,
		      const __u8 seed[TPM_DIGEST_LEN],
		      __u8 public[TPM_NV_WRITER_BYTES])
{
	ESYS_TR key = ESYS_TR_NONE;
	int err;

	err = tpm_writer_primary(t, seed, NULL, public, &key);
	session_flush(t, key);
	return err;
}

int tpm_writer_sign(struct tpm *t, ESYS_TR key,
		    const __u8 hash[TPM_DIGEST_LEN],
		    __u8 out[TPM_NV_WRITER_SIG_BYTES])
{
	TPMT_TK_HASHCHECK validation = {
		.tag = TPM2_ST_HASHCHECK,
		.hierarchy = TPM2_RH_NULL,
	};
	TPMT_SIG_SCHEME scheme = { .scheme = TPM2_ALG_ECDSA };
	const TPMS_SIGNATURE_ECDSA *ecdsa;
	TPMT_SIGNATURE *signature = NULL;
	TPM2B_DIGEST digest = {
		.size = TPM_DIGEST_LEN,
	};
	TSS2_RC ret;
	int err = 0;

	memcpy(digest.buffer, hash, TPM_DIGEST_LEN);
	scheme.details.ecdsa.hashAlg = TPM2_ALG_SHA256;
	ret = Esys_Sign(t->esys, key, t->session, ESYS_TR_NONE,
			ESYS_TR_NONE, &digest, &scheme, &validation, &signature);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: Sign(NV writer): rc=0x%08x", (__u32)ret);
		err = -EACCES;
		goto out;
	}
	if (!signature || signature->sigAlg != TPM2_ALG_ECDSA) {
		err = -EPROTO;
		goto out;
	}
	ecdsa = &signature->signature.ecdsa;
	if (ecdsa->hash != TPM2_ALG_SHA256 ||
	    ecdsa->signatureR.size != TPM_P384_BYTES ||
	    ecdsa->signatureS.size != TPM_P384_BYTES) {
		err = -EPROTO;
		goto out;
	}
	memcpy(out, ecdsa->signatureR.buffer, TPM_P384_BYTES);
	memcpy(out + TPM_P384_BYTES, ecdsa->signatureS.buffer, TPM_P384_BYTES);
out:
	Esys_Free(signature);
	return err;
}

TSS2_RC tpm_writer_authorize(struct tpm *t, ESYS_TR key, ESYS_TR session,
			     const struct tpm_writer_authorization *authorization,
			     const __u8 signature[TPM_NV_WRITER_SIG_BYTES])
{
	TPM2B_NONCE ref = { .size = sizeof(TPM_NV_POLICY_REF) - 1 };
	TPMT_SIGNATURE sig = { .sigAlg = TPM2_ALG_ECDSA };
	TPMS_SIGNATURE_ECDSA *ecdsa = &sig.signature.ecdsa;
	TPM2B_TIMEOUT *timeout = NULL;
	TPMT_TK_AUTH *ticket = NULL;
	TSS2_RC ret;

	ecdsa->hash = TPM2_ALG_SHA256;
	ecdsa->signatureR.size = TPM_P384_BYTES;
	memcpy(ecdsa->signatureR.buffer, signature, TPM_P384_BYTES);
	ecdsa->signatureS.size = TPM_P384_BYTES;
	memcpy(ecdsa->signatureS.buffer, signature + TPM_P384_BYTES,
	       TPM_P384_BYTES);
	memcpy(ref.buffer, TPM_NV_POLICY_REF, ref.size);
	ret = Esys_PolicySigned(t->esys, key, session, ESYS_TR_NONE,
				ESYS_TR_NONE, ESYS_TR_NONE, &authorization->nonce,
				&authorization->cphash, &ref, 0, &sig, &timeout, &ticket);
	Esys_Free(timeout);
	Esys_Free(ticket);
	return ret;
}

static int policy_writer_signed(struct tpm *t, ESYS_TR session,
				const __u8 name[TPM_NAME_LEN],
				const __u8 event[32])
{
	struct tpm_writer_authorization authorization = {};
	__u8 signature[TPM_NV_WRITER_SIG_BYTES] = {};
	ESYS_TR key = ESYS_TR_NONE;
	TSS2_RC ret;
	int err;

	if (!t->writer_set)
		return -EKEYREJECTED;
	err = tpm_writer_prepare(t, session, name, event, &authorization);
	if (err)
		return err;
	err = tpm_writer_load(t, t->writer_seed, t->writer_public, &key);
	if (err)
		return err;
	err = tpm_writer_sign(t, key, authorization.digest, signature);
	if (err)
		goto out;
	ret = tpm_writer_authorize(t, key, session, &authorization, signature);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: NV writer PolicySigned: rc=0x%08x", (__u32)ret);
		err = -EACCES;
	}
out:
	session_flush(t, key);
	memzero_explicit(signature, sizeof(signature));
	return err;
}

int tpm_policy_session_finish(struct tpm *t, ESYS_TR session,
			      const __u8 expected[TPM_DIGEST_LEN])
{
	TPM2B_DIGEST *digest = NULL;
	TSS2_RC ret;
	int err = 0;

	ret = Esys_PolicyCommandCode(t->esys, session, ESYS_TR_NONE,
				     ESYS_TR_NONE, ESYS_TR_NONE, TPM2_CC_NV_Extend);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: register policy assertion: rc=0x%08x", (__u32)ret);
		return -EACCES;
	}
	ret = Esys_PolicyGetDigest(t->esys, session, t->session,
				   ESYS_TR_NONE, ESYS_TR_NONE, &digest);
	if (ret != TSS2_RC_SUCCESS || !digest || digest->size != TPM_DIGEST_LEN ||
	    memcmp(digest->buffer, expected, TPM_DIGEST_LEN)) {
		pr_err("tpm: register policy digest does not match the "
		       "computed policy (rc=0x%08x)", (__u32)ret);
		err = -EPROTO;
	}
	Esys_Free(digest);
	return err;
}

/*
 * Walk one branch of the register's write policy in a real session and
 * authorize the exact NV_Extend with the TPM-held writer after PolicyOR.
 * Compare the session digest with the software policy to detect drift.
 */
static int policy_session_register(struct tpm *t, bool init,
				   const __u8 name[TPM_NAME_LEN],
				   const __u8 event[32],
				   __u32 pcr_mask,
				   const __u8 branch_written[32],
				   const __u8 branch_init[32],
				   ESYS_TR *session)
{
	TPML_DIGEST branches = { .count = 2 };
	__u8 expected[32];
	TSS2_RC ret;
	int err;

	if (!t->writer_set) {
		pr_err("tpm: register policy requires the NV writer public key");
		return -EACCES;
	}
	err = tpm_policy_session_start(t, session);
	if (err)
		return err;
	ret = Esys_PolicyNvWritten(t->esys, *session, ESYS_TR_NONE, ESYS_TR_NONE,
				   ESYS_TR_NONE, init ? TPM2_NO : TPM2_YES);
	if (ret == TSS2_RC_SUCCESS && init) {
		TPM2B_DIGEST live = {};
		TPML_PCR_SELECTION sel;

		pcr_selection(pcr_mask, &sel);
		ret = Esys_PolicyPCR(t->esys, *session, ESYS_TR_NONE,
				     ESYS_TR_NONE, ESYS_TR_NONE, &live, &sel);
	}
	if (ret == TSS2_RC_SUCCESS) {
		branches.digests[0].size = 32;
		memcpy(branches.digests[0].buffer, branch_written, 32);
		branches.digests[1].size = 32;
		memcpy(branches.digests[1].buffer, branch_init, 32);
		ret = Esys_PolicyOR(t->esys, *session, ESYS_TR_NONE,
				    ESYS_TR_NONE, ESYS_TR_NONE, &branches);
	}
	if (ret == TSS2_RC_SUCCESS) {
		err = policy_writer_signed(t, *session, name, event);
		if (err) {
			session_flush(t, *session);
			*session = ESYS_TR_NONE;
			return err;
		}
	}
	if (ret != TSS2_RC_SUCCESS) {
		if (rc_is(ret, TPM2_RC_VALUE) && init)
			pr_err("tpm: the anchoring PCR moved; the register "
			       "can only be initialised in the boot window");
		else
			pr_err("tpm: register policy assertion: rc=0x%08x",
			       (__u32)ret);
		session_flush(t, *session);
		*session = ESYS_TR_NONE;
		return -EACCES;
	}
	err = tpm_register_policy_final(branch_written, branch_init, t->writer_public, expected);
	if (err)
		pr_err("tpm: compute signed register policy: %s", strerror(-err));
	else
		err = tpm_policy_session_finish(t, *session, expected);
	if (err) {
		session_flush(t, *session);
		*session = ESYS_TR_NONE;
	}
	return err;
}

static int nv_extend_session(struct tpm *t, __u32 index,
			     ESYS_TR session, const __u8 event[32])
{
	TPM2B_MAX_NV_BUFFER data = { .size = TPM_NV_DIGEST_LEN };
	ESYS_TR nv;
	TSS2_RC ret;
	int err;

	err = nv_handle(t, index, &nv);
	if (err)
		return err;
	memcpy(data.buffer, event, TPM_NV_DIGEST_LEN);
	ret = Esys_NV_Extend(t->esys, nv, nv, session, ESYS_TR_NONE,
			     ESYS_TR_NONE, &data);
	if (ret != TSS2_RC_SUCCESS) {
		nv_forget(t, index);
		pr_err("tpm: NV_Extend(0x%08x): rc=0x%08x", index,
		       (__u32)ret);
		return rc_is_auth_failure(ret) ? -EACCES : -EIO;
	}
	return 0;
}

int tpm_nv_extend_first(struct tpm *t, __u32 index,
			const __u8 name[TPM_NAME_LEN],
			__u32 pcr_mask,
			const __u8 branch_written[32],
			const __u8 branch_init[32],
			const __u8 event[32])
{
	ESYS_TR session = ESYS_TR_NONE;
	int err;

	err = policy_session_register(t, true, name, event, pcr_mask,
				      branch_written, branch_init, &session);
	if (err)
		return err;
	err = nv_extend_session(t, index, session, event);
	session_flush(t, session);
	return err;
}

/* PPWRITE, OWNERWRITE, AUTHWRITE; POLICYWRITE; the TPM_NT field. */
#define NVPCR_WRITE_AUTH	0x00000007u
#define NVPCR_POLICY_WRITE	0x00000008u
#define NVPCR_TYPE_MASK		0x000000f0u
#define NVPCR_TYPE_EXTEND	0x00000040u

/*
 * Extend a systemd NvPCR after systemd initialized it. Its write policy is
 * PolicyOR(authorize, PolicyNvWritten(YES)), authorize being the branch
 * signed by the UKI's PCR key that systemd records for runtime extends. The
 * index must be an initialized extend index writable only under exactly
 * that policy.
 */
int tpm_nvpcr_extend(struct tpm *t, __u32 index,
		     const __u8 authorize[TPM_DIGEST_LEN],
		     const __u8 event[TPM_DIGEST_LEN])
{
	__u8 zero[TPM_DIGEST_LEN] = {}, written[TPM_DIGEST_LEN];
	TPML_DIGEST branches = { .count = 2 };
	ESYS_TR session = ESYS_TR_NONE;
	__u8 policy[TPM_DIGEST_LEN];
	TPM2B_DIGEST *digest = NULL;
	struct tpm_nv_info nv;
	TSS2_RC ret;
	int err;

	err = tpm_nv_info(t, index, &nv);
	if (!err)
		err = tpm_policy_nv_written(zero, true, written);
	if (!err)
		err = tpm_policy_or(authorize, written, policy);
	if (err)
		return err;
	if (!nv.defined || !nv.written || nv.data_size != TPM_DIGEST_LEN ||
	    (nv.attrs & NVPCR_WRITE_AUTH) || !(nv.attrs & NVPCR_POLICY_WRITE) ||
	    (nv.attrs & NVPCR_TYPE_MASK) != NVPCR_TYPE_EXTEND ||
	    memneq_explicit(nv.policy, policy, sizeof(policy))) {
		pr_err("tpm: 0x%08x is not the initialized NvPCR its write "
		       "policy names", index);
		return -EACCES;
	}
	err = tpm_policy_session_start(t, &session);
	if (err)
		return err;
	ret = Esys_PolicyNvWritten(t->esys, session, ESYS_TR_NONE, ESYS_TR_NONE,
				   ESYS_TR_NONE, TPM2_YES);
	if (ret == TSS2_RC_SUCCESS) {
		branches.digests[0].size = TPM_DIGEST_LEN;
		memcpy(branches.digests[0].buffer, authorize, TPM_DIGEST_LEN);
		branches.digests[1].size = TPM_DIGEST_LEN;
		memcpy(branches.digests[1].buffer, written, TPM_DIGEST_LEN);
		ret = Esys_PolicyOR(t->esys, session, ESYS_TR_NONE,
				    ESYS_TR_NONE, ESYS_TR_NONE, &branches);
	}
	if (ret == TSS2_RC_SUCCESS)
		ret = Esys_PolicyGetDigest(t->esys, session, t->session,
					   ESYS_TR_NONE, ESYS_TR_NONE, &digest);
	if (ret != TSS2_RC_SUCCESS || !digest ||
	    digest->size != TPM_DIGEST_LEN ||
	    memcmp(digest->buffer, policy, TPM_DIGEST_LEN)) {
		pr_err("tpm: NvPCR 0x%08x policy assertion: rc=0x%08x", index,
		       (__u32)ret);
		err = -EACCES;
	}
	Esys_Free(digest);
	if (!err)
		err = nv_extend_session(t, index, session, event);
	session_flush(t, session);
	return err;
}

int tpm_nv_extend(struct tpm *t, __u32 index,
		  const __u8 name[TPM_NAME_LEN],
		  const __u8 branch_written[32],
		  const __u8 branch_init[32],
		  const __u8 event[32])
{
	ESYS_TR session = ESYS_TR_NONE;
	int err;

	err = policy_session_register(t, false, name, event, 0, branch_written,
				      branch_init, &session);
	if (err)
		return err;
	err = nv_extend_session(t, index, session, event);
	session_flush(t, session);
	return err;
}

int tpm_records_extend(struct tpm *t, const __u8 event[32])
{
	return nv_extend_session(t, RECORDS_INDEX, t->session, event);
}

static int rsa_from_tss(const TPMT_PUBLIC *p, struct tpm_public *pub)
{
	const TPMS_RSA_PARMS *rsa = &p->parameters.rsaDetail;

	pub->sym_alg = rsa->symmetric.algorithm;
	if (pub->sym_alg != TPM2_ALG_NULL) {
		pub->sym_bits = rsa->symmetric.keyBits.aes;
		pub->sym_mode = rsa->symmetric.mode.aes;
	}
	pub->scheme = rsa->scheme.scheme;
	if (pub->scheme != TPM2_ALG_NULL)
		pub->scheme_hash = rsa->scheme.details.anySig.hashAlg;
	pub->rsa_bits = rsa->keyBits;
	pub->rsa_exponent = rsa->exponent;
	if (p->unique.rsa.size > sizeof(pub->n))
		return -EINVAL;
	pub->n_len = p->unique.rsa.size;
	memcpy(pub->n, p->unique.rsa.buffer, pub->n_len);
	return 0;
}

static int public_from_tss(const TPMT_PUBLIC *p, __u8 *out, size_t cap,
			   size_t *len)
{
	const TPMS_ECC_PARMS *ecc = &p->parameters.eccDetail;
	struct tpm_public pub = {};
	size_t point_len;
	int err;

	if ((p->type != TPM2_ALG_ECC && p->type != TPM2_ALG_RSA) ||
	    p->authPolicy.size > sizeof(pub.policy))
		return -EINVAL;
	pub.type = p->type;
	pub.name_alg = p->nameAlg;
	pub.attrs = p->objectAttributes;
	pub.policy_len = p->authPolicy.size;
	memcpy(pub.policy, p->authPolicy.buffer, pub.policy_len);
	if (p->type == TPM2_ALG_RSA) {
		err = rsa_from_tss(p, &pub);
		return err ? err : tpm_public_marshal(&pub, out, cap, len);
	}
	pub.sym_alg = ecc->symmetric.algorithm;
	if (pub.sym_alg != TPM2_ALG_NULL) {
		pub.sym_bits = ecc->symmetric.keyBits.aes;
		pub.sym_mode = ecc->symmetric.mode.aes;
	}
	pub.scheme = ecc->scheme.scheme;
	if (pub.scheme != TPM2_ALG_NULL)
		pub.scheme_hash = ecc->scheme.details.anySig.hashAlg;
	pub.curve = ecc->curveID;
	point_len = tpm_ecc_point_len(ecc->curveID);
	if (ecc->kdf.scheme != TPM2_ALG_NULL || !point_len ||
	    p->unique.ecc.x.size != point_len ||
	    p->unique.ecc.y.size != point_len)
		return -EINVAL;
	memcpy(pub.x, p->unique.ecc.x.buffer, point_len);
	memcpy(pub.y, p->unique.ecc.y.buffer, point_len);
	return tpm_public_marshal(&pub, out, cap, len);
}

static int marshal_signature(const TPMT_SIGNATURE *sig, __u8 *out,
			     size_t cap, size_t *len)
{
	const TPMS_SIGNATURE_ECDSA *e = &sig->signature.ecdsa;
	size_t off = 0;

	if (sig->sigAlg != TPM2_ALG_ECDSA || e->signatureR.size > 64 ||
	    e->signatureS.size > 64 || cap < 8u + 128u)
		return -EINVAL;
	put_be16(out + off, sig->sigAlg);
	off += 2;
	put_be16(out + off, e->hash);
	off += 2;
	off += tpm_put2b(out + off, e->signatureR.buffer, e->signatureR.size);
	off += tpm_put2b(out + off, e->signatureS.buffer, e->signatureS.size);
	*len = off;
	return 0;
}

/*
 * Create a primary under the endorsement hierarchy and take its
 * marshalled public area and its name, the latter checked against the
 * area so that what the evidence carries is what the TPM named.
 */
static int endorsement_primary(struct tpm *t,
			       const TPM2B_PUBLIC *in_pub, const char *what,
			       struct tpm_key *key)
{
	TPM2B_SENSITIVE_CREATE sensitive = {};
	TPML_PCR_SELECTION creation_pcr = {};
	__u8 computed[TPM_EK_NAME_LEN];
	TPM2B_PUBLIC *out_pub = NULL;
	TPM2B_NAME *name = NULL;
	TPM2B_DATA outside = {};
	size_t computed_len;
	ESYS_TR handle;
	TSS2_RC ret;
	int err;

	memset(key, 0, sizeof(*key));
	ret = Esys_CreatePrimary(t->esys, ESYS_TR_RH_ENDORSEMENT,
				 t->session == ESYS_TR_NONE ?
					 ESYS_TR_PASSWORD : t->session,
				 ESYS_TR_NONE, ESYS_TR_NONE,
				 &sensitive, in_pub, &outside, &creation_pcr,
				 &handle, &out_pub, NULL, NULL, NULL);
	if (ret != TSS2_RC_SUCCESS) {
		if (rc_is_auth_failure(ret))
			pr_err("tpm: CreatePrimary(%s): the endorsement "
			       "hierarchy has an auth value (rc=0x%08x)", what,
			       (__u32)ret);
		else
			pr_err("tpm: CreatePrimary(%s): rc=0x%08x", what,
			       (__u32)ret);
		return -EIO;
	}
	key->handle = handle;
	err = public_from_tss(&out_pub->publicArea, key->public,
			      sizeof(key->public), &key->public_len);
	Esys_Free(out_pub);
	if (!err)
		err = tpm_ek_name(key->public, key->public_len, computed,
				  &computed_len);
	if (!err) {
		ret = Esys_TR_GetName(t->esys, handle, &name);
		if (ret != TSS2_RC_SUCCESS || name->size != computed_len ||
		    memcmp(name->name, computed, computed_len) != 0) {
			pr_err("tpm: %s name does not match its marshalled "
			       "public area", what);
			err = -EPROTO;
		} else {
			memcpy(key->name, name->name, name->size);
			key->name_len = name->size;
		}
		Esys_Free(name);
	}
	if (err)
		tpm_key_flush(t, key);
	return err;
}

int tpm_ak_create(struct tpm *t, struct tpm_key *ak)
{
	TPM2B_PUBLIC in_pub = {};

	in_pub.publicArea.type = TPM2_ALG_ECC;
	in_pub.publicArea.nameAlg = TPM2_ALG_SHA256;
	in_pub.publicArea.objectAttributes =
		TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
		TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH |
		TPMA_OBJECT_NODA | TPMA_OBJECT_RESTRICTED |
		TPMA_OBJECT_SIGN_ENCRYPT;
	in_pub.publicArea.parameters.eccDetail.symmetric.algorithm =
		TPM2_ALG_NULL;
	in_pub.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_ECDSA;
	in_pub.publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg =
		TPM2_ALG_SHA384;
	in_pub.publicArea.parameters.eccDetail.curveID = TPM2_ECC_NIST_P384;
	in_pub.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;
	return endorsement_primary(t, &in_pub, "attestation key", ak);
}

int tpm_ak_name(struct tpm *t, __u8 name[TPM_NAME_LEN])
{
	struct tpm_key ak = { .handle = 0 };
	int ret;

	ret = tpm_ak_create(t, &ak);
	if (ret)
		return ret;
	if (ak.name_len == TPM_NAME_LEN)
		memcpy(name, ak.name, TPM_NAME_LEN);
	else
		ret = -EPROTO;
	tpm_key_flush(t, &ak);
	return ret;
}

/*
 * The ECC endorsement key template on P-384. Only TPM2_StartAuthSession
 * recovers a salt with it: TPM2_ECDH_ZGen refuses a restricted key, and
 * credential activation and import use other KDFe labels.
 */
static int session_key_create(struct tpm *t, struct tpm_key *key)
{
	TPM2B_PUBLIC in_pub = {};
	TPMT_PUBLIC *pub = &in_pub.publicArea;
	TPMS_ECC_PARMS *p = &pub->parameters.eccDetail;

	pub->type = TPM2_ALG_ECC;
	pub->nameAlg = TPM2_ALG_SHA256;
	pub->objectAttributes = TPM_EK_ATTRS;
	pub->authPolicy.size = 32;
	memcpy(pub->authPolicy.buffer, shirudo_tpm_ek_policy, 32);
	p->symmetric.algorithm = TPM2_ALG_AES;
	p->symmetric.keyBits.aes = 128;
	p->symmetric.mode.aes = TPM2_ALG_CFB;
	p->scheme.scheme = TPM2_ALG_NULL;
	p->curveID = TPM2_ECC_NIST_P384;
	p->kdf.scheme = TPM2_ALG_NULL;
	pub->unique.ecc.x.size = TPM_P384_BYTES;
	pub->unique.ecc.y.size = TPM_P384_BYTES;
	return endorsement_primary(t, &in_pub, "session key", key);
}

/* The profile's low-range RSA-2048 template, L-1. */
static void ek_template_rsa(TPMT_PUBLIC *pub)
{
	TPMS_RSA_PARMS *p = &pub->parameters.rsaDetail;

	pub->type = TPM2_ALG_RSA;
	pub->nameAlg = TPM2_ALG_SHA256;
	pub->objectAttributes = TPM_EK_ATTRS;
	pub->authPolicy.size = 32;
	memcpy(pub->authPolicy.buffer, shirudo_tpm_ek_policy, 32);
	p->symmetric.algorithm = TPM2_ALG_AES;
	p->symmetric.keyBits.aes = 128;
	p->symmetric.mode.aes = TPM2_ALG_CFB;
	p->scheme.scheme = TPM2_ALG_NULL;
	p->keyBits = 2048;
	p->exponent = 0;
	pub->unique.rsa.size = 256;
}

/*
 * The TCG EK Credential Profile's high-range P-384 template, the one
 * tpm2_createek -G ecc384 makes, or with rsa the low-range RSA-2048 one.
 * Unlike the low-range templates, the high-range one leaves the unique
 * field empty.
 */
int tpm_ek_create(struct tpm *t, bool rsa, struct tpm_key *ek)
{
	TPM2B_PUBLIC in_pub = {};
	TPMT_PUBLIC *pub = &in_pub.publicArea;
	TPMS_ECC_PARMS *p = &pub->parameters.eccDetail;
	TPM2B_DIGEST *policy = &pub->authPolicy;

	if (rsa) {
		ek_template_rsa(pub);
		return endorsement_primary(t, &in_pub, "endorsement key", ek);
	}

	pub->type = TPM2_ALG_ECC;
	pub->nameAlg = TPM2_ALG_SHA384;
	pub->objectAttributes = TPM_EK_HIGH_ATTRS;
	policy->size = TPM_SHA384_LEN;
	memcpy(policy->buffer, shirudo_tpm_ek_policy_sha384, policy->size);
	p->symmetric.algorithm = TPM2_ALG_AES;
	p->symmetric.keyBits.aes = 256;
	p->symmetric.mode.aes = TPM2_ALG_CFB;
	p->scheme.scheme = TPM2_ALG_NULL;
	p->curveID = TPM2_ECC_NIST_P384;
	p->kdf.scheme = TPM2_ALG_NULL;
	return endorsement_primary(t, &in_pub, "endorsement key", ek);
}

void tpm_key_flush(struct tpm *t, struct tpm_key *key)
{
	if (key->handle != ESYS_TR_NONE && key->handle != 0)
		Esys_FlushContext(t->esys, key->handle);
	memzero_explicit(key, sizeof(*key));
	key->handle = ESYS_TR_NONE;
}

static int attestation_copy(const TPM2B_ATTEST *attest,
			    const TPMT_SIGNATURE *sig,
			    struct tpm_attestation *out)
{
	if (attest->size > sizeof(out->attest))
		return -E2BIG;
	memcpy(out->attest, attest->attestationData, attest->size);
	out->attest_len = attest->size;
	return marshal_signature(sig, out->signature, sizeof(out->signature),
				 &out->signature_len);
}

int tpm_quote(struct tpm *t, const struct tpm_key *ak,
	      const __u8 *nonce, size_t nonce_len, __u32 pcr_mask,
	      struct tpm_attestation *out)
{
	TPMT_SIG_SCHEME scheme = { .scheme = TPM2_ALG_NULL };
	TPMT_SIGNATURE *sig = NULL;
	TPM2B_ATTEST *quoted = NULL;
	TPML_PCR_SELECTION sel;
	TPM2B_DATA qual = {};
	TSS2_RC ret;
	int err;

	if (nonce_len > sizeof(qual.buffer))
		return -EINVAL;
	memcpy(qual.buffer, nonce, nonce_len);
	qual.size = (__u16)nonce_len;
	pcr_selection(pcr_mask, &sel);
	ret = Esys_Quote(t->esys, ak->handle, t->session, ESYS_TR_NONE,
			 ESYS_TR_NONE, &qual, &scheme, &sel, &quoted, &sig);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: Quote: rc=0x%08x", (__u32)ret);
		return -EIO;
	}
	err = attestation_copy(quoted, sig, out);
	Esys_Free(quoted);
	Esys_Free(sig);
	return err;
}

int tpm_nv_certify(struct tpm *t,
		   const struct tpm_key *ak, __u32 index,
		   const __u8 *nonce, size_t nonce_len,
		   struct tpm_attestation *out)
{
	TPMT_SIG_SCHEME scheme = { .scheme = TPM2_ALG_NULL };
	TPMT_SIGNATURE *sig = NULL;
	TPM2B_ATTEST *info = NULL;
	TPM2B_DATA qual = {};
	ESYS_TR nv;
	TSS2_RC ret;
	int err;

	if (nonce_len > sizeof(qual.buffer))
		return -EINVAL;
	memcpy(qual.buffer, nonce, nonce_len);
	qual.size = (__u16)nonce_len;
	err = nv_handle(t, index, &nv);
	if (err)
		return err;
	ret = Esys_NV_Certify(t->esys, ak->handle, nv, nv, t->session,
			      ESYS_TR_PASSWORD, ESYS_TR_NONE, &qual, &scheme,
			      TPM_NV_DIGEST_LEN, 0, &info, &sig);
	if (ret != TSS2_RC_SUCCESS) {
		nv_forget(t, index);
		pr_err("tpm: NV_Certify(0x%08x): rc=0x%08x", index,
		       (__u32)ret);
		return rc_is(ret, TPM2_RC_NV_UNINITIALIZED) ? -ENODATA : -EIO;
	}
	err = attestation_copy(info, sig, out);
	Esys_Free(info);
	Esys_Free(sig);
	return err;
}

/*
 * The branches of the P-384 endorsement key's policy, PolicyA and
 * PolicyC of the TCG EK Credential Profile in SHA-384: PolicySecret
 * (TPM_RH_ENDORSEMENT), and a PolicyAuthorizeNV no session here takes.
 */
static const __u8 ek_policy_sha384_branches[2][TPM_SHA384_LEN] = {
	{
		0x8b, 0xbf, 0x22, 0x66, 0x53, 0x7c, 0x17, 0x1c, 0xb5, 0x6e,
		0x40, 0x3c, 0x4d, 0xc1, 0xd4, 0xb6, 0x4f, 0x43, 0x26, 0x11,
		0xdc, 0x38, 0x6e, 0x6f, 0x53, 0x20, 0x50, 0xc3, 0x27, 0x8c,
		0x93, 0x0e, 0x14, 0x3e, 0x8b, 0xb1, 0x13, 0x38, 0x24, 0xcc,
		0xb4, 0x31, 0x05, 0x38, 0x71, 0xc6, 0xdb, 0x53,
	},
	{
		0xd6, 0x03, 0x2c, 0xe6, 0x1f, 0x2f, 0xb3, 0xc2, 0x40, 0xeb,
		0x3c, 0xf6, 0xa3, 0x32, 0x37, 0xef, 0x2b, 0x6a, 0x16, 0xf4,
		0x29, 0x3c, 0x22, 0xb4, 0x55, 0xe2, 0x61, 0xcf, 0xfd, 0x21,
		0x7a, 0xd5, 0xb4, 0x94, 0x7c, 0x2d, 0x73, 0xe6, 0x30, 0x05,
		0xee, 0xd2, 0xdc, 0x2b, 0x35, 0x93, 0xd1, 0x65,
	},
};

/*
 * The endorsement key's policy, the hierarchy's own authorization, which
 * the P-384 key takes through the first branch of its PolicyOR. Neither
 * the policy nor the endorsement hierarchy is subject to dictionary-attack
 * protection, which the key's empty password is.
 */
static int ek_policy_session(struct tpm *t, bool rsa, ESYS_TR *session)
{
	TPML_DIGEST branches = { .count = 2 };
	TSS2_RC ret;
	int err, i;

	err = policy_session_start(t, rsa ? TPM2_ALG_SHA256 : TPM2_ALG_SHA384,
				   session);
	if (err)
		return err;
	ret = Esys_PolicySecret(t->esys, ESYS_TR_RH_ENDORSEMENT, *session,
				t->session, ESYS_TR_NONE, ESYS_TR_NONE,
				NULL, NULL, NULL, 0, NULL, NULL);
	if (ret == TSS2_RC_SUCCESS && !rsa) {
		for (i = 0; i < 2; i++) {
			branches.digests[i].size = TPM_SHA384_LEN;
			memcpy(branches.digests[i].buffer,
			       ek_policy_sha384_branches[i], TPM_SHA384_LEN);
		}
		ret = Esys_PolicyOR(t->esys, *session, ESYS_TR_NONE,
				    ESYS_TR_NONE, ESYS_TR_NONE, &branches);
	}
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: endorsement key policy: rc=0x%08x", (__u32)ret);
		session_flush(t, *session);
		*session = ESYS_TR_NONE;
		return -EACCES;
	}
	return 0;
}

int tpm_activate_credential(struct tpm *t,
			    const struct tpm_key *ak,
			    const struct tpm_key *ek,
			    const __u8 *blob, size_t blob_len,
			    const __u8 *secret, size_t secret_len,
			    __u8 *out, size_t cap, size_t *out_len)
{
	bool rsa = ek->public_len >= 2 && get_be16(ek->public) == TPM2_ALG_RSA;
	ESYS_TR session = ESYS_TR_NONE;
	TPM2B_ENCRYPTED_SECRET sec = {};
	TPM2B_DIGEST *cert_info = NULL;
	TPM2B_ID_OBJECT id = {};
	TSS2_RC ret;
	int err;

	if (blob_len > sizeof(id.credential) || secret_len > sizeof(sec.secret))
		return -EINVAL;
	id.size = (__u16)blob_len;
	memcpy(id.credential, blob, blob_len);
	sec.size = (__u16)secret_len;
	memcpy(sec.secret, secret, secret_len);
	/*
	 * The endorsement key takes its policy. The HMAC session on the
	 * attestation key authenticates the reply.
	 */
	err = ek_policy_session(t, rsa, &session);
	if (err)
		return err;
	ret = Esys_ActivateCredential(t->esys, ak->handle, ek->handle,
				      t->session, session, ESYS_TR_NONE, &id,
				      &sec, &cert_info);
	session_flush(t, session);
	if (ret != TSS2_RC_SUCCESS) {
		pr_err("tpm: ActivateCredential: rc=0x%08x", (__u32)ret);
		return (ret & 0xFFFF0000u) == 0 ? -EKEYREJECTED : -EIO;
	}
	if (cert_info->size > cap) {
		Esys_Free(cert_info);
		return -E2BIG;
	}
	memcpy(out, cert_info->buffer, cert_info->size);
	*out_len = cert_info->size;
	Esys_Free(cert_info);
	return 0;
}

static int nv_read_all(struct tpm *t, __u32 index, __u8 *out,
		       size_t cap, size_t *len)
{
	TPM2B_NV_PUBLIC *pub = NULL;
	size_t off = 0, total;
	ESYS_TR nv;
	TSS2_RC ret;
	int err;

	err = nv_public(t, index, &nv, &pub, NULL);
	if (err)
		return err;
	total = pub->nvPublic.dataSize;
	Esys_Free(pub);
	if (total > cap)
		return -E2BIG;
	while (off < total) {
		TPM2B_MAX_NV_BUFFER *data = NULL;
		size_t want = total - off;

		if (want > NV_READ_CHUNK)
			want = NV_READ_CHUNK;
		ret = Esys_NV_Read(t->esys, nv, nv, t->session,
				   ESYS_TR_NONE, ESYS_TR_NONE, (UINT16)want,
				   (UINT16)off, &data);
		if (ret != TSS2_RC_SUCCESS) {
			nv_forget(t, index);
			return -EIO;
		}
		if (data->size == 0 || data->size > want) {
			Esys_Free(data);
			return -EIO;
		}
		memcpy(out + off, data->buffer, data->size);
		off += data->size;
		Esys_Free(data);
	}
	*len = total;
	return 0;
}

int tpm_ek_certificate(struct tpm *t, __u8 *out, size_t cap, size_t *len,
		       bool *rsa)
{
	int err;

	*rsa = false;
	err = nv_read_all(t, EK_CERT_NV_P384, out, cap, len);
	if (err == -ENOENT) {
		err = nv_read_all(t, EK_CERT_NV_RSA, out, cap, len);
		*rsa = err == 0;
	}
	return err;
}

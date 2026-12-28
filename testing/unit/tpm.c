// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tpm_internal.h"

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "chain.h"
#include "malloc.h"
#include "unit.h"

#define ALL_PCRS	((1u << TPM_PCR_COUNT) - 1)
#define UNTOUCHED	0xaa

/*
 * The TPM behind Esys_PCR_Read(). Its SHA-256 bank holds the PCRs of
 * bank, and it answers as PCRRead() of ms-tpm-20-ref does: in ascending
 * order, with at most limit digests a reply, and when it implements more
 * than 24 PCRs, with the whole selection cleared in a reply it cuts
 * short. It refuses a request other than one SHA-256 selection of
 * TPM_PCR_SELECT_LEN bytes, so every case checks the request too. Each
 * of the fields from unasked to size changes a reply in one way.
 */
static struct {
	__u32 bank;
	__u32 limit;
	bool more_pcrs;
	__u32 unasked;
	TPMI_ALG_HASH hash;
	UINT32 selections;
	UINT8 select_len;
	__s32 digest_skew;
	UINT16 size;
	TSS2_RC rc;
	__u32 asked[TPM_PCR_COUNT];
	__u32 commands;
} fake;

static void use_tpm(__u32 bank)
{
	memset(&fake, 0, sizeof(fake));
	fake.bank = bank;
	fake.limit = 8;
	fake.hash = TPM2_ALG_SHA256;
	fake.selections = 1;
	fake.select_len = TPM_PCR_SELECT_LEN;
	fake.size = TPM_DIGEST_LEN;
}

static __u8 pcr_value(__u32 pcr)
{
	return 0x40 + pcr;
}

static __u32 selection_mask(const TPMS_PCR_SELECTION *sel)
{
	return (__u32)sel->pcrSelect[0] | (__u32)sel->pcrSelect[1] << 8 |
	       (__u32)sel->pcrSelect[2] << 16;
}

static void fill_reply(__u32 asked, TPML_PCR_SELECTION *sel,
		       TPML_DIGEST *values)
{
	__u32 returned = 0, i;

	/* Entries past the reply look like digests: none may be read. */
	for (i = 0; i < ARRAY_SIZE(values->digests); i++) {
		values->digests[i].size = TPM_DIGEST_LEN;
		memset(values->digests[i].buffer, 0xee, TPM_DIGEST_LEN);
	}
	for (i = 0; i < TPM_PCR_COUNT && values->count < fake.limit; i++) {
		if (!(asked & fake.bank & (1u << i)))
			continue;
		returned |= 1u << i;
		values->digests[values->count].size = fake.size;
		memset(values->digests[values->count].buffer, pcr_value(i),
		       TPM_DIGEST_LEN);
		values->count++;
	}
	if (fake.more_pcrs && (asked & fake.bank & ~returned))
		returned = 0;
	values->count += fake.digest_skew;
	returned |= fake.unasked;
	sel->count = fake.selections;
	sel->pcrSelections[0].hash = fake.hash;
	sel->pcrSelections[0].sizeofSelect = fake.select_len;
	for (i = 0; i < fake.select_len; i++)
		sel->pcrSelections[0].pcrSelect[i] = returned >> (8 * i);
	sel->pcrSelections[1] = sel->pcrSelections[0];
}

TSS2_RC __wrap_Esys_PCR_Read(struct ESYS_CONTEXT *esys, ESYS_TR shandle1,
			     ESYS_TR shandle2, ESYS_TR shandle3,
			     const TPML_PCR_SELECTION *in, UINT32 *counter,
			     TPML_PCR_SELECTION **sel_out,
			     TPML_DIGEST **values_out);
TSS2_RC __wrap_Esys_PCR_Read(struct ESYS_CONTEXT *esys, ESYS_TR shandle1,
			     ESYS_TR shandle2, ESYS_TR shandle3,
			     const TPML_PCR_SELECTION *in, UINT32 *counter,
			     TPML_PCR_SELECTION **sel_out,
			     TPML_DIGEST **values_out)
{
	const TPMS_PCR_SELECTION *ask = &in->pcrSelections[0];
	TPML_PCR_SELECTION *sel;
	TPML_DIGEST *values;

	if (fake.rc)
		return fake.rc;
	if (in->count != 1 || ask->hash != TPM2_ALG_SHA256 ||
	    ask->sizeofSelect != TPM_PCR_SELECT_LEN)
		return TPM2_RC_VALUE;
	sel = xmalloc(sizeof(*sel));
	values = xmalloc(sizeof(*values));
	if (!sel || !values) {
		xfree(sel, sizeof(*sel));
		xfree(values, sizeof(*values));
		return TSS2_ESYS_RC_MEMORY;
	}
	fill_reply(selection_mask(ask), sel, values);
	if (fake.commands < ARRAY_SIZE(fake.asked))
		fake.asked[fake.commands] = selection_mask(ask);
	fake.commands++;
	*sel_out = sel;
	*values_out = values;
	return TSS2_RC_SUCCESS;
}

/* Each PCR of mask holds its value, every other entry what it held. */
static void expect_values(__u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN],
			  __u32 mask)
{
	__u8 want[TPM_DIGEST_LEN];
	__u32 i;

	for (i = 0; i < TPM_PCR_COUNT; i++) {
		memset(want, mask & (1u << i) ? pcr_value(i) : UNTOUCHED,
		       sizeof(want));
		EXPECT_MEMEQ(out[i], want, sizeof(want));
	}
}

static void expect_chain_read_fails(int want)
{
	__u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN];
	struct tpm t = {};

	EXPECT_EQ(tpm_pcr_read_mask(&t, CHAIN_PCR_MASK, out), want);
}

static void the_chain_pcrs_take_one_command(void)
{
	__u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN];
	struct tpm t = {};

	use_tpm(ALL_PCRS);
	memset(out, UNTOUCHED, sizeof(out));
	ASSERT_EQ(tpm_pcr_read_mask(&t, CHAIN_PCR_MASK, out), 0);
	EXPECT_UEQ(fake.commands, 1);
	EXPECT_UEQ(fake.asked[0], CHAIN_PCR_MASK);
	expect_values(out, CHAIN_PCR_MASK);
}

static void a_wide_mask_takes_a_command_per_eight_pcrs(void)
{
	__u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN];
	struct tpm t = {};

	use_tpm(ALL_PCRS);
	memset(out, UNTOUCHED, sizeof(out));
	ASSERT_EQ(tpm_pcr_read_mask(&t, ALL_PCRS, out), 0);
	EXPECT_UEQ(fake.commands, 3);
	EXPECT_UEQ(fake.asked[0], 0x0000ff);
	EXPECT_UEQ(fake.asked[1], 0x00ff00);
	EXPECT_UEQ(fake.asked[2], 0xff0000);
	expect_values(out, ALL_PCRS);
}

static void the_pcrs_a_reply_leaves_out_are_asked_for_again(void)
{
	__u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN];
	__u32 mask = 0x00f0f0;
	struct tpm t = {};

	use_tpm(ALL_PCRS);
	fake.limit = 3;
	memset(out, UNTOUCHED, sizeof(out));
	ASSERT_EQ(tpm_pcr_read_mask(&t, mask, out), 0);
	EXPECT_UEQ(fake.commands, 3);
	EXPECT_UEQ(fake.asked[0], mask);
	EXPECT_UEQ(fake.asked[1], 0x00f080);
	EXPECT_UEQ(fake.asked[2], 0x00c000);
	expect_values(out, mask);
}

static void a_pcr_the_bank_lacks_fails_the_read(void)
{
	use_tpm(ALL_PCRS & ~(1u << CHAIN_PCR));
	expect_chain_read_fails(-ENOENT);
	EXPECT_UEQ(fake.commands, 2);
	EXPECT_UEQ(fake.asked[1], 1u << CHAIN_PCR);
}

static void a_tpm_without_a_sha256_bank_reads_nothing(void)
{
	use_tpm(0);
	expect_chain_read_fails(-ENOENT);
	EXPECT_UEQ(fake.commands, 1);

	use_tpm(0);
	fake.selections = 0;
	expect_chain_read_fails(-ENOENT);

	use_tpm(0);
	fake.hash = TPM2_ALG_SHA1;
	expect_chain_read_fails(-ENOENT);
}

static void a_selection_of_four_bytes_reads_the_same(void)
{
	__u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN];
	struct tpm t = {};

	use_tpm(ALL_PCRS);
	fake.select_len = 4;
	memset(out, UNTOUCHED, sizeof(out));
	ASSERT_EQ(tpm_pcr_read_mask(&t, CHAIN_PCR_MASK, out), 0);
	expect_values(out, CHAIN_PCR_MASK);
}

static void a_tpm_with_more_pcrs_reads_a_wide_mask(void)
{
	__u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN];
	struct tpm t = {};

	use_tpm(ALL_PCRS);
	fake.more_pcrs = true;
	memset(out, UNTOUCHED, sizeof(out));
	ASSERT_EQ(tpm_pcr_read_mask(&t, ALL_PCRS, out), 0);
	EXPECT_UEQ(fake.commands, 3);
	expect_values(out, ALL_PCRS);
}

static void a_pcr_missing_from_a_wide_mask_fails_the_read(void)
{
	__u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN];
	struct tpm t = {};

	use_tpm(ALL_PCRS & ~(1u << 17));
	EXPECT_EQ(tpm_pcr_read_mask(&t, ALL_PCRS, out), -ENOENT);
	EXPECT_UEQ(fake.asked[3], 1u << 17);
}

static void a_malformed_reply_is_refused(void)
{
	use_tpm(ALL_PCRS);
	fake.unasked = 1;
	expect_chain_read_fails(-EPROTO);

	use_tpm(ALL_PCRS);
	fake.hash = TPM2_ALG_SHA1;
	expect_chain_read_fails(-EPROTO);

	use_tpm(ALL_PCRS);
	fake.selections = 2;
	expect_chain_read_fails(-EPROTO);

	use_tpm(ALL_PCRS);
	fake.select_len = 1;
	expect_chain_read_fails(-EPROTO);

	use_tpm(ALL_PCRS);
	fake.digest_skew = 1;
	expect_chain_read_fails(-EPROTO);

	use_tpm(ALL_PCRS);
	fake.digest_skew = -1;
	expect_chain_read_fails(-EPROTO);

	use_tpm(ALL_PCRS);
	fake.size = 20;
	expect_chain_read_fails(-EPROTO);
}

static void a_tpm_failure_is_an_io_error(void)
{
	use_tpm(ALL_PCRS);
	fake.rc = TPM2_RC_FAILURE;
	expect_chain_read_fails(-EIO);
}

static void a_bad_mask_sends_no_command(void)
{
	__u8 out[TPM_PCR_COUNT][TPM_DIGEST_LEN];
	struct tpm t = {};

	use_tpm(ALL_PCRS);
	EXPECT_EQ(tpm_pcr_read_mask(&t, 0, out), -EINVAL);
	EXPECT_EQ(tpm_pcr_read_mask(&t, 1u << TPM_PCR_COUNT, out), -EINVAL);
	EXPECT_UEQ(fake.commands, 0);
}

static void tpm_pcr_read_returns_one_pcr(void)
{
	__u8 value[TPM_DIGEST_LEN], want[TPM_DIGEST_LEN];
	struct tpm t = {};

	use_tpm(ALL_PCRS);
	ASSERT_EQ(tpm_pcr_read(&t, 23, value), 0);
	memset(want, pcr_value(23), sizeof(want));
	EXPECT_MEMEQ(value, want, sizeof(want));
	EXPECT_UEQ(fake.asked[0], 1u << 23);
	EXPECT_EQ(tpm_pcr_read(&t, TPM_PCR_COUNT, value), -EINVAL);
}

/*
 * A TPM behind a pipe whose other end is gone, opened by the calls of the
 * TCTI loader. It writes as the software ones do: as it is opened, but
 * for a cmd: one, for each command, and as it is closed.
 */
static struct {
	TSS2_TCTI_CONTEXT_COMMON_V2 tcti;
	int fd;
	__u32 writes;
	bool held;
} gone;

static int blocked(sigset_t *set)
{
	return sigprocmask(SIG_BLOCK, NULL, set);
}

static bool sigpipe_in(int (*get)(sigset_t *))
{
	sigset_t set;

	EXPECT_EQ(get(&set), 0);
	return sigismember(&set, SIGPIPE) == 1;
}

static void write_to_gone(void)
{
	gone.writes++;
	EXPECT_EQ(write(gone.fd, "", 1), -1);
	EXPECT_EQ(errno, EPIPE);
}

static TSS2_RC gone_transmit(TSS2_TCTI_CONTEXT *tcti, size_t size,
			     const __u8 *command)
{
	write_to_gone();
	return TSS2_TCTI_RC_IO_ERROR;
}

static TSS2_RC gone_receive(TSS2_TCTI_CONTEXT *tcti, size_t *size,
			    __u8 *response, __s32 timeout)
{
	return TSS2_TCTI_RC_IO_ERROR;
}

TSS2_RC __wrap_Tss2_TctiLdr_Initialize(const char *name,
				       TSS2_TCTI_CONTEXT **tcti);
TSS2_RC __wrap_Tss2_TctiLdr_Initialize(const char *name,
				       TSS2_TCTI_CONTEXT **tcti)
{
	gone.held = sigpipe_in(blocked);
	if (!str_has_prefix(name, "cmd:"))
		write_to_gone();
	*tcti = (TSS2_TCTI_CONTEXT *)&gone.tcti;
	return TSS2_RC_SUCCESS;
}

void __wrap_Tss2_TctiLdr_Finalize(TSS2_TCTI_CONTEXT **tcti);
void __wrap_Tss2_TctiLdr_Finalize(TSS2_TCTI_CONTEXT **tcti)
{
	write_to_gone();
	*tcti = NULL;
}

static void open_gone(const char *name)
{
	struct tpm *t = NULL;
	int fds[2];

	ASSERT_EQ(pipe(fds), 0);
	close(fds[0]);
	memset(&gone, 0, sizeof(gone));
	gone.fd = fds[1];
	gone.tcti.v1.version = 2;
	gone.tcti.v1.transmit = gone_transmit;
	gone.tcti.v1.receive = gone_receive;
	ASSERT_EQ(setenv("SHIRUDO_TPM_TCTI", name, 1), 0);
	EXPECT_EQ(tpm_open(&t), -EIO);
	EXPECT_TRUE(!t);
	close(fds[1]);
}

static void a_tpm_that_is_gone_is_an_io_error(void)
{
	open_gone("swtpm:path=/gone");
	EXPECT_UEQ(gone.writes, 3);
	EXPECT_TRUE(!sigpipe_in(blocked));
	EXPECT_TRUE(!sigpipe_in(sigpending));
}

static void a_sigpipe_that_waited_before_still_waits(void)
{
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGPIPE);
	ASSERT_EQ(sigprocmask(SIG_BLOCK, &set, NULL), 0);
	ASSERT_EQ(raise(SIGPIPE), 0);
	open_gone("swtpm:path=/gone");
	EXPECT_UEQ(gone.writes, 3);
	EXPECT_TRUE(sigpipe_in(blocked));
	EXPECT_TRUE(sigpipe_in(sigpending));
}

static void the_command_of_a_tcti_does_not_inherit_the_mask(void)
{
	open_gone("cmd:exec false");
	EXPECT_TRUE(!gone.held);
	EXPECT_UEQ(gone.writes, 2);
}

static const struct unit_case cases[] = {
	UNIT_CASE(the_chain_pcrs_take_one_command),
	UNIT_CASE(a_wide_mask_takes_a_command_per_eight_pcrs),
	UNIT_CASE(the_pcrs_a_reply_leaves_out_are_asked_for_again),
	UNIT_CASE(a_pcr_the_bank_lacks_fails_the_read),
	UNIT_CASE(a_tpm_without_a_sha256_bank_reads_nothing),
	UNIT_CASE(a_selection_of_four_bytes_reads_the_same),
	UNIT_CASE(a_tpm_with_more_pcrs_reads_a_wide_mask),
	UNIT_CASE(a_pcr_missing_from_a_wide_mask_fails_the_read),
	UNIT_CASE(a_malformed_reply_is_refused),
	UNIT_CASE(a_tpm_failure_is_an_io_error),
	UNIT_CASE(a_bad_mask_sends_no_command),
	UNIT_CASE(tpm_pcr_read_returns_one_pcr),
	UNIT_CASE(a_tpm_that_is_gone_is_an_io_error),
	UNIT_CASE(a_sigpipe_that_waited_before_still_waits),
	UNIT_CASE(the_command_of_a_tcti_does_not_inherit_the_mask),
	{}
};

UNIT_SUITE(tpm, cases);

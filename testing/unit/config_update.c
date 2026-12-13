// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/byteorder.h>
#include <shirudo/string.h>

#include "chain.h"
#include "config_measure.h"
#include "config_update.h"
#include "hex.h"
#include "unit.h"

#define PCR	12

static struct {
	__u8 ek_name[TPM_NAME_LEN];
	__u32 reset;
	__u32 restart;
	__u8 pcr[32];
	__u32 extends;
	enum config_update_checkpoint fail_at;
} tpm;

static struct unit_tmpdir tmpdir;

static int fake_identity(void *ctx, struct config_tpm_boot *boot,
			 __u32 *restart)
{
	memcpy(boot->ek_name, tpm.ek_name, TPM_NAME_LEN);
	boot->reset_count = tpm.reset;
	*restart = tpm.restart;
	return 0;
}

static int fake_pcr_read(void *ctx, __u32 pcr, __u8 out[32])
{
	memcpy(out, tpm.pcr, sizeof(tpm.pcr));
	return 0;
}

static int fake_pcr_extend(void *ctx, __u32 pcr, const __u8 event[32])
{
	tpm.extends++;
	return chain_fold(tpm.pcr, event);
}

static int prepared;

static int fake_prepare(void *ctx, const struct config_update_target *target)
{
	prepared++;
	return 0;
}

static int fake_target(void *ctx, const struct config_update_target *target)
{
	return 0;
}

static int fake_seal(void *ctx, int fd)
{
	return 0;
}

static int fake_checkpoint(void *ctx, enum config_update_checkpoint at)
{
	return at == tpm.fail_at ? -ECANCELED : 0;
}

static const struct config_update_ops ops = {
	.boot_identity = fake_identity,
	.pcr_read = fake_pcr_read,
	.pcr_extend = fake_pcr_extend,
	.prepare = fake_prepare,
	.activate = fake_target,
	.seal = fake_seal,
	.checkpoint = fake_checkpoint,
};

static struct config_update_target target(char id)
{
	struct config_update_target t = {};

	ASSERT_TRUE(strsprintf(t.prefix, sizeof(t.prefix),
			       "/verified/config-%c", id) > 0);
	memset(t.root_hash, id, sizeof(t.root_hash));
	return t;
}

/* The name of the endorsement key of the TPM numbered id. */
static void ek_name(__u8 id, __u8 out[TPM_NAME_LEN])
{
	memset(out, id, TPM_NAME_LEN);
	put_be16(out, TPM_ALG_SHA256);
}

/* A fresh journal and a TPM in its first boot. */
static void use_journal(void)
{
	memset(&tpm, 0, sizeof(tpm));
	ek_name(1, tpm.ek_name);
	tpm.reset = 1;
	unit_tmpdir_enter(&tmpdir, "shirudo-unit-config");
}

static void drop_journal(void)
{
	static const char *const names[] = {
		"state", "events", "lock", "next-boot", ".state.tmp",
		".next-boot.tmp",
	};
	for (size_t i = 0; i < ARRAY_SIZE(names); i++)
		unlink(names[i]);
	unit_tmpdir_leave(&tmpdir);
}

/* One run of init, as image_boot() and image_boot_complete() drive it. */
static int init(char id)
{
	struct config_update_target t = target(id);
	struct config_update update;
	int ret;

	ret = config_update_open(".", &ops, NULL, &update);
	if (ret)
		return ret;
	ret = config_update_boot(&update, &t, PCR);
	if (!ret)
		ret = config_update_complete_boot(&update);
	config_update_close(&update);
	return ret;
}

static int update(char id)
{
	struct config_update_target t = target(id);
	struct config_update update;
	int ret;

	ret = config_update_open(".", &ops, NULL, &update);
	if (ret)
		return ret;
	ret = config_update_begin(&update, &t, PCR);
	config_update_close(&update);
	return ret;
}

static int stage(char id)
{
	struct config_update_target t = target(id);
	struct config_update update;
	int ret;

	ret = config_update_open(".", &ops, NULL, &update);
	if (ret)
		return ret;
	ret = config_update_stage(&update, &t);
	config_update_close(&update);
	return ret;
}

static int check(void)
{
	struct config_update update;
	int ret;

	ret = config_update_open(".", &ops, NULL, &update);
	if (ret)
		return ret;
	ret = config_update_check(&update, NULL);
	config_update_close(&update);
	return ret;
}

/* boot_target()'s question: does the stage take the next init? */
static int staged(void)
{
	struct config_update_record previous;
	struct config_update_target t;
	struct config_update update;
	struct config_tpm_boot live;
	__u32 restart;
	int ret;

	ret = config_update_open(".", &ops, NULL, &update);
	if (ret)
		return ret;
	ret = config_update_read(&update, &previous);
	if (!ret)
		ret = fake_identity(NULL, &live, &restart);
	if (!ret)
		ret = config_update_staged(&update, &previous, &live, &t);
	config_update_close(&update);
	return ret;
}

static __s64 sequence(void)
{
	struct config_update_record record;
	struct config_update update;

	ASSERT_EQ(config_update_open(".", &ops, NULL, &update), 0);
	ASSERT_EQ(config_update_read(&update, &record), 0);
	config_update_close(&update);
	return record.sequence;
}

/* A suspend to RAM: the TPM resumes with its PCRs and counts a restart. */
static void resume(void)
{
	tpm.restart++;
}

/* A TPM restart without a reboot clears the PCRs as well. */
static void restart(void)
{
	tpm.restart++;
	memset(tpm.pcr, 0, sizeof(tpm.pcr));
}

static void reboot(void)
{
	tpm.reset++;
	tpm.restart = 0;
	memset(tpm.pcr, 0, sizeof(tpm.pcr));
}

/*
 * The disk boots on another TPM, as a copy onto a fresh one does: its
 * PCRs empty and its reset count the one the journal's last record has.
 */
static void move_to_tpm(__u8 id)
{
	ek_name(id, tpm.ek_name);
	tpm.restart = 0;
	memset(tpm.pcr, 0, sizeof(tpm.pcr));
}

static void write_journal_file(const char *name, const char *data)
{
	FILE *file;

	file = fopen(name, "w");
	ASSERT_TRUE(file);
	ASSERT_TRUE(fputs(data, file) >= 0);
	ASSERT_EQ(fclose(file), 0);
	ASSERT_EQ(chmod(name, 0600), 0);
}

/*
 * The journal a shirudo from before it named the TPM leaves after its
 * first init selected id, at the TPM's reset count, and the PCR it left.
 */
static void unnamed_journal(char id)
{
	char root[65], record[512], line[640];
	__u8 hash[32], event[32];

	memset(hash, id, sizeof(hash));
	hex_encode(hash, sizeof(hash), root);
	ASSERT_TRUE(strsprintf(record, sizeof(record),
			       "{\"schema\":1,\"sequence\":1,"
			       "\"reset_count\":%u,\"restart_count\":0,"
			       "\"pcr\":%d,\"kind\":%d,\"root_hash\":\"%s\","
			       "\"initial_pcr\":\"%064d\"",
			       tpm.reset, PCR, CONFIG_EVENT_BOOT, root, 0) > 0);
	ASSERT_TRUE(strsprintf(line, sizeof(line), "%s}\n", record) > 0);
	write_journal_file("events", line);
	ASSERT_TRUE(strsprintf(line, sizeof(line),
			       "%s,\"prefix\":\"/verified/config-%c\","
			       "\"pending\":false}\n", record, id) > 0);
	write_journal_file("state", line);
	ASSERT_EQ(config_measure_event(CONFIG_EVENT_BOOT, hash, event), 0);
	ASSERT_EQ(fake_pcr_extend(NULL, PCR, event), 0);
}

static void resume_keeps_pending_activation(void)
{
	__u32 extends;

	use_journal();
	ASSERT_EQ(init('A'), 0);
	tpm.fail_at = CONFIG_CHECK_EXTEND;
	ASSERT_EQ(update('B'), -ECANCELED);
	tpm.fail_at = 0;
	resume();
	extends = tpm.extends;
	EXPECT_EQ(init('B'), -EINPROGRESS);
	EXPECT_EQ(check(), -EINPROGRESS);
	EXPECT_EQ(tpm.extends, extends);
	reboot();
	EXPECT_EQ(init('B'), 0);
	EXPECT_EQ(check(), 0);
	drop_journal();
}

/* After a resume the record is of this boot, and init re-runs as in it. */
static void resume_keeps_completed_selection(void)
{
	__u32 extends;
	__s64 seq;

	use_journal();
	ASSERT_EQ(init('A'), 0);
	seq = sequence();
	resume();
	extends = tpm.extends;
	EXPECT_EQ(check(), 0);
	EXPECT_EQ(init('A'), 0);
	EXPECT_EQ(tpm.extends, extends);
	EXPECT_EQ(sequence(), seq);
	EXPECT_EQ(init('B'), -EBUSY);
	EXPECT_EQ(update('B'), 0);
	EXPECT_EQ(check(), 0);
	drop_journal();
}

/* A TPM restart clears the config PCR: refused until the reboot. */
static void restart_refuses_until_reboot(void)
{
	__u32 extends;

	use_journal();
	ASSERT_EQ(init('A'), 0);
	restart();
	extends = tpm.extends;
	EXPECT_EQ(check(), -EUCLEAN);
	EXPECT_EQ(init('A'), -EUCLEAN);
	EXPECT_EQ(tpm.extends, extends);
	reboot();
	EXPECT_EQ(init('A'), 0);
	EXPECT_EQ(check(), 0);
	drop_journal();
}

/* A stage waits for a new reset count; a resume is none. */
static void stage_waits_for_reboot(void)
{
	use_journal();
	ASSERT_EQ(init('A'), 0);
	ASSERT_EQ(stage('B'), 0);
	resume();
	EXPECT_EQ(staged(), 0);
	EXPECT_EQ(init('A'), 0);
	reboot();
	EXPECT_EQ(staged(), 1);
	EXPECT_EQ(init('B'), 0);
	EXPECT_EQ(check(), 0);
	drop_journal();
}

static void next_boot_view_ignores_obsolete_stage(void)
{
	struct config_update_target next;
	struct config_update_record current;
	struct config_update journal;

	use_journal();
	ASSERT_EQ(init('A'), 0);
	ASSERT_EQ(stage('B'), 0);
	ASSERT_EQ(config_update_open(".", &ops, NULL, &journal), 0);
	ASSERT_EQ(config_update_read(&journal, &current), 0);
	ASSERT_EQ(config_update_next_boot(&journal, &current, &next), 1);
	EXPECT_EQ(next.root_hash[0], 'B');
	ASSERT_EQ(renameat(journal.dir_fd, "next-boot", journal.dir_fd, "saved-stage"), 0);
	config_update_close(&journal);
	ASSERT_EQ(update('C'), 0);

	/* Leave the old stage on disk as a stop after completion would. */
	ASSERT_EQ(config_update_open(".", &ops, NULL, &journal), 0);
	ASSERT_EQ(renameat(journal.dir_fd, "saved-stage", journal.dir_fd, "next-boot"), 0);
	ASSERT_EQ(config_update_read(&journal, &current), 0);
	EXPECT_EQ(config_update_next_boot(&journal, &current, &next), 0);
	config_update_close(&journal);
	drop_journal();
}

/*
 * A copy onto a fresh TPM at the source's reset count is another TPM boot:
 * init activates the source's selection again, as after a reboot, and
 * refuses the runtime image's own config the record does not select.
 */
static void another_tpm_is_another_boot(void)
{
	use_journal();
	ASSERT_EQ(init('A'), 0);
	ASSERT_EQ(update('B'), 0);
	move_to_tpm(2);
	EXPECT_EQ(check(), -ESTALE);
	prepared = 0;
	EXPECT_EQ(init('A'), -EUCLEAN);
	EXPECT_EQ(init('B'), 0);
	EXPECT_EQ(prepared, 1);
	EXPECT_EQ(check(), 0);
	EXPECT_EQ(sequence(), 3);
	drop_journal();
}

/* A stage made on the source is taken by the copy's first init. */
static void another_tpm_takes_the_stage(void)
{
	use_journal();
	ASSERT_EQ(init('A'), 0);
	ASSERT_EQ(stage('B'), 0);
	move_to_tpm(2);
	EXPECT_EQ(staged(), 1);
	EXPECT_EQ(init('B'), 0);
	EXPECT_EQ(check(), 0);
	drop_journal();
}

/* An activation pending on the source completes on the copy's first boot. */
static void another_tpm_ends_a_pending_activation(void)
{
	use_journal();
	ASSERT_EQ(init('A'), 0);
	tpm.fail_at = CONFIG_CHECK_EXTEND;
	ASSERT_EQ(update('B'), -ECANCELED);
	tpm.fail_at = 0;
	move_to_tpm(2);
	EXPECT_EQ(init('B'), 0);
	EXPECT_EQ(check(), 0);
	drop_journal();
}

/*
 * A record that names no TPM is compared by its reset count alone: on the
 * same count it is of this boot, whatever the TPM, as before.
 */
static void unnamed_record_is_of_its_count(void)
{
	use_journal();
	unnamed_journal('A');
	EXPECT_EQ(check(), 0);
	EXPECT_EQ(init('A'), 0);
	EXPECT_EQ(sequence(), 1);
	move_to_tpm(2);
	EXPECT_EQ(init('A'), -EUCLEAN);
	reboot();
	EXPECT_EQ(init('A'), 0);
	EXPECT_EQ(check(), 0);
	EXPECT_EQ(sequence(), 2);
	drop_journal();
}

static const struct unit_case cases[] = {
	UNIT_CASE(resume_keeps_pending_activation),
	UNIT_CASE(resume_keeps_completed_selection),
	UNIT_CASE(restart_refuses_until_reboot),
	UNIT_CASE(stage_waits_for_reboot),
	UNIT_CASE(next_boot_view_ignores_obsolete_stage),
	UNIT_CASE(another_tpm_is_another_boot),
	UNIT_CASE(another_tpm_takes_the_stage),
	UNIT_CASE(another_tpm_ends_a_pending_activation),
	UNIT_CASE(unnamed_record_is_of_its_count),
	{}
};

UNIT_SUITE(config_update, cases);

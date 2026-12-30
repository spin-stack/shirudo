// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "identity.h"
#include "paths.h"
#include "unit.h"
#include <shirudo/enforcement.h>
#include <shirudo/pin_grant.h>

static void kernel_name_is_the_start_of_a_long_one(void)
{
	char name[BPF_OBJ_NAME_LEN] = "shirudo_bpffs_s";

	EXPECT_TRUE(guard_name_matches(name, "shirudo_bpffs_sb"));
	EXPECT_TRUE(guard_name_matches(name, "shirudo_bpffs_s"));
	EXPECT_TRUE(guard_name_matches(name, "shirudo_bpffs_s_and_more"));
	EXPECT_FALSE(guard_name_matches(name, "shirudo_bpffs_"));
	EXPECT_FALSE(guard_name_matches(name, "shirudo_bpffs_x"));
	EXPECT_FALSE(guard_name_matches(name, ""));
}

static void short_name_is_the_whole_one(void)
{
	char name[BPF_OBJ_NAME_LEN] = "shirudo_tasks";

	EXPECT_TRUE(guard_name_matches(name, "shirudo_tasks"));
	EXPECT_FALSE(guard_name_matches(name, "shirudo_task"));
	EXPECT_FALSE(guard_name_matches(name, "shirudo_tasks_"));
	EXPECT_FALSE(guard_name_matches(name, "shirudo_task_policy"));
	EXPECT_FALSE(guard_name_matches(name, "SHIRUDO_TASKS"));
}

static void unterminated_name_matches_nothing(void)
{
	char name[BPF_OBJ_NAME_LEN];

	memset(name, 'x', sizeof(name));
	EXPECT_FALSE(guard_name_matches(name, "xxxxxxxxxxxxxxx"));
	EXPECT_FALSE(guard_name_matches(name, "xxxxxxxxxxxxxxxx"));
	memset(name, 0, sizeof(name));
	EXPECT_TRUE(guard_name_matches(name, ""));
	EXPECT_FALSE(guard_name_matches(name, "x"));
}

static void state_root_requires_the_recorded_directory(void)
{
	char path[] = "/tmp/shirudo-state-XXXXXX";
	struct identity id = {};
	struct stat st;
	int root, other;

	ASSERT_TRUE(mkdtemp(path));
	root = open(path, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	ASSERT_TRUE(root >= 0);
	ASSERT_EQ(fstat(root, &st), 0);
	id.state_dev = st.st_dev;
	id.state_ino = st.st_ino;
	ASSERT_EQ(mkdirat(root, "other", 0700), 0);
	other = openat(root, "other", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	ASSERT_TRUE(other >= 0);
	EXPECT_EQ(identity_check_state_root(&id, root), 0);
	EXPECT_EQ(identity_check_state_root(&id, other), -EXDEV);
	id.state_dev++;
	EXPECT_EQ(identity_check_state_root(&id, root), -EXDEV);
	close(other);
	ASSERT_EQ(unlinkat(root, "other", AT_REMOVEDIR), 0);
	close(root);
	ASSERT_EQ(rmdir(path), 0);
}

static void unlink_grant_only_covers_one_directory(void)
{
	enum { root = 1, upatches, selected, sibling, maps, pin };

	EXPECT_EQ(pin_grant_delete(0, pin, selected, upatches, false), PIN_GRANT_DENY);
	EXPECT_EQ(pin_grant_delete(selected, pin, sibling, upatches, false), PIN_GRANT_DENY);
	EXPECT_EQ(pin_grant_delete(selected, pin, root, root, false), PIN_GRANT_DENY);
	EXPECT_EQ(pin_grant_delete(selected, upatches, root, root, true), PIN_GRANT_DENY);
	EXPECT_EQ(pin_grant_delete(selected, pin, selected, upatches, false), PIN_GRANT_ALLOW);
	EXPECT_EQ(pin_grant_delete(selected, pin, maps, selected, false), PIN_GRANT_ALLOW);
	EXPECT_EQ(pin_grant_delete(selected, maps, selected, upatches, true), PIN_GRANT_ALLOW);
	EXPECT_EQ(pin_grant_delete(selected, selected, upatches, root, true), PIN_GRANT_CONSUME);
}

/* The name of each map of the last slot fits what the kernel keeps. */
static void slot_maps_have_a_pin_and_a_name_per_slot(void)
{
	char pin[PATH_MAX], name[BPF_OBJ_NAME_LEN];

	ASSERT_EQ(policy_slot_pin(pin, sizeof(pin), 7, POLICY_SLOT_ID), 0);
	EXPECT_STREQ(pin, POLICY_SLOT_PIN "_7");
	ASSERT_EQ(policy_slot_pin(pin, sizeof(pin), 0, POLICY_SLOT_SOCKET), 0);
	EXPECT_STREQ(pin, SOCKET_POLICY_PIN "_0");
	for (enum policy_slot_map m = 0; m < POLICY_SLOT_MAPS; m++) {
		ASSERT_EQ(policy_slot_map_name(name, sizeof(name),
					       POLICY_SLOTS - 1, m), 0);
		EXPECT_EQ(policy_slot_pin(pin, sizeof(pin), POLICY_SLOTS, m),
			  -EINVAL);
		EXPECT_EQ(policy_slot_map_name(name, sizeof(name),
					       POLICY_SLOTS, m), -EINVAL);
	}
	EXPECT_STREQ(name, "policy_slot_31");
}

static const struct unit_case cases[] = {
	UNIT_CASE(unlink_grant_only_covers_one_directory),
	UNIT_CASE(state_root_requires_the_recorded_directory),
	UNIT_CASE(kernel_name_is_the_start_of_a_long_one),
	UNIT_CASE(short_name_is_the_whole_one),
	UNIT_CASE(unterminated_name_matches_nothing),
	UNIT_CASE(slot_maps_have_a_pin_and_a_name_per_slot),
	{}
};

UNIT_SUITE(identity, cases);

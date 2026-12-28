// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

#include <shirudo/misc.h>

#include "kallsyms.h"
#include "unit.h"

static const char table[] =
	"ffffffff81000000 T _stext\n"
	"ffffffff81000100 t both\n"
	"ffffffff81000200 D data_of_the_kernel\n"
	"ffffffff81000300 W only_kernel\n"
	"ffffffff81000400 w twice\n"
	"ffffffff81000500 w twice\n"
	"ffffffffc0000100 t both\t[a_module]\n"
	"ffffffffc0000200 T data_of_the_kernel\t[a_module]\n"
	"ffffffffc0000300 t only_module\t[a_module]\n";

static const char fdinfo[] =
	"pos:\t0\nflags:\t02000000\nlink_type:\tkprobe_multi\n"
	"prog_tag:\ta04f5eef06a7f555\n"
	"kprobe_cnt:\t3\nmissed:\t0\n"
	"cookie\t func\n"
	"0\t vfs_read+0x0/0x3b0\n"
	"0\t raw_init+0x0/0x90 [can_raw]\n"
	"7\t vfs_write+0x4/0x4f0\n";

static FILE *open_text(const char *text)
{
	FILE *f = fmemopen((char *)text, strlen(text), "r");

	ASSERT_TRUE(f);
	return f;
}

static int count_in(const char *text, const char *const *names, __u32 nr)
{
	FILE *f = open_text(text);
	int ret = kallsyms_count_in(f, names, nr);

	fclose(f);
	return ret;
}

static int count_linked(const char *text, __u32 nr)
{
	FILE *f = open_text(text);
	int ret = kprobe_multi_count_in(f, nr);

	fclose(f);
	return ret;
}

static void a_function_of_a_module_is_not_the_kernels(void)
{
	static const char *const names[] = {
		"_stext", "absent", "both", "data_of_the_kernel", "only_kernel",
		"only_module", "twice",
	};
	static const int kernels[] = { 1, 0, 1, 0, 1, 0, 1 };
	size_t i;

	EXPECT_EQ(count_in(table, names, ARRAY_SIZE(names)), 4);
	for (i = 0; i < ARRAY_SIZE(names); i++)
		EXPECT_EQ(count_in(table, &names[i], 1), kernels[i]);
}

/* Those of the modules are found by position, which an unload changes. */
static void nothing_is_read_of_the_modules(void)
{
	static const char *const names[] = { "both", "only_module" };
	static const char text[] =
		"ffffffff81000100 t both\n"
		"ffffffffc0000100 t both\t[a_module]\n"
		"a line it does not read\n";

	EXPECT_EQ(count_in(text, names, ARRAY_SIZE(names)), 1);
}

static void a_line_in_another_format_fails(void)
{
	static const char *const lines[] = {
		"\n", "ffffffff81000100\n", "ffffffff81000100 t\n",
		"ffffffff81000100 t ", "ffffffff81000100 tt both\n",
		"ffffffff81000100g t both\n", " t both\n",
		"1ffffffff81000100 t both\n",
		"\nffffffff81000100 t both\n",
	};
	static const char *const name = "both";
	size_t i;

	for (i = 0; i < ARRAY_SIZE(lines); i++)
		EXPECT_EQ(count_in(lines[i], &name, 1), -EINVAL);
}

/* Read as a kernel that has none of the names, it would let any link pass. */
static void a_table_without_the_kernels_own_fails(void)
{
	static const char *const name = "both";
	FILE *f = fopen("/dev/null", "r");

	ASSERT_TRUE(f);
	EXPECT_EQ(kallsyms_count_in(f, &name, 1), -EINVAL);
	fclose(f);
	EXPECT_EQ(count_in("ffffffffc0000100 t both\t[a_module]\n", &name, 1),
		  -EINVAL);
	EXPECT_EQ(count_in("ffffffff81000200 D both\n", &name, 1), -EINVAL);
}

static void a_link_is_at_the_functions_its_fdinfo_lists(void)
{
	EXPECT_EQ(count_linked(fdinfo, 3), 2);
	EXPECT_EQ(count_linked("cookie\t func\n0\t raw_init+0x0/0x90 [can_raw]\n", 1), 0);
}

static void an_fdinfo_without_every_function_fails(void)
{
	EXPECT_EQ(count_linked(fdinfo, 2), -EINVAL);
	EXPECT_EQ(count_linked(fdinfo, 4), -EINVAL);
	EXPECT_EQ(count_linked("kprobe_cnt:\t1\nmissed:\t0\n", 1), -EINVAL);
	EXPECT_EQ(count_linked("cookie\t func\n0\t 0xffffffffc0000100\n", 1), -EINVAL);
	EXPECT_EQ(count_linked("cookie\t func\nvfs_read+0x0/0x3b0\n", 1), -EINVAL);
}

/* Gives the text once, and then fails. */
static ssize_t read_once(void *cookie, char *buf, size_t size)
{
	const char **text = cookie;
	size_t len = *text ? strlen(*text) : 0;

	if (!len || len > size) {
		errno = EIO;
		return -1;
	}
	memcpy(buf, *text, len);
	*text = NULL;
	return (ssize_t)len;
}

static void a_read_that_fails_is_not_the_end(void)
{
	static const cookie_io_functions_t io = { .read = read_once };
	static const char *const name = "both";
	const char *text = "ffffffff81000100 t other\n";
	FILE *f = fopencookie(&text, "r", io);

	ASSERT_TRUE(f);
	EXPECT_EQ(kallsyms_count_in(f, &name, 1), -EIO);
	fclose(f);
	text = "cookie\t func\n0\t vfs_read+0x0/0x3b0\n";
	f = fopencookie(&text, "r", io);
	ASSERT_TRUE(f);
	EXPECT_EQ(kprobe_multi_count_in(f, 1), -EIO);
	fclose(f);
}

static void a_mount_over_proc_is_not_read(void)
{
	static const char *const name = "vfs_read";
	int fd;

	if (geteuid())
		unit_skip("needs root to mount");
	if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL))
		unit_skip("no private mount namespace");
	fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(mount("tmpfs", "/proc", "tmpfs", 0, NULL), 0);
	EXPECT_EQ(kallsyms_count(&name, 1), 1);
	/* The fdinfo is there, and lists nothing. */
	EXPECT_EQ(kprobe_multi_count(fd, 0), 0);
	EXPECT_EQ(kprobe_multi_count(fd, 1), -EINVAL);
	close(fd);
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_function_of_a_module_is_not_the_kernels),
	UNIT_CASE(nothing_is_read_of_the_modules),
	UNIT_CASE(a_line_in_another_format_fails),
	UNIT_CASE(a_table_without_the_kernels_own_fails),
	UNIT_CASE(a_link_is_at_the_functions_its_fdinfo_lists),
	UNIT_CASE(an_fdinfo_without_every_function_fails),
	UNIT_CASE(a_read_that_fails_is_not_the_end),
	UNIT_CASE(a_mount_over_proc_is_not_read),
	{}
};

UNIT_SUITE(kallsyms, cases);

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Runs a unit suite in TAP, each case in a child so one crash fails it alone.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>

#ifdef UNIT_GCOV
#include <gcov.h>
#endif
#ifdef UNIT_MSAN
#include <dirent.h>
#include <sanitizer/msan_interface.h>
#include <linux/bpf.h>
#endif

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "unit.h"
#ifdef UNIT_MSAN
#include "unit_msan.h"
#endif

#define UNIT_TIMEOUT	60
#define UNIT_SKIPPED	77
#define UNIT_REASON_MAX	256

static int unit_failed;
static char *unit_reason;

void unit_tmpdir_enter(struct unit_tmpdir *tmpdir, const char *prefix)
{
	const char *parent = getenv("TMPDIR");

	ASSERT_TRUE(strsprintf(tmpdir->name, sizeof(tmpdir->name),
			       "%s-XXXXXX", prefix) > 0);
	ASSERT_EQ(chdir(parent && *parent ? parent : "/tmp"), 0);
	tmpdir->parent_fd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
	ASSERT_TRUE(tmpdir->parent_fd >= 0);
	ASSERT_TRUE(mkdtemp(tmpdir->name));
	ASSERT_EQ(chdir(tmpdir->name), 0);
}

void unit_tmpdir_leave(struct unit_tmpdir *tmpdir)
{
	ASSERT_EQ(fchdir(tmpdir->parent_fd), 0);
	EXPECT_EQ(unlinkat(tmpdir->parent_fd, tmpdir->name, AT_REMOVEDIR), 0);
	close(tmpdir->parent_fd);
}

void unit_fail(const char *file, int line, const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "%s:%d: ", file, line);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	unit_failed = 1;
}

void unit_fail_mem(const char *file, int line, const char *what,
		   const void *a, const void *b, size_t len)
{
	const __u8 *x = a, *y = b;
	size_t i = 0;

	while (i < len && x[i] == y[i])
		i++;
	unit_fail(file, line, "%s: differ at byte %zu of %zu: %02x vs %02x",
		  what, i, len, x[i], y[i]);
}

static __noreturn void unit_exit(int status)
{
	fflush(stdout);
	fflush(stderr);
#ifdef UNIT_GCOV
	__gcov_dump();
#endif
	_exit(status);
}

void unit_abort(void)
{
	unit_exit(1);
}

void unit_skip(const char *reason)
{
	size_t n = strlen(reason);

	if (n >= UNIT_REASON_MAX)
		n = UNIT_REASON_MAX - 1;
	memcpy(unit_reason, reason, n);
	unit_reason[n] = '\0';
	unit_exit(UNIT_SKIPPED);
}

#ifdef UNIT_MSAN
/*
 * MemorySanitizer intercepts scandir() and not scandirat(), so it takes
 * the entries libc read there as never written. As that interceptor
 * does, this unpoisons each entry before the caller's filter reads it,
 * and the list before the caller does. A comparison other than libc's
 * own would still read libc's copies of the entries poisoned.
 */
static scan_filter_fn scan_filter;

static void dirent_unpoison(const struct dirent *e)
{
	__msan_unpoison(&e->d_reclen, sizeof(e->d_reclen));
	__msan_unpoison(e, e->d_reclen);
}

static int filter_unpoisoned(const struct dirent *e)
{
	dirent_unpoison(e);
	return scan_filter(e);
}

int __wrap_scandirat64(int dirfd, const char *path, struct dirent ***names,
		       scan_filter_fn filter, scan_compar_fn compar)
{
	int n, i;

	scan_filter = filter;
	n = __real_scandirat64(dirfd, path, names,
			       filter ? filter_unpoisoned : NULL, compar);
	if (n < 0)
		return n;
	__msan_unpoison(names, sizeof(*names));
	__msan_unpoison(*names, (size_t)n * sizeof(**names));
	for (i = 0; i < n; i++)
		dirent_unpoison((*names)[i]);
	return n;
}

/* bpf(2) has no interceptor: unpoison the BTF and the name it wrote. */
int __wrap_bpf_btf_get_info_by_fd(int fd, struct bpf_btf_info *info, __u32 *len)
{
	__u32 btf_room = info->btf_size, name_room = info->name_len;
	int ret = __real_bpf_btf_get_info_by_fd(fd, info, len);

	if (ret)
		return ret;
	if (info->btf)
		__msan_unpoison((void *)(uintptr_t)info->btf,
				min(info->btf_size, btf_room));
	if (info->name)
		__msan_unpoison((void *)(uintptr_t)info->name,
				min(info->name_len + 1, name_room));
	return 0;
}
#endif

/* A failing case's stderr comes back as TAP diagnostics. */
static void replay(int fd)
{
	char buf[4096];
	int bol = 1;
	ssize_t n;

	if (lseek(fd, 0, SEEK_SET) < 0)
		return;
	while ((n = read(fd, buf, sizeof(buf))) > 0) {
		for (ssize_t i = 0; i < n; i++) {
			if (bol)
				fputs("# ", stdout);
			fputc(buf[i], stdout);
			bol = buf[i] == '\n';
		}
	}
	if (!bol)
		fputc('\n', stdout);
}

static int run_case(const struct unit_case *c, size_t nr)
{
	int fd, status;
	pid_t pid;

	fd = memfd_create("unit-stderr", MFD_CLOEXEC);
	if (fd < 0) {
		printf("not ok %zu - %s # memfd: %s\n", nr, c->name,
		       strerror(errno));
		return 1;
	}
	unit_reason[0] = '\0';
	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0) {
		printf("not ok %zu - %s # fork: %s\n", nr, c->name,
		       strerror(errno));
		close(fd);
		return 1;
	}
	if (pid == 0) {
		dup2(fd, STDERR_FILENO);
		alarm(UNIT_TIMEOUT);
		c->run();
		unit_exit(unit_failed ? 1 : 0);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			status = -1;
			break;
		}
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
		printf("ok %zu - %s\n", nr, c->name);
		close(fd);
		return 0;
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == UNIT_SKIPPED) {
		printf("ok %zu - %s # SKIP %s\n", nr, c->name, unit_reason);
		close(fd);
		return 0;
	}
	printf("not ok %zu - %s\n", nr, c->name);
	if (WIFSIGNALED(status))
		printf("# %s\n", WTERMSIG(status) == SIGALRM ?
		       "timed out" : strsignal(WTERMSIG(status)));
	replay(fd);
	close(fd);
	return 1;
}

int main(int argc, char **argv)
{
	const char *only = argc > 1 ? argv[1] : NULL;
	size_t nr = 0, failed = 0;

	unit_reason = mmap(NULL, UNIT_REASON_MAX, PROT_READ | PROT_WRITE,
			   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (unit_reason == MAP_FAILED) {
		printf("Bail out! mmap: %s\n", strerror(errno));
		return 1;
	}
	printf("# %s\n", unit_suite.name);
	for (const struct unit_case *c = unit_suite.cases; c->name; c++) {
		if (only && !str_contains(c->name, only))
			continue;
		failed += run_case(c, ++nr);
	}
	printf("1..%zu\n", nr);
	return failed ? 1 : 0;
}

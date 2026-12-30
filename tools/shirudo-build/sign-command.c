// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The command SHIRUDO_SIGN_COMMAND names, which signs for a key held
 * elsewhere. It lives here, not in util/sign.c, because only the
 * operator's program runs another.
 */

#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <shirudo/misc.h>

#include "util/io.h"
#include "util/log.h"
#include "util/malloc.h"
#include "util/sign.h"

extern char **environ;

const char *sign_command(void)
{
	const char *command = getenv(SIGN_COMMAND_ENV);

	return command && *command ? command : NULL;
}

/*
 * The bytes reach the command from a memfd rather than a pipe, so a
 * command that exits without reading them cannot leave shirudo-build
 * blocked in a write or killed by SIGPIPE. The spawn points the
 * command's stdin and stdout at them, which clears close-on-exec on
 * those two alone.
 */
static int sign_command_spawn(int in, int out, pid_t *pid)
{
	posix_spawn_file_actions_t actions;
	const char *argv[4];
	int ret;

	argv[0] = "sh";
	argv[1] = "-c";
	argv[2] = sign_command();
	argv[3] = NULL;
	ret = posix_spawn_file_actions_init(&actions);
	if (ret)
		return -ret;
	ret = posix_spawn_file_actions_adddup2(&actions, in, STDIN_FILENO);
	if (!ret)
		ret = posix_spawn_file_actions_adddup2(&actions, out,
						       STDOUT_FILENO);
	if (!ret)
		ret = posix_spawn(pid, "/bin/sh", &actions, NULL,
				  (char *const *)argv, environ);
	posix_spawn_file_actions_destroy(&actions);
	return -ret;
}

/* Whether the command exited 0; reports how it ended otherwise. */
static bool sign_command_succeeded(int status)
{
	if (WIFEXITED(status) && !WEXITSTATUS(status))
		return true;
	if (WIFEXITED(status))
		pr_err("sign: %s exited with status %d", SIGN_COMMAND_ENV,
		       WEXITSTATUS(status));
	else
		pr_err("sign: %s was killed by signal %d", SIGN_COMMAND_ENV,
		       WTERMSIG(status));
	return false;
}

int sign_command_run(const void *tbs, size_t tbs_len,
		     __u8 sig[MLDSA87_SIG_LEN])
{
	int in, status, out[2] = { -1, -1 };
	__u8 *written = NULL;
	size_t len = 0;
	pid_t pid;
	int ret;

	in = memfd_create("shirudo-sign", MFD_CLOEXEC);
	if (in < 0)
		return -errno;
	ret = write_complete(in, tbs, tbs_len);
	if (!ret && lseek(in, 0, SEEK_SET))
		ret = -errno;
	if (!ret && pipe2(out, O_CLOEXEC))
		ret = -errno;
	if (!ret)
		ret = sign_command_spawn(in, out[1], &pid);
	close(in);
	if (out[1] >= 0)
		close(out[1]);
	if (ret) {
		pr_err("sign: cannot run %s: %s", SIGN_COMMAND_ENV,
		       strerror(-ret));
		goto out;
	}
	ret = read_stream(out[0], MLDSA87_SIG_LEN, &written, &len);
	/* Closed first: a command still writing gets EPIPE, not a reader that waits. */
	close(out[0]);
	out[0] = -1;
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			ret = -errno;
			pr_err("sign: cannot wait for %s: %s", SIGN_COMMAND_ENV,
			       strerror(-ret));
			goto out;
		}
	}
	/*
	 * Too long is reported before how the command ended: closing the
	 * pipe on it is what kills a command still writing.
	 */
	if (ret == -EFBIG || (!ret && len != MLDSA87_SIG_LEN &&
			      sign_command_succeeded(status))) {
		pr_err("sign: %s wrote %s bytes, not the %u of an ML-DSA-87 signature",
		       SIGN_COMMAND_ENV, ret ? "more" : "fewer",
		       MLDSA87_SIG_LEN);
		ret = -EINVAL;
	} else if (!sign_command_succeeded(status)) {
		ret = -EIO;
	} else if (ret) {
		pr_err("sign: cannot read the signature from %s: %s",
		       SIGN_COMMAND_ENV, strerror(-ret));
	} else {
		memcpy(sig, written, MLDSA87_SIG_LEN);
	}
out:
	if (out[0] >= 0)
		close(out[0]);
	xfree(written, len + 1);
	return ret;
}

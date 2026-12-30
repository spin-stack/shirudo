// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * util/java_attach.c against a process that stands in for a JVM: it maps
 * a file named libjvm.so executable, handles SIGQUIT, and on one opens
 * the listener socket in /tmp that HotSpot would.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "testing/helper/java-attach-jvm.h"
#include "util/java_attach.h"
#include "java_attach_test.h"
#include "unit.h"

#define NO_PROPERTY	"0\n#Fri Nov 27 10:31:34 UTC 2026\nuser.dir=/\n"

#define DIR_TEMPLATE	"/tmp/shirudo-unit-java-attach-XXXXXX"

static char dir[sizeof(DIR_TEMPLATE)];
static char jar[sizeof(dir) + sizeof("/agent.jar")];
static char libjvm[sizeof(dir) + sizeof("/libjvm.so")];

static void make_files(void)
{
	int fd;

	strscpy_literal(dir, DIR_TEMPLATE);
	ASSERT_TRUE(mkdtemp(dir));
	ASSERT_TRUE(strsprintf(jar, sizeof(jar), "%s/agent.jar", dir) > 0);
	ASSERT_TRUE(strsprintf(libjvm, sizeof(libjvm), "%s/libjvm.so", dir) > 0);
	fd = open(jar, O_WRONLY | O_CREAT, 0644);
	ASSERT_TRUE(fd >= 0);
	close(fd);
	fd = open(libjvm, O_RDWR | O_CREAT, 0755);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(ftruncate(fd, FAKE_JVM_PAGE), 0);
	close(fd);
}

static void remove_files(void)
{
	unlink(jar);
	unlink(libjvm);
	rmdir(dir);
}

static pid_t fake_jvm_start(const struct fake_jvm *fake)
{
	char ready_fd[24], libjvm_fd[24], state;
	int ready[2], fd = -1;
	ssize_t n;
	pid_t pid;

	if (fake->maps_libjvm) {
		fd = open(libjvm, O_RDONLY);
		ASSERT_TRUE(fd >= 0);
	}
	ASSERT_EQ(pipe(ready), 0);
	ASSERT_TRUE(strsprintf(ready_fd, sizeof(ready_fd), "%d", ready[1]) > 0);
	ASSERT_TRUE(strsprintf(libjvm_fd, sizeof(libjvm_fd), "%d", fd) > 0);
	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (!pid) {
		close(ready[0]);
		execl(JAVA_ATTACH_JVM, JAVA_ATTACH_JVM, ready_fd, jar, libjvm_fd,
		      fake->handles_quit ? "1" : "0",
		      fake->properties ?: "", fake->answer ?: "", (char *)NULL);
		perror(JAVA_ATTACH_JVM);
		_exit(FAKE_FAILED);
	}
	if (fd >= 0)
		close(fd);
	close(ready[1]);
	n = read(ready[0], &state, 1);
	close(ready[0]);
	if (n != 1 || state != FAKE_READY) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		remove_files();
		if (n == 1 && state == FAKE_NOT_EXECUTABLE)
			unit_skip("/tmp maps no file executable");
		ASSERT_EQ(n, 1);
		ASSERT_EQ(state, FAKE_READY);
	}
	return pid;
}

/*
 * The status the stand-in left with, waited for when it answered and so
 * is leaving, or -1 for one still running, which is ended.
 */
static int fake_jvm_end(pid_t pid, bool leaving)
{
	int status;

	if (waitpid(pid, &status, leaving ? 0 : WNOHANG) == pid)
		return WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
	return -1;
}

struct seen {
	size_t			n;
	struct java_attach_event	ev;
};

static void see(const struct java_attach_event *ev, void *ctx)
{
	struct seen *seen = ctx;

	seen->n++;
	seen->ev = *ev;
}

static struct seen attach(const struct fake_jvm *fake, int *left)
{
	struct seen seen = {};
	bool answered;
	pid_t pid;

	make_files();
	pid = fake_jvm_start(fake);
	EXPECT_EQ(java_attach_pids(&pid, 1, jar, PROPERTY, see, &seen), 0);
	answered = seen.n && seen.ev.result != JAVA_ATTACH_RESULT_NO_LISTENER;
	*left = fake_jvm_end(pid, answered);
	remove_files();
	if (seen.n)
		EXPECT_EQ(seen.ev.pid, pid);
	return seen;
}

static void jvm_loads_the_agent(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= NO_PROPERTY,
		.answer		= "0\nreturn code: 0\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_LOADED);
	EXPECT_EQ(left, FAKE_OK);
}

static void failed_agentmain_is_reported_with_its_code(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= NO_PROPERTY,
		.answer		= "0\nreturn code: -1\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_AGENT_FAILED);
	EXPECT_EQ(seen.ev.code, -1);
	EXPECT_EQ(left, FAKE_OK);
}

static void refusal_is_reported(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= NO_PROPERTY,
		.answer		= "100\nDynamic agent loading is not enabled\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_REFUSED);
	EXPECT_EQ(seen.ev.code, 100);
	EXPECT_EQ(left, FAKE_OK);
}

/* SIGQUIT would end it. */
static void process_that_is_no_jvm_is_left_alone(void)
{
	const struct fake_jvm fake = {};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	EXPECT_EQ(seen.n, 0);
	EXPECT_EQ(left, -1);
}

static void jvm_without_a_quit_handler_is_not_signalled(void)
{
	const struct fake_jvm fake = { .maps_libjvm = true };
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_NO_LISTENER);
	EXPECT_EQ(left, -1);
}

static void jvm_with_the_property_is_not_asked_again(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= "0\nuser.dir=/\n" PROPERTY "\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_PRESENT);
	EXPECT_EQ(left, FAKE_OK);
}

/* It runs the agent of an earlier load, and would run that one's agentmain again. */
static void jvm_with_another_payload_is_not_asked(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= "0\nshirudo.agent.unit=0e\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_OLDER);
	EXPECT_EQ(left, FAKE_OK);
}

/* Properties cut in the agent's line, or refused, say nothing: the JVM is asked. */
static void jvm_whose_properties_say_nothing_is_asked(void)
{
	struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= "0\n" PROPERTY,
		.answer		= "0\nreturn code: 0\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_LOADED);
	EXPECT_EQ(left, FAKE_OK);
	fake.properties = "101\nunsupported\n";
	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_LOADED);
	EXPECT_EQ(left, FAKE_OK);
}

/* The JVM to end once shirudo is connected to it, and before it writes. */
static pid_t ends_connected;

int __wrap_getsockopt(int fd, int level, int opt, void *val, socklen_t *len)
{
	int ret = __real_getsockopt(fd, level, opt, val, len);
	struct pollfd closed = { .fd = fd };

	if (ends_connected) {
		EXPECT_EQ(kill(ends_connected, SIGKILL), 0);
		EXPECT_EQ(poll(&closed, 1, -1), 1);
		EXPECT_TRUE(closed.revents & POLLHUP);
		ends_connected = 0;
	}
	return ret;
}

static void jvm_that_closes_the_connection_ends_only_its_attach(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= NO_PROPERTY,
	};
	struct seen seen = {};
	pid_t pid;

	make_files();
	pid = fake_jvm_start(&fake);
	ends_connected = pid;
	EXPECT_EQ(java_attach_pids(&pid, 1, jar, PROPERTY, see, &seen), 0);
	EXPECT_EQ(ends_connected, 0);
	EXPECT_EQ(fake_jvm_end(pid, true), -SIGKILL);
	remove_files();
	EXPECT_TRUE(!seen.n || seen.ev.result == JAVA_ATTACH_RESULT_ERROR);
}

static void jar_must_be_there_and_absolute(void)
{
	struct seen seen = {};
	pid_t pid = getpid();

	EXPECT_EQ(java_attach_pids(&pid, 1, "/nonexistent/agent.jar", PROPERTY, see, &seen),
		  -ENOENT);
	EXPECT_EQ(java_attach_pids(&pid, 1, "agent.jar", PROPERTY, see, &seen), -EINVAL);

	EXPECT_EQ(seen.n, 0);
}

static const struct unit_case cases[] = {
	UNIT_CASE(jvm_loads_the_agent),
	UNIT_CASE(failed_agentmain_is_reported_with_its_code),
	UNIT_CASE(refusal_is_reported),
	UNIT_CASE(process_that_is_no_jvm_is_left_alone),
	UNIT_CASE(jvm_without_a_quit_handler_is_not_signalled),
	UNIT_CASE(jvm_with_the_property_is_not_asked_again),
	UNIT_CASE(jvm_with_another_payload_is_not_asked),
	UNIT_CASE(jvm_whose_properties_say_nothing_is_asked),
	UNIT_CASE(jvm_that_closes_the_connection_ends_only_its_attach),
	UNIT_CASE(jar_must_be_there_and_absolute),
	{}
};

UNIT_SUITE(java_attach, cases);

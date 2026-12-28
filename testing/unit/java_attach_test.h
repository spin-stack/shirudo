/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_JAVA_ATTACH_H
#define SHIRUDO_TEST_JAVA_ATTACH_H

#include <sys/socket.h>

int __wrap_getsockopt(int fd, int level, int opt, void *val, socklen_t *len);
int __real_getsockopt(int fd, int level, int opt, void *val, socklen_t *len);

#endif /* SHIRUDO_TEST_JAVA_ATTACH_H */

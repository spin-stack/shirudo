/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_TREE_NODE_H
#define SHIRUDO_TEST_TREE_NODE_H

#include "util/bpm_tree.h"

int __real_open_trusted(const char *path, int flags);
int __wrap_open_trusted(const char *path, int flags);
const char *__wrap_get_cert_path(void);
int __wrap_tree_state_read(struct tree_state *out);

#endif /* SHIRUDO_TEST_TREE_NODE_H */

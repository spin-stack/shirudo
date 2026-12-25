// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * bpm tree sync --dry-run as a node with the TPM SHIRUDO_TPM_TCTI names
 * makes it, without a node: the subscription, the certificate and the
 * tree the node follows come from the command line in place of /etc and
 * /var, and the publication from a registry.
 *
 *   test-tree-node name
 *   test-tree-node sync <upatch-tree.conf> <cert.der> [<tree-id>]
 *
 * name prints the name of the TPM's attestation key, which sync holds the
 * publication to.
 */

#include "../../builtin-bpm.c"

#include "tree-node.h"

static const char *conf_path, *cert_path, *follows;

int __wrap_open_trusted(const char *path, int flags)
{
	int fd;

	if (strcmp(path, BPM_TREE_ETC_PATH))
		return __real_open_trusted(path, flags);
	fd = open(conf_path, flags | O_CLOEXEC);
	return fd < 0 ? -errno : fd;
}

const char *__wrap_get_cert_path(void)
{
	return cert_path;
}

/* A node that follows a tree has processed one operation of it. */
int __wrap_tree_state_read(struct tree_state *out)
{
	*out = (struct tree_state){};
	if (!follows)
		return -ENOENT;
	tree_state_start(out, follows);
	out->generation = 1;
	out->last_seq = 1;
	out->head_seq = 1;
	return 0;
}

static int print_name(void)
{
	char hex[2 * TPM_NAME_LEN + 1];
	__u8 ak_name[TPM_NAME_LEN];

	if (tree_node_name(ak_name))
		return 1;
	hex_encode(ak_name, sizeof(ak_name), hex);
	puts(hex);
	return 0;
}

int main(int argc, const char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "name"))
		return print_name();
	if (argc < 4 || argc > 5 || strcmp(argv[1], "sync"))
		return 2;
	conf_path = argv[2];
	cert_path = argv[3];
	follows = argc == 5 ? argv[4] : NULL;
	return tree_follow(true, NULL) ? 1 : 0;
}

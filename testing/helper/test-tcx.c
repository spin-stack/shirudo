// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

/*
 * test-tcx query <dev> <ingress|egress>: the ids of the programs on the
 * device's tcx chain, head first, one a line.
 * test-tcx denied <dev> <ingress|egress>: exit 0 when a task without
 * runtime authority can neither take the head program's descriptor nor
 * detach or replace it, and the chain is as it was.
 */
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>

#define CHAIN_MAX	64

static int chain(int ifindex, enum bpf_attach_type type, __u32 *ids,
		 __u32 *count)
{
	LIBBPF_OPTS(bpf_prog_query_opts, opts, .prog_ids = ids,
		    .count = CHAIN_MAX);

	if (bpf_prog_query_opts(ifindex, type, &opts))
		return -errno;
	*count = opts.count;
	return 0;
}

int main(int argc, char **argv)
{
	__u32 ids[CHAIN_MAX], after[CHAIN_MAX], count, count_after, i;
	enum bpf_attach_type type;
	int ifindex, fd;

	if (argc != 4)
		return 2;
	ifindex = (int)if_nametoindex(argv[2]);
	if (!ifindex)
		return 2;
	if (!strcmp(argv[3], "ingress"))
		type = BPF_TCX_INGRESS;
	else if (!strcmp(argv[3], "egress"))
		type = BPF_TCX_EGRESS;
	else
		return 2;
	if (chain(ifindex, type, ids, &count))
		return 2;
	if (!strcmp(argv[1], "query")) {
		for (i = 0; i < count; i++)
			printf("%u\n", ids[i]);
		return 0;
	}
	if (strcmp(argv[1], "denied") || !count)
		return 2;
	fd = bpf_prog_get_fd_by_id(ids[0]);
	if (fd >= 0) {
		close(fd);
		fprintf(stderr, "tc program descriptor acquisition was allowed\n");
		return 1;
	}
	if (errno != EACCES ||
	    bpf_link_create(-1, ifindex, type, NULL) != -EACCES ||
	    bpf_link_detach(-1) != -EACCES ||
	    bpf_prog_detach_opts(-1, ifindex, type, NULL) != -EACCES)
		return 1;
	if (chain(ifindex, type, after, &count_after))
		return 1;
	return count == count_after && !memcmp(ids, after, count * sizeof(*ids)) ?
	       0 : 1;
}

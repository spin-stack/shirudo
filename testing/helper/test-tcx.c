// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

/*
 * test-tcx query <dev> <ingress|egress>: the ids of the programs on the
 * device's tcx chain, head first, one a line.
 * test-tcx denied <dev> <ingress|egress>: exit 0 when a task without
 * runtime authority can neither take the head program's descriptor nor
 * detach or replace it, and the chain is as it was.
 * test-tcx cls-bpf <dev> <ingress|egress>: exit 0 when a task without
 * runtime authority cannot take the head program's descriptor by id, so
 * it has none to hand cls_bpf in a tc netlink request; exit 1 when it
 * took one, after sending that request for the device's clsact hook.
 */
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/netlink.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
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

struct tc_request {
	struct nlmsghdr	n;
	struct tcmsg	t;
	char		attrs[128];
};

static struct nlattr *put_attr(struct tc_request *req, __u16 type,
			       const void *data, __u16 len)
{
	struct nlattr *a = (void *)((char *)req + NLMSG_ALIGN(req->n.nlmsg_len));

	a->nla_type = type;
	a->nla_len = NLA_HDRLEN + len;
	if (len)
		memcpy((char *)a + NLA_HDRLEN, data, len);
	req->n.nlmsg_len = NLMSG_ALIGN(req->n.nlmsg_len) + NLA_ALIGN(a->nla_len);
	return a;
}

/* What `tc filter add dev <dev> <dir> bpf da fd <fd>` sends. */
static int cls_bpf_attach(int ifindex, enum bpf_attach_type type, int fd)
{
	struct tc_request req = {
		.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)),
		.n.nlmsg_type = RTM_NEWTFILTER,
		.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE |
				 NLM_F_EXCL,
		.t.tcm_family = AF_UNSPEC,
		.t.tcm_ifindex = ifindex,
		.t.tcm_parent = TC_H_MAKE(TC_H_CLSACT,
					  type == BPF_TCX_INGRESS ?
					  TC_H_MIN_INGRESS : TC_H_MIN_EGRESS),
		.t.tcm_info = TC_H_MAKE(1U << 16, htons(ETH_P_ALL)),
	};
	__u32 prog_fd = (__u32)fd, flags = TCA_BPF_FLAG_ACT_DIRECT;
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	char reply[512];
	struct nlmsghdr *h = (void *)reply;
	struct nlattr *opts;
	ssize_t len;
	int sock, ret;

	put_attr(&req, TCA_KIND, "bpf", sizeof("bpf"));
	opts = put_attr(&req, TCA_OPTIONS | NLA_F_NESTED, NULL, 0);
	put_attr(&req, TCA_BPF_FD, &prog_fd, sizeof(prog_fd));
	put_attr(&req, TCA_BPF_FLAGS, &flags, sizeof(flags));
	opts->nla_len = (__u16)((char *)&req + req.n.nlmsg_len - (char *)opts);
	sock = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (sock < 0)
		return -errno;
	if (sendto(sock, &req, req.n.nlmsg_len, 0, (void *)&kernel,
		   sizeof(kernel)) < 0) {
		ret = -errno;
		close(sock);
		return ret;
	}
	len = recv(sock, reply, sizeof(reply), 0);
	ret = len < 0 ? -errno : -EPROTO;
	close(sock);
	if (len >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)) &&
	    h->nlmsg_type == NLMSG_ERROR)
		ret = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
	return ret;
}

static int cls_bpf_denied(int ifindex, enum bpf_attach_type type, __u32 id)
{
	int fd, ret;

	fd = bpf_prog_get_fd_by_id(id);
	if (fd < 0)
		return errno == EACCES ? 0 : 2;
	ret = cls_bpf_attach(ifindex, type, fd);
	close(fd);
	if (ret)
		fprintf(stderr, "took the tc program descriptor; cls_bpf refused it: %s\n",
			strerror(-ret));
	else
		fprintf(stderr, "took the tc program descriptor; cls_bpf runs it\n");
	return 1;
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
	if (!count)
		return 2;
	if (!strcmp(argv[1], "cls-bpf"))
		return cls_bpf_denied(ifindex, type, ids[0]);
	if (strcmp(argv[1], "denied"))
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

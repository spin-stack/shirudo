// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * app-sandbox: a task that carries a sandbox's policy bit executes only
 * the files its sandbox names, connects only to the networks it names,
 * and does not create, rename or open for writing a file whose name
 * matches a pattern it denies. The rules are those of the config upatches
 * in the slots of sandbox_slots, app-sandbox-policy in slot 0 and one per
 * application in the others; each restricts the sandboxes it names, and
 * a sandbox no config names is restricted in nothing.
 */
#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "policy.h"
#include "sandbox.h"

char _license[] SEC("license") = "Dual BSD/GPL";

#define EACCES			13
#define AF_UNSPEC		0
#define AF_INET			2
#define AF_INET6		10
#define AF_PACKET		17
#define SOCK_RAW		3
#define SOCK_TYPE_MASK		0xf
#define FMODE_WRITE		0x2
#define ATTR_SIZE		0x8
#define NAME_MAX		255

/* An address in network byte order, IPv4 as ::ffff:a.b.c.d. */
union sandbox_addr {
	__u8	bytes[16];
	__be32	words[4];
	__u64	halves[2];
};

/*
 * Slot 0 takes app-sandbox-policy, the others a config each. Slot k holds
 * the rules of policy bits 8k to 8k + 7, so a hook looks up only the
 * slots of the task's bits, and a config cannot restrict a sandbox of
 * another slot.
 */
#define SANDBOX_SLOTS		8
#define SANDBOX_SLOT_BITS	8

/* What libbpf makes of the .rodata of app-sandbox-policy. */
struct sandbox_rules {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct sandbox_policy);
	__uint(map_flags, BPF_F_RDONLY_PROG | BPF_F_MMAPABLE);
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, SANDBOX_SLOTS);
	__type(key, __u32);
	__array(values, struct sandbox_rules);
} sandbox_slots SEC(".maps");

/* The first and the last bytes of a file name, all a pattern compares. */
struct sandbox_name {
	__u32	len;
	__u32	tail_len;
	__u8	head[SANDBOX_GLOB_MAX];
	__u8	tail[SANDBOX_GLOB_MAX];
};

/*
 * The policy bits of the current task. A task outside every policy pays
 * only this lookup and none of the slots.
 */
static __always_inline __u64 current_sandboxes(void)
{
	struct task_policy *policy;

	policy = bpf_task_storage_get(&shirudo_task_policy,
				      bpf_get_current_task_btf(), NULL, 0);
	return policy ? policy->active : 0;
}

/*
 * The rules in a slot and which of the task's sandboxes they name in
 * *sandboxes, or NULL for a slot that holds none of the task's bits or
 * that no config filled. A slot a config left holds the empty map, whose
 * zeroed rules name no sandbox.
 */
static __always_inline const struct sandbox_policy *
slot_rules(__u32 slot, __u64 active, __u64 *sandboxes)
{
	const struct sandbox_policy *rules;
	__u32 zero = 0;
	void *inner;

	*sandboxes = 0;
	active &= ((1ULL << SANDBOX_SLOT_BITS) - 1) << (slot * SANDBOX_SLOT_BITS);
	if (!active)
		return NULL;
	inner = bpf_map_lookup_elem(&sandbox_slots, &slot);
	if (!inner)
		return NULL;
	rules = bpf_map_lookup_elem(inner, &zero);
	if (rules)
		*sandboxes = active & rules->sandboxes;
	return rules;
}

static __always_inline bool exec_allowed(const struct sandbox_policy *rules,
					 __u64 sandboxes, __u64 file_bits)
{
	const struct sandbox_exec_rule *rule;
	__u32 nr_exec = rules->nr_exec;
	__u32 i;

	for (i = 0; i < SANDBOX_MAX; i++) {
		if (i >= nr_exec)
			break;
		rule = &rules->exec[i];
		if ((sandboxes & rule->sandbox) && !(file_bits & rule->allowed))
			return false;
	}
	return true;
}

/* The kernel calls it for a script and again for each interpreter. */
SEC("lsm.s/bprm_check_security")
int BPF_PROG(sandbox_exec, struct linux_binprm *bprm, int ret)
{
	const struct sandbox_policy *rules;
	__u64 active, sandboxes, file_bits;
	bool labels_read = false;
	__u32 slot;

	if (ret)
		return ret;
	active = current_sandboxes();
	if (!active)
		return 0;
	bpf_for(slot, 0, SANDBOX_SLOTS) {
		rules = slot_rules(slot, active, &sandboxes);
		if (!rules)
			continue;
		sandboxes &= rules->exec_enforced;
		if (!sandboxes)
			continue;
		if (!labels_read) {
			if (!bprm->file ||
			    shirudo_file_policy(bprm->file, &file_bits))
				return -EACCES;
			labels_read = true;
		}
		if (!exec_allowed(rules, sandboxes, file_bits))
			return -EACCES;
	}
	return 0;
}

static __always_inline bool net_allowed(const struct sandbox_policy *rules,
					__u64 sandboxes,
					const union sandbox_addr *addr)
{
	const struct sandbox_net_rule *rule;
	__u32 nr_net = rules->nr_net;
	__u64 allowed = 0;
	__u32 i;

	for (i = 0; i < SANDBOX_NET_MAX; i++) {
		if (i >= nr_net)
			break;
		rule = &rules->net[i];
		if ((addr->halves[0] & rule->mask[0]) == rule->addr[0] &&
		    (addr->halves[1] & rule->mask[1]) == rule->addr[1])
			allowed |= rule->sandboxes;
	}
	return !(sandboxes & ~allowed);
}

static __always_inline int peer_verdict(const struct sandbox_policy *rules,
					__u64 sandboxes, __u16 family,
					const struct sockaddr *address,
					int addrlen)
{
	union sandbox_addr addr = {};
	struct sockaddr_in6 sin6;
	struct sockaddr_in sin;

	if (family == AF_INET) {
		if (addrlen < (int)sizeof(sin) ||
		    bpf_probe_read_kernel(&sin, sizeof(sin), address))
			return -EACCES;
		addr.words[2] = bpf_htonl(0xffff);
		addr.words[3] = sin.sin_addr.s_addr;
	} else if (family == AF_INET6) {
		if (addrlen < (int)sizeof(sin6) ||
		    bpf_probe_read_kernel(&sin6, sizeof(sin6), address))
			return -EACCES;
		__builtin_memcpy(addr.bytes, &sin6.sin6_addr,
				 sizeof(addr.bytes));
	} else {
		return 0;
	}
	return net_allowed(rules, sandboxes, &addr) ? 0 : -EACCES;
}

/* The verdict of every slot that enforces networks for the task. */
static __always_inline int peer_verdicts(__u64 active, __u16 family,
					 const struct sockaddr *address,
					 int addrlen)
{
	const struct sandbox_policy *rules;
	__u64 sandboxes;
	__u32 slot;
	int verdict;

	bpf_for(slot, 0, SANDBOX_SLOTS) {
		rules = slot_rules(slot, active, &sandboxes);
		if (!rules)
			continue;
		sandboxes &= rules->net_enforced;
		if (!sandboxes)
			continue;
		verdict = peer_verdict(rules, sandboxes, family, address,
				       addrlen);
		if (verdict)
			return verdict;
	}
	return 0;
}

/* Whether a slot enforces networks for one of the task's sandboxes. */
static __always_inline bool net_enforced(__u64 active)
{
	const struct sandbox_policy *rules;
	__u64 sandboxes;
	__u32 slot;

	bpf_for(slot, 0, SANDBOX_SLOTS) {
		rules = slot_rules(slot, active, &sandboxes);
		if (rules && (sandboxes & rules->net_enforced))
			return true;
	}
	return false;
}

SEC("lsm/socket_connect")
int BPF_PROG(sandbox_connect, struct socket *sock, struct sockaddr *address,
	     int addrlen, int ret)
{
	__u64 active;
	__u16 family;

	if (ret)
		return ret;
	active = current_sandboxes();
	if (!active || !net_enforced(active))
		return 0;
	if (!address || addrlen < (int)sizeof(family) ||
	    bpf_probe_read_kernel(&family, sizeof(family),
				  &address->sa_family))
		return -EACCES;
	return peer_verdicts(active, family, address, addrlen);
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(sandbox_sendmsg, struct socket *sock, struct msghdr *msg,
	     int size, int ret)
{
	struct sockaddr *address;
	struct sock *sk;
	__u64 active;
	__u16 family;
	int addrlen;

	if (ret)
		return ret;
	address = msg->msg_name;
	if (!address)
		return 0;
	active = current_sandboxes();
	if (!active || !net_enforced(active))
		return 0;
	addrlen = msg->msg_namelen;
	if (addrlen < (int)sizeof(family) ||
	    bpf_probe_read_kernel(&family, sizeof(family),
				  &address->sa_family))
		return -EACCES;
	/* IPv4 sends to an AF_UNSPEC address as to an AF_INET one. */
	sk = sock->sk;
	if (family == AF_UNSPEC && sk && sk->__sk_common.skc_family == AF_INET)
		family = AF_INET;
	return peer_verdicts(active, family, address, addrlen);
}

/* A raw or packet socket writes its own headers, past both hooks above. */
SEC("lsm/socket_create")
int BPF_PROG(sandbox_socket_create, int family, int type, int protocol,
	     int kern, int ret)
{
	__u64 active;

	if (ret || kern)
		return ret;
	if (family != AF_PACKET &&
	    !((family == AF_INET || family == AF_INET6) &&
	      (type & SOCK_TYPE_MASK) == SOCK_RAW))
		return 0;
	active = current_sandboxes();
	return active && net_enforced(active) ? -EACCES : 0;
}

static __always_inline int read_name(struct dentry *dentry,
				     struct sandbox_name *name)
{
	const unsigned char *bytes = dentry->d_name.name;
	__u32 len = dentry->d_name.len;
	__u32 part_len;

	if (!len || len > NAME_MAX)
		return -EACCES;
	part_len = len;
	if (part_len > SANDBOX_GLOB_MAX)
		part_len = SANDBOX_GLOB_MAX;
	if (bpf_probe_read_kernel(name->head, part_len, bytes) ||
	    bpf_probe_read_kernel(name->tail, part_len, bytes + len - part_len))
		return -EACCES;
	name->len = len;
	name->tail_len = part_len;
	return 0;
}

static __always_inline bool byte_matches(__u8 pattern, __u8 byte)
{
	return pattern == '?' || pattern == byte;
}

static __always_inline bool
name_matches(const struct sandbox_fim_rule *rule,
	     const struct sandbox_name *name)
{
	__u32 prefix_len = rule->prefix_len;
	__u32 suffix_len = rule->suffix_len;
	__u32 i, tail_at;

	if (prefix_len > SANDBOX_GLOB_MAX || suffix_len > SANDBOX_GLOB_MAX)
		return true;
	if (rule->wildcard ? name->len < prefix_len + suffix_len :
			     name->len != prefix_len)
		return false;
	for (i = 0; i < SANDBOX_GLOB_MAX; i++) {
		if (i >= prefix_len)
			break;
		if (!byte_matches(rule->prefix[i], name->head[i]))
			return false;
	}
	tail_at = name->tail_len - suffix_len;
	for (i = 0; i < SANDBOX_GLOB_MAX; i++) {
		if (i >= suffix_len)
			break;
		if (!byte_matches(rule->suffix[i],
				  name->tail[(tail_at + i) &
					     (SANDBOX_GLOB_MAX - 1)]))
			return false;
	}
	return true;
}

static __noinline bool name_denied(const struct sandbox_policy *rules,
				   __u64 sandboxes, __u32 op,
				   struct dentry *dentry)
{
	const struct sandbox_fim_rule *rule;
	__u32 nr_fim = rules->nr_fim;
	struct sandbox_name name = {};
	__u32 i;

	if (!dentry || read_name(dentry, &name))
		return true;
	for (i = 0; i < SANDBOX_FIM_MAX; i++) {
		if (i >= nr_fim)
			break;
		rule = &rules->fim[i];
		if ((rule->sandboxes & sandboxes) && (rule->ops & op) &&
		    name_matches(rule, &name))
			return true;
	}
	return false;
}

/* Whether a slot denies op on dentry to one of the task's sandboxes. */
static __always_inline bool slots_deny_name(__u64 active, __u32 op,
					    struct dentry *dentry)
{
	const struct sandbox_policy *rules;
	__u64 sandboxes;
	__u32 slot;

	bpf_for(slot, 0, SANDBOX_SLOTS) {
		rules = slot_rules(slot, active, &sandboxes);
		if (rules && sandboxes &&
		    name_denied(rules, sandboxes, op, dentry))
			return true;
	}
	return false;
}

static __always_inline int name_verdict(__u32 op, struct dentry *dentry)
{
	__u64 active = current_sandboxes();

	if (!active)
		return 0;
	return slots_deny_name(active, op, dentry) ? -EACCES : 0;
}

SEC("lsm/inode_create")
int BPF_PROG(sandbox_create, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, umode_t mode, int ret)
{
	return ret ? ret : name_verdict(SANDBOX_FIM_CREATE, dentry);
}

SEC("lsm/inode_mkdir")
int BPF_PROG(sandbox_mkdir, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, umode_t mode, int ret)
{
	return ret ? ret : name_verdict(SANDBOX_FIM_CREATE, dentry);
}

SEC("lsm/inode_symlink")
int BPF_PROG(sandbox_symlink, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, const char *old_name, int ret)
{
	return ret ? ret : name_verdict(SANDBOX_FIM_CREATE, dentry);
}

SEC("lsm/inode_mknod")
int BPF_PROG(sandbox_mknod, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, umode_t mode, dev_t dev, int ret)
{
	return ret ? ret : name_verdict(SANDBOX_FIM_CREATE, dentry);
}

SEC("lsm/inode_link")
int BPF_PROG(sandbox_link, struct mnt_idmap *idmap, struct dentry *old_dentry,
	     struct inode *dir, struct dentry *new_dentry, int ret)
{
	return ret ? ret : name_verdict(SANDBOX_FIM_CREATE, new_dentry);
}

SEC("lsm/inode_rename")
int BPF_PROG(sandbox_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry, int ret)
{
	__u64 active;

	if (ret)
		return ret;
	active = current_sandboxes();
	if (!active)
		return 0;
	if (slots_deny_name(active, SANDBOX_FIM_RENAME, old_dentry) ||
	    slots_deny_name(active, SANDBOX_FIM_RENAME, new_dentry))
		return -EACCES;
	return 0;
}

SEC("lsm/file_open")
int BPF_PROG(sandbox_open, struct file *file, int ret)
{
	if (ret || !(file->f_mode & FMODE_WRITE))
		return ret;
	return name_verdict(SANDBOX_FIM_WRITE, file->f_path.dentry);
}

SEC("lsm/inode_setattr")
int BPF_PROG(sandbox_truncate, struct mnt_idmap *idmap, struct dentry *dentry,
	     struct iattr *attr, int ret)
{
	if (ret || !(attr->ia_valid & ATTR_SIZE))
		return ret;
	return name_verdict(SANDBOX_FIM_WRITE, dentry);
}

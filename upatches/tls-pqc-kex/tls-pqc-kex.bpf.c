// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tls-pqc-kex: nginx and Apache httpd on OpenSSL 3.5 refuse a TLS key
 * exchange without ML-KEM, and kex counts the handshakes they answered
 * by key exchange, passed or blocked. README.md says how it works and
 * how to read the constants of another libssl build.
 */
#define __TARGET_ARCH_x86
#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "decoder.h"
#include "policy.h"

char _license[] SEC("license") = "Dual BSD/GPL";

/*
 * The x86-64 libssl.so.3 of Ubuntu's libssl3t64 3.5.5-1ubuntu3.8, build ID
 * 4c487b8b84eb5ad27969aa0c9a49bf58b9730e84, gives the file offsets of
 * ssl_security_default_callback() and ossl_statem_fatal(), the distance
 * from the callback's entry to its ret, and
 * offsetof(struct ssl_connection_st, server).
 */
#define LIBSSL				"/usr/lib/x86_64-linux-gnu/libssl.so.3"
#define SECURITY_CALLBACK		"0x35920"
#define STATEM_FATAL			"0xbabc0"
#define CALLBACK_RET			0x8b
#define SSL_CONNECTION_SERVER		0x78

/* openssl/ssl.h, openssl/sslerr.h and openssl/prov_ssl.h */
#define SSL_SECOP_VERSION		9
#define SSL_SECOP_CURVE_SUPPORTED	0x20004
#define SSL_SECOP_CURVE_SHARED		0x20005
#define SSL_R_NO_SUITABLE_KEY_SHARE	101
#define SSL_R_UNSUPPORTED_PROTOCOL	258
#define TLS1_3_VERSION			0x0304

/* In a key of kex: a TLS group, or this for TLS 1.2 and older. */
#define KEX_OLD_TLS			0x10000

/*
 * The policy bits of the Beefile, which decoders/kex.lua names. A task
 * that executed a server's binary carries its bit, and so does every
 * task it started.
 */
#define POLICY_APACHE			0x1
#define POLICY_NGINX			0x4
#define POLICY_SERVERS			(POLICY_APACHE | POLICY_NGINX)

const struct decoder_manifest kex_decoder SEC(".rodata") = {
	.magic = DECODER_MANIFEST_MAGIC,
	.version = UPATCH_DECODER_VERSION,
	.language = UPATCH_DECODER_LANG_LUA,
	.api_version = 1,
	.input_format = UPATCH_DECODER_INPUT_MAP_V1,
	.export_signal = UPATCH_DECODER_EXPORT_METRIC,
	.upatch = "tls-pqc-kex",
	.map = "kex",
	.source = "decoders/kex.lua",
	.entrypoint = "decode",
};

struct kex_key {
	__u64	servers;
	__u32	id;
	__u32	reserved;
};

struct kex_count {
	__u64	passed;
	__u64	blocked;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 128);
	__type(key, struct kex_key);
	__type(value, struct kex_count);
} kex SEC(".maps");

/* The answers OpenSSL got for the ClientHello a task is working on. */
struct handshake {
	__u64	ssl;
	__u16	refused;
	bool	passed;
	bool	old_tls;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct handshake);
} handshakes SEC(".maps");

static __always_inline __u64 task_servers(struct task_struct *task)
{
	struct task_policy *policy;

	policy = bpf_task_storage_get(&shirudo_task_policy, task, NULL, 0);
	return policy ? policy->active & POLICY_SERVERS : 0;
}

static __always_inline bool ssl_is_server(__u64 ssl)
{
	__s32 server = 0;

	bpf_probe_read_user(&server, sizeof(server),
			    (void *)(ssl + SSL_CONNECTION_SERVER));
	return server;
}

static __always_inline bool recorded(const struct handshake *hs, __u64 ssl)
{
	return hs && ssl && hs->ssl == ssl;
}

static __always_inline struct kex_count *kex_lookup(const struct kex_key *key)
{
	struct kex_count *count = bpf_map_lookup_elem(&kex, key);
	struct kex_count zero = {};

	if (count)
		return count;
	bpf_map_update_elem(&kex, key, &zero, BPF_NOEXIST);
	return bpf_map_lookup_elem(&kex, key);
}

/*
 * A handshake is counted once, here under the first group that passed
 * or in count_blocked() under the first one refused.
 */
static __always_inline void record_group(struct handshake *hs,
					 const struct kex_key *key, bool refused)
{
	struct kex_count *count;

	if (refused) {
		if (!hs->refused)
			hs->refused = key->id;
		return;
	}
	if (hs->passed)
		return;
	hs->passed = true;
	count = kex_lookup(key);
	if (count)
		__sync_fetch_and_add(&count->passed, 1);
}

/* The TLS groups IANA lists with ML-KEM, alone or beside a curve. */
static __always_inline bool group_has_mlkem(__u16 group)
{
	switch (group) {
	case 0x0200:	/* MLKEM512 */
	case 0x0201:	/* MLKEM768 */
	case 0x0202:	/* MLKEM1024 */
	case 0x11eb:	/* SecP256r1MLKEM768 */
	case 0x11ec:	/* X25519MLKEM768 */
	case 0x11ed:	/* SecP384r1MLKEM1024 */
		return true;
	}
	return false;
}

/*
 * int ssl_security_default_callback(const SSL *s, const SSL_CTX *ctx,
 *				     int op, int bits, int nid,
 *				     void *other, void *ex);
 *
 * OpenSSL calls it before it uses a protocol version or a group and
 * drops what it answers 0 for. For a version, nid is the version. For
 * a group, other points at its ID, two bytes on the caller's stack.
 */
SEC("uprobe/" LIBSSL ":" SECURITY_CALLBACK)
int refuse_classical(struct pt_regs *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 op = (__u32)PT_REGS_PARM3(ctx);
	__u64 ssl = PT_REGS_PARM1(ctx);
	struct kex_key key = {};
	struct handshake *hs;
	__be16 id = 0;
	bool refuse;

	if (op != SSL_SECOP_VERSION && op != SSL_SECOP_CURVE_SUPPORTED &&
	    op != SSL_SECOP_CURVE_SHARED)
		return 0;
	key.servers = task_servers(task);
	if (!key.servers)
		return 0;
	hs = bpf_task_storage_get(&handshakes, task, NULL,
				  BPF_LOCAL_STORAGE_GET_F_CREATE);

	if (op == SSL_SECOP_VERSION) {
		refuse = (__u32)PT_REGS_PARM5(ctx) != TLS1_3_VERSION;
		/*
		 * A server settles the version of a ClientHello before it
		 * looks at its groups, so a version starts the record. A
		 * connection the task opened as a client gets none: it
		 * asks about its own groups, not about a peer's.
		 */
		if (hs) {
			hs->ssl = ssl_is_server(ssl) ? ssl : 0;
			hs->refused = 0;
			hs->passed = false;
			hs->old_tls = refuse;
		}
	} else {
		/* A read that fails leaves group 0, which is refused. */
		bpf_probe_read_user(&id, sizeof(id), (void *)PT_REGS_PARM6(ctx));
		key.id = bpf_ntohs(id);
		refuse = !group_has_mlkem(key.id);
		if (recorded(hs, ssl))
			record_group(hs, &key, refuse);
	}
	if (!refuse)
		return 0;

	/* The stack is still the caller's: ret returns the 0 to it. */
	ctx->ax = 0;
	ctx->ip += CALLBACK_RET;
	return 0;
}

/*
 * void ossl_statem_fatal(SSL_CONNECTION *s, int al, int reason,
 *			  const char *fmt, ...);
 *
 * OpenSSL ends a handshake here. A ClientHello whose groups were all
 * refused ends with no suitable key share, one for TLS 1.2 or older
 * with an unsupported protocol.
 */
SEC("uprobe/" LIBSSL ":" STATEM_FATAL)
int count_blocked(struct pt_regs *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 reason = (__u32)PT_REGS_PARM3(ctx);
	struct kex_count *count;
	struct kex_key key = {};
	struct handshake *hs;

	if (reason != SSL_R_NO_SUITABLE_KEY_SHARE &&
	    reason != SSL_R_UNSUPPORTED_PROTOCOL)
		return 0;
	hs = bpf_task_storage_get(&handshakes, task, NULL, 0);
	if (!recorded(hs, PT_REGS_PARM1(ctx)))
		return 0;

	if (reason == SSL_R_UNSUPPORTED_PROTOCOL && hs->old_tls)
		key.id = KEX_OLD_TLS;
	else if (reason == SSL_R_NO_SUITABLE_KEY_SHARE && hs->refused &&
		 !hs->passed)
		key.id = hs->refused;
	else
		return 0;
	key.servers = task_servers(task);
	count = kex_lookup(&key);
	if (count)
		__sync_fetch_and_add(&count->blocked, 1);
	return 0;
}
